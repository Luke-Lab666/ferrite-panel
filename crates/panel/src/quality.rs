//! 只在管理员确认后执行固定目标的连接质量检查。无自定义 URL、重定向或代理，结果只保留数值。
use crate::{
    auth::{self, AuthedUser},
    db::now_secs,
    error::ApiError,
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, State, rejection::JsonRejection},
    routing::get,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{process::Command, sync::Mutex, time::timeout};

const DOWN: usize = 8 * 1024 * 1024;
const UP: usize = 2 * 1024 * 1024;
const HOST: &str = "speed.cloudflare.com";

#[derive(Default)]
pub struct Runtime {
    pub links: Mutex<crate::link_watch::Watch>,
    last: Mutex<Option<Instant>>,
    results: Mutex<VecDeque<Measurement>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    acknowledge: bool,
    speed: bool,
}
#[derive(Default, Clone, Serialize)]
struct Measurement {
    at: i64,
    speed: bool,
    dns_ms: Option<u64>,
    has_a: bool,
    has_aaaa: bool,
    ipv4: Option<Echo>,
    ipv6: Option<Echo>,
    down_bps: Option<u64>,
    up_bps: Option<u64>,
}
#[derive(Clone, Serialize, Debug, PartialEq)]
struct Echo {
    sent: u8,
    received: u8,
    avg_ms: Option<f64>,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/quality", get(history).post(probe)).route("/link", get(crate::link_watch::history))
}
async fn history(State(st): State<AppState>, _: AuthedUser) -> Json<VecDeque<Measurement>> {
    Json(st.quality.results.lock().await.clone())
}
fn parse_ping(raw: &str) -> Option<Echo> {
    let line = raw.lines().find(|l| l.contains("packets transmitted"))?;
    let (tx, rx) = line.split_once(',')?;
    let sent = tx.split_whitespace().next()?.parse().ok()?;
    let received = rx.split_whitespace().next()?.parse().ok()?;
    if sent == 0 || sent > 5 || received > sent {
        return None;
    }
    if received == 0 {
        return Some(Echo { sent, received, avg_ms: None });
    }
    let avg_ms = raw.lines().find(|l| l.starts_with("rtt ")).and_then(|s| s.split_once(" = "))?.1;
    let avg_ms = avg_ms.split('/').nth(1)?.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.);
    Some(Echo { sent, received, avg_ms })
}
async fn ping(v6: bool) -> Option<Echo> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let (family, ip) = if v6 { ("-6", "2606:4700:4700::1111") } else { ("-4", "1.1.1.1") };
    let out = timeout(
        Duration::from_secs(9),
        Command::new("/usr/bin/ping")
            .args([family, "-n", "-q", "-c", "5", "-W", "2", "-w", "7", ip])
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !matches!(out.status.code(), Some(0 | 1)) {
        return None;
    }
    parse_ping(std::str::from_utf8(&out.stdout).ok()?)
}
async fn resolve() -> (Option<u64>, bool, bool) {
    let start = Instant::now();
    match timeout(Duration::from_secs(4), tokio::net::lookup_host((HOST, 443))).await {
        Ok(Ok(list)) => {
            let mut a = false;
            let mut aaaa = false;
            for addr in list {
                a |= addr.is_ipv4();
                aaaa |= addr.is_ipv6();
            }
            ((a || aaaa).then(|| start.elapsed().as_millis() as u64), a, aaaa)
        }
        _ => (None, false, false),
    }
}
fn bps(bytes: usize, elapsed: Duration) -> u64 {
    ((bytes as u128 * 8_000_000_000) / elapsed.as_nanos().max(1)).min(u64::MAX as u128) as u64
}
async fn transfer(client: &reqwest::Client, base: &str, upload: bool) -> Option<u64> {
    let req = if upload {
        client.post(format!("{base}/__up")).header("Content-Type", "application/octet-stream").body(vec![0u8; UP])
    } else {
        client.get(format!("{base}/__down?bytes={DOWN}"))
    };
    let start = Instant::now();
    let mut response = req.send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    if upload {
        return Some(bps(UP, start.elapsed()));
    }
    if response.content_length().is_some_and(|n| n != DOWN as u64) {
        return None;
    }
    let mut total = 0;
    while let Some(chunk) = response.chunk().await.ok()? {
        total += chunk.len();
        if total > DOWN {
            return None;
        }
    }
    (total == DOWN).then(|| bps(DOWN, start.elapsed()))
}
async fn measure(speed: bool) -> Measurement {
    let ((dns_ms, has_a, has_aaaa), ipv4, ipv6) = tokio::join!(resolve(), ping(false), ping(true));
    let mut m = Measurement { at: now_secs(), speed, dns_ms, has_a, has_aaaa, ipv4, ipv6, ..Default::default() };
    if speed
        && dns_ms.is_some()
        && let Ok(client) = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(15))
            .build()
    {
        let url = format!("https://{HOST}");
        m.down_bps = transfer(&client, &url, false).await;
        m.up_bps = transfer(&client, &url, true).await;
    }
    m
}
async fn probe(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    input: Result<Json<Request>, JsonRejection>,
) -> Result<Json<Measurement>, ApiError> {
    let bad = || ApiError::BadRequest("请先核对外部服务与预计流量".into());
    let Json(q) = input.map_err(|_| bad())?;
    if !q.acknowledge {
        return Err(bad());
    }
    let mut guard = st.quality.last.try_lock().map_err(|_| ApiError::Conflict("已有连接测试在运行".into()))?;
    if let Some(t) = *guard
        && t.elapsed().as_secs() < 60
    {
        return Err(ApiError::TooManyRequests { retry_after: 60 - t.elapsed().as_secs().min(59) });
    }
    *guard = Some(Instant::now());
    let action = if q.speed { "traffic_speed_test" } else { "traffic_quality_test" };
    auth::audit(&st.db, Some(&user.username), action, &addr.ip().to_string(), None).await;
    let result = measure(q.speed).await;
    let mut rows = st.quality.results.lock().await;
    rows.push_front(result.clone());
    rows.truncate(20);
    Ok(Json(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::{req, send},
        tests_lan::env,
    };
    use serde_json::json;
    #[test]
    fn distinguishes_loss_from_unavailable() {
        let result = parse_ping(
            "5 packets transmitted, 4 received, 20% packet loss, time 4020ms\nrtt min/avg/max/mdev = 1.1/2.2/3.3/0.1 ms",
        );
        assert_eq!(result, Some(Echo { sent: 5, received: 4, avg_ms: Some(2.2) }));
        assert_eq!(
            parse_ping("5 packets transmitted, 0 received, 100% packet loss, time 4040ms"),
            Some(Echo { sent: 5, received: 0, avg_ms: None })
        );
        assert!(parse_ping("network unreachable").is_none());
        assert!(parse_ping("3 packets transmitted, 4 received").is_none());
        assert_eq!(bps(1000000, Duration::from_secs(2)), 4000000);
    }
    #[tokio::test]
    async fn transfer_counts_exact_sizes_only_on_loopback() {
        use axum::{body::Bytes, extract::DefaultBodyLimit, routing::post};
        let srv = Router::new()
            .route("/__down", get(|| async { vec![1u8; DOWN] }))
            .route(
                "/__up",
                post(|b: Bytes| async move {
                    assert_eq!(b.len(), UP);
                    "ok"
                }),
            )
            .route("/short/__down", get(|| async { "tiny" }))
            .layer(DefaultBodyLimit::max(UP));
        let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", sock.local_addr().unwrap());
        let handle = tokio::spawn(async move { axum::serve(sock, srv).await.unwrap() });
        let c = reqwest::Client::builder().no_proxy().build().unwrap();
        for up in [false, true] {
            assert!(transfer(&c, &base, up).await.unwrap() > 0);
        }
        assert!(transfer(&c, &format!("{base}/short"), false).await.is_none());
        handle.abort();
    }
    #[tokio::test]
    async fn only_explicit_rate_limited_requests_no_external_calls() {
        let e = env(Duration::from_secs(5)).await;
        let path = "/api/traffic/quality";
        assert_eq!(send(&e.app, req("GET", "/api/traffic/link", None, None)).await.0, 401);
        assert_eq!(send(&e.app, req("GET", path, None, None)).await.0, 401);
        assert_eq!(send(&e.app, req("POST", path, None, None)).await.0, 401);
        assert_eq!(e.post(path, json!({"acknowledge":false,"speed":true})).await.0, 400);
        assert_eq!(e.post(path, json!({"acknowledge":true,"speed":false,"url":"unused"})).await.0, 400);
        *e.state.quality.last.lock().await = Some(Instant::now());
        assert_eq!(e.post(path, json!({"acknowledge":true,"speed":true})).await.0, 429);
        assert_eq!(e.get(path).await.1, json!([]));
    }
}
