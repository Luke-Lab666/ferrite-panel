//! 本机 Engine 固定端点。禁用代理、跳转，不透传错误正文、环境或日志原文。
use crate::docker_ops::{Record, Result};
use ferrite_proto::docker::*;
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};

pub const OFF: &str = "Docker Engine 不可用，请核对本机服务和版本";
const FAILED: &str = "Docker 拒绝操作或响应超限，请检查本机资源和服务";
const LIMIT: usize = 2 * 1024 * 1024;
/// 单个受管镜像解压后的大小上限
const MAX_IMAGE_BYTES: u64 = 8 << 30;
pub struct Engine {
    client: Client,
    base: String,
    pub version: String,
}
pub fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn number(v: &Value) -> u64 {
    v.as_u64().unwrap_or_default()
}
fn label(v: &Value) -> String {
    text(v).chars().filter(|c| c.is_ascii_alphanumeric() || ".-_/+:@".contains(*c)).take(150).collect()
}
fn digest(v: &Value) -> &str {
    text(v).strip_prefix("sha256:").unwrap_or_default()
}
fn list(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().filter(|v| v.len() <= 512).ok_or_else(|| FAILED.into())
}
impl Engine {
    pub async fn connect() -> Result<Self> {
        // 不通过 systemd 的 socket 激活已停止的 Docker。
        let pid =
            std::fs::read_to_string("/run/docker.pid").ok().and_then(|s| s.trim().parse::<u32>().ok()).ok_or(OFF)?;
        if !cfg!(target_os = "linux")
            || std::fs::read_to_string(format!("/proc/{pid}/comm")).map_or(true, |s| s.trim() != "dockerd")
        {
            return Err(OFF.into());
        }
        Self::open(Path::new("/run/docker.sock")).await
    }
    async fn open(path: &Path) -> Result<Self> {
        let client = Client::builder()
            .unix_socket(path.to_owned())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(|_| OFF)?;
        let mut e = Self { client, base: "http://localhost".into(), version: String::new() };
        let v = e.get("/version").await?;
        let api = text(&v["ApiVersion"])
            .strip_prefix("1.")
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|n| *n >= 44)
            .ok_or(OFF)?;
        e.base.push_str(&format!("/v1.{}", api.min(48)));
        e.version = label(&v["Version"]);
        Ok(e)
    }
    async fn bytes(&self, method: Method, path: &str, body: Value, limit: usize) -> Result<Vec<u8>> {
        let mut q = self.client.request(method, format!("{}{path}", self.base));
        if !body.is_null() {
            q = q.header("content-type", "application/json").body(body.to_string())
        }
        if path.starts_with("/images/create?") {
            q = q.timeout(Duration::from_secs(65))
        }
        // 重启包含最多五秒的优雅停止和重新分配网络，不能套用读取超时。
        if path.ends_with("/restart?t=5") || path.ends_with("/stop?t=5") || path.ends_with("/start") {
            q = q.timeout(Duration::from_secs(18));
        }
        let mut r = q.send().await.map_err(|_| FAILED)?;
        if !r.status().is_success() || r.content_length().is_some_and(|n| n > limit as u64) {
            return Err(FAILED.into());
        }
        let mut out = vec![];
        // 拉取镜像时边下边看数据盘：剩余不足 1 GiB 就断开，dockerd 随请求取消这次拉取
        let pulling = path.starts_with("/images/create?");
        let mut checked = std::time::Instant::now();
        while let Some(chunk) = r.chunk().await.map_err(|_| FAILED)? {
            if out.len() + chunk.len() > limit {
                return Err(FAILED.into());
            }
            out.extend_from_slice(&chunk);
            if pulling && checked.elapsed() >= Duration::from_millis(500) {
                checked = std::time::Instant::now();
                crate::docker_volume::space(0).map_err(|_| "Docker 数据盘剩余不足 1 GiB，已中止下载")?;
            }
        }
        Ok(out)
    }
    pub async fn get(&self, path: &str) -> Result<Value> {
        serde_json::from_slice(&self.bytes(Method::GET, path, Value::Null, LIMIT).await?).map_err(|_| FAILED.into())
    }
    pub async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let b = self.bytes(Method::POST, path, body, LIMIT).await?;
        if b.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&b).map_err(|_| FAILED.into())
    }
    pub async fn delete(&self, path: &str) -> Result<()> {
        self.bytes(Method::DELETE, path, Value::Null, LIMIT).await.map(drop)
    }
    pub async fn inventory(&self, r: &Record, s: &mut Status) -> Result<()> {
        let (containers, images, networks, volumes) = tokio::try_join!(
            self.get("/containers/json?all=1"),
            self.get("/images/json"),
            self.get("/networks"),
            self.get("/volumes")
        )?;
        s.version = Some(self.version.clone());
        for v in list(&containers)? {
            let cid = text(&v["Id"]);
            if !id(cid) {
                return Err(FAILED.into());
            }
            let n = text(&v["Names"][0]).trim_start_matches('/');
            let managed = n.strip_prefix("ferrite-").is_some_and(|k| {
                r.ids.get(k).is_some_and(|i| i == cid) && text(&v["Labels"]["io.ferrite.service"]) == k
            });
            let state = label(&v["State"]);
            let unhealthy =
                text(&v["Status"]).contains("(unhealthy)") || matches!(state.as_str(), "dead" | "restarting");
            s.containers.push(Container {
                id: cid.into(),
                name: n.chars().take(100).collect(),
                image: label(&v["Image"]),
                state,
                managed,
                unhealthy,
            });
        }
        for v in list(&images)? {
            let hash = digest(&v["Id"]);
            if !id(hash) {
                continue;
            }
            let used = list(&containers)?.iter().any(|c| digest(&c["ImageID"]) == hash)
                || r.config
                    .services
                    .values()
                    .chain(r.previous.iter().flat_map(|c| c.services.values()))
                    .any(|a| a.digest == hash);
            let mut add = |tag: String| {
                let owned = r.images.get(&tag).is_some_and(|d| d == hash);
                s.images.push(Image { digest: hash.into(), tag, bytes: number(&v["Size"]), owned, used })
            };
            if v["RepoTags"].as_array().is_none_or(Vec::is_empty) {
                add(String::new())
            } else {
                for t in list(&v["RepoTags"])? {
                    add(label(t))
                }
            }
            if s.images.len() > 1024 {
                return Err(FAILED.into());
            }
        }
        for v in list(&networks)? {
            let n = label(&v["Name"]);
            let managed = r.networks.get(&n).is_some_and(|i| i == text(&v["Id"]))
                && v["Driver"] == "bridge"
                && v["Labels"]["io.ferrite.network"] == n;
            s.networks.push(Resource { name: n, managed });
        }
        if !volumes["Volumes"].is_null() {
            for v in list(&volumes["Volumes"])? {
                let n = label(&v["Name"]);
                s.volumes.push(Resource { managed: r.volume_matches(&n, v), name: n })
            }
        }
        Ok(())
    }
    pub async fn pull(&self, tag: &str) -> Result<String> {
        let (repo, t) = tag.split_once(':').ok_or(FAILED)?;
        let b = self
            .bytes(Method::POST, &format!("/images/create?fromImage={repo}&tag={t}"), Value::Null, 8 * LIMIT)
            .await?;
        for line in b.split(|&c| c == b'\n').filter(|s| !s.is_empty()) {
            let v: Value = serde_json::from_slice(line).map_err(|_| FAILED)?;
            if v.get("error").is_some() || v.get("errorDetail").is_some() {
                return Err("镜像下载失败，请核对公开仓库、标签和可用空间".into());
            }
        }
        let v = self.get(&format!("/images/{tag}/json")).await?;
        let h = digest(&v["Id"]);
        if !id(h) {
            return Err(FAILED.into());
        }
        // 单个镜像解压后超过上限就删掉：路由器的系统盘放不下这种体量
        if v["Size"].as_u64().is_none_or(|n| n > MAX_IMAGE_BYTES) {
            let _ = self.delete(&format!("/images/{tag}?force=false&noprune=false")).await;
            return Err(format!("镜像超过 {} GiB 上限，已删除", MAX_IMAGE_BYTES >> 30));
        }
        Ok(h.into())
    }
    pub async fn sample(&self, cid: &str) -> Result<Sample> {
        let meta = self.get(&format!("/containers/{cid}/json")).await?;
        if meta["Id"] != cid {
            return Err(FAILED.into());
        }
        let mut s = Sample::default();
        if meta["State"]["Running"] == true {
            let v = self.get(&format!("/containers/{cid}/stats?stream=false")).await?;
            s = stats(&v);
        }
        s.logs = match self
            .bytes(
                Method::GET,
                &format!("/containers/{cid}/logs?stdout=1&stderr=1&timestamps=1&tail=80"),
                Value::Null,
                256 * 1024,
            )
            .await
        {
            Ok(buf) => log_summary(&buf, meta["Config"]["Tty"] == true),
            Err(_) => vec!["日志不可用或超过 256 KiB".into()],
        };
        Ok(s)
    }
    pub async fn terminal(&self, cid: &str, command: &Diagnostic) -> Result<String> {
        let cmd = match command {
            Diagnostic::Identity => vec!["/usr/bin/id", "-u"],
            Diagnostic::Uptime => vec!["/bin/cat", "/proc/uptime"],
            Diagnostic::Disk => vec!["/bin/df", "-k", "/"],
        };
        let v = self
            .post(
                &format!("/containers/{cid}/exec"),
                json!({"User":"65534:65534","AttachStdout":true,"Cmd":cmd,"Tty":true,"Privileged":false}),
            )
            .await?;
        let exec = text(&v["Id"]);
        if !id(exec) {
            return Err(FAILED.into());
        }
        let buf =
            self.bytes(Method::POST, &format!("/exec/{exec}/start"), json!({"Detach":false,"Tty":true}), 4096).await?;
        let state = self.get(&format!("/exec/{exec}/json")).await?;
        if state["ExitCode"] != 0 || state["Running"] != false {
            return Err("此镜像不支持该诊断命令".into());
        }
        let out = String::from_utf8_lossy(&buf);
        let values: Vec<_> = out
            .split_whitespace()
            .filter(|w| w.len() <= 20 && w.bytes().all(|c| c.is_ascii_digit() || c == b'.'))
            .take(4)
            .collect();
        match command {
            Diagnostic::Identity => Ok(format!("UID {}", values.first().ok_or(FAILED)?)),
            Diagnostic::Uptime => Ok(format!("内核运行 {} 秒", values.first().ok_or(FAILED)?)),
            Diagnostic::Disk if values.len() >= 3 => {
                Ok(format!("总计 {} KiB · 已用 {} KiB · 可用 {} KiB", values[0], values[1], values[2]))
            }
            _ => Err(FAILED.into()),
        }
    }
}
fn stats(v: &Value) -> Sample {
    let now = &v["cpu_stats"];
    let prev = &v["precpu_stats"];
    let cpu = number(&now["cpu_usage"]["total_usage"]).saturating_sub(number(&prev["cpu_usage"]["total_usage"]));
    let sys = number(&now["system_cpu_usage"]).saturating_sub(number(&prev["system_cpu_usage"]));
    let mut s = Sample {
        cpu: cpu.saturating_mul(1000).saturating_mul(number(&now["online_cpus"]).max(1)).checked_div(sys),
        memory: number(&v["memory_stats"]["usage"]),
        limit: number(&v["memory_stats"]["limit"]),
        ..Default::default()
    };
    for net in v["networks"].as_object().into_iter().flat_map(|m| m.values()) {
        s.rx = s.rx.saturating_add(number(&net["rx_bytes"]));
        s.tx = s.tx.saturating_add(number(&net["tx_bytes"]));
    }
    for io in v["blkio_stats"]["io_service_bytes_recursive"].as_array().into_iter().flatten() {
        let n = number(&io["value"]);
        match text(&io["op"]).to_ascii_lowercase().as_str() {
            "read" => s.read = s.read.saturating_add(n),
            "write" => s.write = s.write.saturating_add(n),
            _ => (),
        }
    }
    s
}
// 忽略自由文本，只显示 Engine 时间、输出流和已知事件，避免 URL、请求头和多行密钥外泄。
fn log_summary(mut b: &[u8], tty: bool) -> Vec<String> {
    let mut logs = Vec::new();
    while !b.is_empty() && logs.len() < 80 {
        let (part, stream) = if tty {
            (b, "tty")
        } else {
            if b.len() < 8 {
                break;
            }
            let size = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
            let source = if b[0] == 2 { "stderr" } else { "stdout" };
            b = &b[8..];
            if b.len() < size {
                break;
            }
            (&b[..size], source)
        };
        b = &b[part.len()..];
        for line in String::from_utf8_lossy(part).lines().take(80 - logs.len()) {
            let (ts, msg) = line.split_once(' ').unwrap_or(("", line));
            let time =
                if ts.len() <= 35 && ts.bytes().all(|c| c.is_ascii_digit() || b"-.:TZ".contains(&c)) { ts } else { "" };
            let words = msg.to_ascii_lowercase();
            let event = [
                "panic",
                "fatal",
                "error",
                "failed",
                "timeout",
                "warning",
                "warn",
                "ready",
                "started",
                "stopped",
                "listening",
                "info",
                "debug",
            ]
            .into_iter()
            .find(|w| words.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == *w))
            .unwrap_or("事件");
            logs.push(format!("{time}  {stream}  {event}"));
        }
    }
    logs
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn engine_frames_and_stats() {
        let msg = b"2026-12-18T10:20:30Z ERROR authorization=private\n";
        let mut b = vec![2, 0, 0, 0, 0, 0, 0, msg.len() as u8];
        b.extend(msg);
        assert_eq!(log_summary(&b, false), ["2026-12-18T10:20:30Z  stderr  error"]);
        assert!(!log_summary(msg, true).join("").contains("private"));
        assert!(log_summary(&b[..10], false).is_empty());
        let v = json!({"cpu_stats":{"system_cpu_usage":200,"online_cpus":2,"cpu_usage":{"total_usage":15}},"precpu_stats":{"system_cpu_usage":100,"cpu_usage":{"total_usage":5}},"networks":{"a":{"rx_bytes":8},"b":{"rx_bytes":9}},"blkio_stats":{"io_service_bytes_recursive":[{"op":"Read","value":10}]}});
        let s = stats(&v);
        assert_eq!((s.cpu, s.rx, s.read), (Some(200), 17, 10));
        assert_eq!(stats(&Value::Null).cpu, None);
    }
}

#[cfg(test)]
mod socket_tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::UnixListener,
    };

    #[tokio::test]
    async fn negotiate_and_pull_without_exposing_engine_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("engine.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let worker = tokio::spawn(async move {
            for (expected, body) in [
                ("GET /version", json!({"Version":"26","ApiVersion":"1.45"})),
                ("POST /v1.45/images/create?fromImage=demo&tag=1", json!({"status":"done"})),
                ("GET /v1.45/images/demo:1/json", json!({"Id":format!("sha256:{}","a".repeat(64)),"Size":1u64<<20})),
                ("POST /v1.45/images/create?fromImage=demo&tag=2", json!({"errorDetail":{"message":"private"}})),
                // 解压后超过上限：拉完立即删除
                ("POST /v1.45/images/create?fromImage=demo&tag=3", json!({"status":"done"})),
                ("GET /v1.45/images/demo:3/json", json!({"Id":format!("sha256:{}","b".repeat(64)),"Size":9u64<<30})),
                ("DELETE /v1.45/images/demo:3?force=false&noprune=false", json!([])),
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, format!("{expected} HTTP/1.1\r\n"));
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.to_string().len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let e = Engine::open(&sock).await.unwrap();
        assert_eq!(e.pull("demo:1").await.unwrap(), "a".repeat(64));
        assert!(!e.pull("demo:2").await.unwrap_err().contains("private"));
        assert!(e.pull("demo:3").await.unwrap_err().contains("GiB 上限"));
        worker.await.unwrap();
    }
}
