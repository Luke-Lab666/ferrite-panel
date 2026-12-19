//! 概览页接口：机器信息 + SSE 实时指标流。

use std::{convert::Infallible, time::Duration};

use axum::{
    Json, Router,
    extract::State,
    response::sse::{Event, KeepAlive, Sse},
    routing::get,
};
use futures_util::Stream;
use tokio::sync::broadcast::error::RecvError;

use crate::{
    auth::SignedIn,
    metrics::{HostInfo, Sample},
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new().route("/info", get(info)).route("/stream", get(stream))
}

/// 机器基本信息（主机名、系统、CPU 型号等）。
async fn info(State(st): State<AppState>, _user: SignedIn) -> Json<HostInfo> {
    Json(st.metrics.info().clone())
}

/// SSE 推送：先发一个 `history` 事件（最近 120 秒），之后每秒一个 `sample` 事件。
async fn stream(State(st): State<AppState>, SignedIn(user): SignedIn) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (history, mut rx) = st.metrics.subscribe();
    let mut shutdown = st.shutdown.subscribe();
    let db = st.db.clone();
    let changed = st.sessions_changed.subscribe();

    let events = async_stream::stream! {
        let history: Vec<&Sample> = history.iter().map(|s| s.as_ref()).collect();
        if let Ok(ev) = Event::default().event("history").json_data(&history) {
            yield Ok(ev);
        }

        loop {
            tokio::select! {
                msg = rx.recv() => match msg {
                    Ok(sample) => {
                        if let Ok(ev) = Event::default().event("sample").json_data(&*sample) {
                            yield Ok(ev);
                        }
                    }
                    // 消费太慢漏了几个点：直接继续，下一秒的点会补上
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                },
                // 面板正在关闭：主动断开，否则优雅退出会一直等这条长连接
                _ = shutdown.changed() => break,
            }
        }
    };

    let events = crate::api_sessions::guarded_stream(db, user.token_hash, changed, events);
    Sse::new(events).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}
