//! 静态文件托管：前端构建产物（web/dist）通过 rust-embed 嵌入。
//! debug 构建时直接从磁盘读取（改完前端无需重编译），release 构建时嵌入二进制。

use axum::{
    http::{StatusCode, Uri, header},
    response::{Html, IntoResponse, Response},
};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct Assets;

/// 前端尚未构建时显示的提示页。
const NOT_BUILT: &str = "<!doctype html><meta charset=utf-8><title>Ferrite</title>\
<body style=\"font-family:sans-serif;padding:2rem\"><h1>Ferrite</h1>\
<p>前端尚未构建。请先执行：<code>cd web &amp;&amp; npm install &amp;&amp; npm run build</code></p>\
<p>健康检查接口：<a href=\"/api/health\">/api/health</a></p></body>";

pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };

    if let Some(file) = Assets::get(path) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        return ([(header::CONTENT_TYPE, mime.as_ref().to_string())], file.data).into_response();
    }

    // /api 下不存在的路径返回 404，而不是页面
    if path.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }

    // 单页应用：其它路径回退到 index.html
    match Assets::get("index.html") {
        Some(index) => Html(index.data.into_owned()).into_response(),
        None => (StatusCode::OK, Html(NOT_BUILT)).into_response(),
    }
}
