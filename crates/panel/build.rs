//! 确保前端构建目录存在，这样没构建前端时 `cargo build` 也能通过。
use std::{fs, path::Path};

fn main() {
    let dist = Path::new("../../web/dist");
    if !dist.exists() {
        fs::create_dir_all(dist).expect("无法创建 web/dist 目录");
    }
    // 前端重新构建后需要重新嵌入
    println!("cargo:rerun-if-changed=../../web/dist");
}
