#!/usr/bin/env python3
"""离线发布签名。输入已审阅的包与独立保存的 Ed25519 密钥路径，不上传任何内容。"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("package", type=Path)
    p.add_argument("--key", type=Path, required=True, help="离线签名私钥路径，须仅所有者可读")
    p.add_argument("--from-version", action="append", required=True, help="允许直接升级的确切来源版本，可重复")
    p.add_argument("--days", type=int, default=14)
    args = p.parse_args()
    package = args.package
    match = re.fullmatch(r"ferrite-((?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2})-(amd64|arm64)\.tar\.gz", package.name)
    if not match or not package.is_file() or package.is_symlink() or not 0 < package.stat().st_size <= 64 * 1024**2:
        p.error("仅签署标准稳定版安装包")
    version, arch = match.groups()
    if not 1 <= args.days <= 31 or not 1 <= len(args.from_version) <= 64:
        p.error("有效期 1～31 天，允许 1～64 个来源版本")
    for entry in args.from_version:
        if not re.fullmatch(r"[0-9][A-Za-z0-9.+~-]{0,62}", entry) or ".." in entry:
            p.error("无效的来源版本")
    if not args.key.is_file() or args.key.is_symlink() or args.key.stat().st_mode & 0o077:
        p.error("请使用私有的普通密钥文件")
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    if Path(str(package) + ".sha256").read_text().split()[0] != digest:
        p.error("包摘要无效")
    now = int(time.time())
    data = dict(format=1, version=version, arch=arch, sha256=digest, size=package.stat().st_size,
                issued=now, expires=now + args.days * 86400)
    data["from"] = sorted(set(args.from_version))
    destination = package.parent / f"stable-{arch}.json"
    signature = Path(str(destination) + ".sig")
    if destination.exists() or signature.exists():
        p.error("目标已存在，请在空的发布目录中签名")
    with tempfile.TemporaryDirectory() as td:
        manifest = Path(td) / destination.name
        manifest.write_text(json.dumps(data, sort_keys=True) + "\n")
        sig = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", args.key, "-in", manifest])
        if len(sig) != 64:
            p.error("请使用 Ed25519 私钥")
        with signature.open("xb") as f:
            f.write(sig)
        with destination.open("xb") as f:
            f.write(manifest.read_bytes())
    print(f"已生成 {destination.name} 与 {signature.name}。发布前请用独立公钥验证。")


if __name__ == "__main__":
    main()
