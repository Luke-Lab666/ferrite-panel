#!/bin/bash
# 从已校验的本机交付包生成只读应用安装介质。不会写入块设备或下载 Debian 镜像。
set -euo pipefail
umask 022
[[ $# -eq 2 ]] || { echo "用法：scripts/install-media.sh 包.tar.gz 输出.iso" >&2; exit 2; }
archive=$1
iso=$2
base=$(basename "$archive")
[[ "$base" =~ ^ferrite-([0-9][A-Za-z0-9.+~-]*)-(amd64|arm64)\.tar\.gz$ ]] || exit 2
arch=${BASH_REMATCH[2]}
version=${BASH_REMATCH[1]}
[[ -f "$archive" && ! -L "$archive" && "$iso" == *.iso && ! -e "$iso" && ! -L "$iso" && ! -e "$iso.sha256" && ! -L "$iso.sha256" ]] || exit 2
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/media"
dir=$(dirname "$archive")
cp "$archive" "$archive.sha256" "$tmp/media/"
for extra in "stable-$arch.json" "stable-$arch.json.sig"; do
  if [[ -f "$dir/$extra" ]]; then cp "$dir/$extra" "$tmp/media/"; fi
done
python3 -I -B - "$(dirname "$0")/../packaging/ferrite-update.py" "$tmp" "$base" "$arch" "$version" <<'PY'
from pathlib import Path
import runpy
import sys
module=runpy.run_path(sys.argv[1])
tmp=Path(sys.argv[2])
pkg=tmp/"media"/sys.argv[3]
stage=tmp/"stage"
stage.mkdir()
if module["sha"](pkg)!=Path(str(pkg)+".sha256").read_text().split()[0]:
    raise SystemExit("安装包摘要不匹配")
v=module["extract"](pkg,stage,sys.argv[4],sys.argv[5])
for name in ["docs/handbook.md","docs/compatibility.md","docs/licensing.md","LICENSE","THIRD_PARTY_NOTICES.txt"]:
    (pkg.parent/Path(name).name).write_bytes((stage/name).read_bytes())
PY
xorriso -as mkisofs -quiet -R -J -joliet-long -V FERRITE -o "$tmp/media.iso" "$tmp/media"
xorriso -osirrox on -indev "$tmp/media.iso" -extract "/$base" "$tmp/readback" >/dev/null 2>&1
cmp "$archive" "$tmp/readback"
cp -n "$tmp/media.iso" "$iso"
(cd "$(dirname "$iso")" && sha256sum "$(basename "$iso")" >"$(basename "$iso").sha256")
echo "已核对只读 ISO 中的原始安装包，需先有 Debian 13。"
