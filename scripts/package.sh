#!/bin/bash
# 打安装包：编译 release（通用目标，禁止 -march=native），生成
#   dist/ferrite-<版本>-<架构>.tar.gz 和同名 .sha256
#
# 用法：scripts/package.sh [--skip-web] [--target <rust 目标>]
#   版本号默认是 Cargo.toml 版本 + git 短提交号（如 0.1.0+abcdef1），可用 FERRITE_PKG_VERSION 指定
#   架构按目标推断：x86_64 → amd64，aarch64 → arm64
set -euo pipefail
cd "$(dirname "$0")/.."

SKIP_WEB=0
TARGET=""
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-web) SKIP_WEB=1 ;;
    --target) TARGET=$2; shift ;;
    *) echo "不认识的参数：$1" >&2; exit 1 ;;
  esac
  shift
done

case "${RUSTFLAGS:-}" in *native*) echo "禁止 -march=native / target-cpu=native" >&2; exit 1 ;; esac

CARGO_VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
VERSION=${FERRITE_PKG_VERSION:-$CARGO_VER+$(git rev-parse --short HEAD)}
[[ $VERSION =~ ^[0-9][A-Za-z0-9.+~-]{0,62}$ && $VERSION != *..* ]] || { echo "版本号格式无效" >&2; exit 1; }

TRIPLE=${TARGET:-$(rustc -vV | sed -n 's/^host: //p')}
case "$TRIPLE" in
  x86_64-*linux*) ARCH=amd64 ;;
  aarch64-*linux*) ARCH=arm64 ;;
  *) echo "只支持 Linux 目标（x86_64 / aarch64），现在是 $TRIPLE" >&2; exit 1 ;;
esac

if [ $SKIP_WEB = 0 ]; then
  (cd web && npm ci --no-audit --no-fund && npm run build)
fi

TARGET_ARGS=()
[ -n "$TARGET" ] && TARGET_ARGS=(--target "$TARGET")
umask 022
# 去掉开发机路径：panic 信息和调试段里的源码路径改写成固定前缀（后写的规则优先）
CARGO_HOME_DIR=${CARGO_HOME:-$HOME/.cargo}
case "$HOME$CARGO_HOME_DIR$PWD" in *[[:space:]]*) echo "构建路径不能含空白字符" >&2; exit 1 ;; esac
REMAP="--remap-path-prefix=$HOME=/home --remap-path-prefix=$CARGO_HOME_DIR=/cargo --remap-path-prefix=$PWD=/ferrite"
FERRITE_BUILD_VERSION=$VERSION RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$REMAP" \
  cargo build --release --locked "${TARGET_ARGS[@]}" -p ferrite-panel -p ferrite-agent
BIN=target/${TARGET:+$TARGET/}release

NAME=ferrite-$VERSION-$ARCH
OUT=dist/$NAME
rm -rf "$OUT" "dist/$NAME.tar.gz" "dist/$NAME.tar.gz.sha256"
mkdir -p "$OUT/bin" "$OUT/systemd" "$OUT/docs"
install -m 0755 "$BIN/ferrite-panel" "$BIN/ferrite-agent" "$OUT/bin/"
for b in "$OUT/bin/ferrite-panel" "$OUT/bin/ferrite-agent"; do
  if LC_ALL=C grep -aqF -e "$HOME/" -e "$PWD/" "$b"; then echo "$b 仍含开发机路径" >&2; exit 1; fi
done
install -m 0755 packaging/install.sh packaging/ferrite-ctl "$OUT/"
install -m 0644 packaging/systemd/ferrite-agent.service packaging/systemd/ferrite-panel.service "$OUT/systemd/"
install -m 0644 packaging/panel.env packaging/ferrite-update.py LICENSE "$OUT/"
install -m 0644 packaging/systemd/ferrite-{recover.service,update.service,update.timer} "$OUT/systemd/"
install -m 0644 docs/{handbook,compatibility,licensing}.md "$OUT/docs/"
python3 scripts/third-party-notices.py --target "$TRIPLE" --output "$OUT/THIRD_PARTY_NOTICES.txt"
printf '%s\n' "$VERSION" >"$OUT/VERSION"
printf '%s\n' "$ARCH" >"$OUT/ARCH"
(cd "$OUT" && find . -type f ! -name SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort | xargs sha256sum >SHA256SUMS)
python3 -I -B - "$OUT" "$ARCH" "$VERSION" <<'PYTHON'
from pathlib import Path
import runpy
import sys

check_tree = runpy.run_path("packaging/ferrite-update.py")["check_tree"]
check_tree(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
PYTHON
tar -C dist --owner=0 --group=0 -czf "dist/$NAME.tar.gz" "$NAME"
(cd dist && sha256sum "$NAME.tar.gz" >"$NAME.tar.gz.sha256")
rm -rf "$OUT"
echo "dist/$NAME.tar.gz"
