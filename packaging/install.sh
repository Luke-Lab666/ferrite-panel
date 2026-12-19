#!/bin/bash
# 首次安装 Ferrite：在解压出来的安装包目录里执行 sudo ./install.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
exec bash "$HERE/ferrite-ctl" install "$HERE" "$@"
