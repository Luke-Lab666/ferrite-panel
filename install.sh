#!/bin/bash
# Ferrite 首次安装入口。只从指定 GitHub Release 获取与内置摘要匹配的预览包。
# 下载完毕后才调用入口函数，避免传输中断时执行不完整的安装流程。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 077

readonly FERRITE_VERSION=0.1.0
readonly REPOSITORY=1502678061
readonly TAG="preview-$FERRITE_VERSION"

fail() { printf 'Ferrite 安装停止：%s\n' "$*" >&2; exit 1; }

select_package() {
    case "$1" in
        amd64) digest='85c4086d12c3f794775c6e4f6074b15d7462acfa612a6b0b7843ef21537c3a74' ;;
        arm64) digest='e74ff7db39ef06553cb0c662443eee6e2eb20b45f6d3880fcefbe7a7145e297d' ;;
        *) fail '仅支持 Debian 13 amd64 和 arm64。' ;;
    esac
    file="ferrite-$FERRITE_VERSION-$1.tar.gz"
}

fetch() {
    curl -q --fail --silent --show-error --location --max-redirs 5 \
        --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 \
        --max-time 300 --max-filesize "$3" --output "$2" "$1"
}

# 使用仓库编号定位发布，避免将个人账号写入脚本。只接受同一预览版的指定文件。
release_url() {
    python3 -I -B - "$1" "$TAG" "$file" <<'PY'
import json, re, sys
from pathlib import Path
metadata, tag, name = sys.argv[1:]
release = json.loads(Path(metadata).read_bytes())
if release.get("tag_name") != tag or release.get("draft") is not False:
    raise SystemExit("发布版本不匹配或尚未公开")
assets = [a for a in release["assets"] if a["name"] == name and a["state"] == "uploaded"]
if len(assets) != 1 or not 0 < assets[0]["size"] <= 64 * 1024**2:
    raise SystemExit("发布文件未就绪或大小异常")
url = assets[0]["browser_download_url"]
pattern = r"https://github\.com/[a-zA-Z0-9-]+/ferrite-panel/releases/download/" + re.escape(tag + "/" + name)
if not re.fullmatch(pattern, url):
    raise SystemExit("下载地址与发布信息不符")
print(url)
PY
}

verify_extract() {
    local archive="$1" work="$2" arch="$3"
    printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --status - || fail '安装包 SHA-256 不匹配，未执行安装。'
    # 摘要核对通过后才允许读取包内工具，复用更新器的受限解包和清单检查。
    tar -xOzf "$archive" -- "ferrite-$FERRITE_VERSION-$arch/ferrite-update.py" >"$work/verify.py"
    mkdir "$work/app"
    python3 -I -B - "$work" "$archive" "$arch" "$FERRITE_VERSION" <<'PY'
import runpy, sys
from pathlib import Path
work, archive, arch, version = sys.argv[1:]
tools = runpy.run_path(str(Path(work) / "verify.py"))
tools["extract"](Path(archive), Path(work) / "app", arch, version)
PY
}

check_host() {
    [[ $EUID == 0 ]] || fail '请使用 sudo bash install.sh，或以 root 执行。'
    [[ -r /etc/os-release ]] || fail '无法识别操作系统。'
    # shellcheck disable=SC1091
    . /etc/os-release
    [[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]] || fail '需要 Debian 13。'
    [[ -d /run/systemd/system ]] || fail '需要正在运行的 systemd。'
    local item
    for item in /opt/ferrite /var/lib/ferrite /etc/ferrite /usr/local/sbin/ferrite-ctl; do
        if [[ -e $item || -L $item ]]; then
            fail '发现现有安装或保留数据。请先核对 ferrite-ctl status 和升级手册，不会覆盖原配置。'
        fi
    done
    for item in curl tar sha256sum dpkg dpkg-query flock; do
        command -v "$item" >/dev/null || fail "缺少 $item，请先安装。"
    done
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || fail '请先安装 ca-certificates。'
    arch=$(dpkg --print-architecture)
    select_package "$arch"
}

prepare_dependencies() {
    local pkg
    local -a base=() network=()
    for pkg in python3 openssl iproute2 ppp dnsmasq-base nftables radvd; do
        if ! dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -qx 'install ok installed'; then
            case "$pkg" in
                python3|openssl|iproute2) base+=("$pkg") ;;
                *) network+=("$pkg") ;;
            esac
        fi
    done
    if (( ${#base[@]} + ${#network[@]} )); then
        printf '缺少依赖：%s\n' "${base[*]} ${network[*]}"
        [[ $mode != --check ]] || fail '预检未安装软件。'
        if (( ${#network[@]} )) && [[ -e /usr/sbin/policy-rc.d || -L /usr/sbin/policy-rc.d ]]; then
            fail '系统已有服务安装策略，请先按手册准备缺少的依赖。'
        fi
        apt-get -o Acquire::Retries=2 update
        if (( ${#base[@]} )); then
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove --no-install-recommends "${base[@]}"
        fi
    fi
}

main() {
    [[ $# -le 1 ]] || fail '用法：bash install.sh [--check]'
    mode=${1:-install}
    case "$mode" in
        -h|--help) printf '%s\n' '用法：sudo bash install.sh [--check]' '首次安装或仅检查 Debian 13。默认不接管网络。'; return ;;
        --check|install) ;;
        *) fail '用法：bash install.sh [--check]' ;;
    esac
    check_host
    printf 'Ferrite %s 预览版 · Debian 13 · %s · 仅限个人非商业使用\n' "$FERRITE_VERSION" "$arch"
    work=$(mktemp -d /var/tmp/ferrite-setup.XXXXXXXX)
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    prepare_dependencies
    fetch "https://api.github.com/repositories/$REPOSITORY/releases/tags/$TAG" "$work/release.json" 1048576
    local url
    url=$(release_url "$work/release.json")
    printf '下载并核验 %s\n' "$file"
    fetch "$url" "$work/$file" 67108864
    verify_extract "$work/$file" "$work" "$arch"
    if [[ $mode == --check ]]; then
        bash "$work/app/install.sh" --check
    else
        bash "$work/app/install.sh" --install-deps
        /usr/local/sbin/ferrite-ctl doctor
    fi
}

main "$@"
