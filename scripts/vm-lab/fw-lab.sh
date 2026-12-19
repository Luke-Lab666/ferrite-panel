#!/usr/bin/env bash
# 防火墙实验的两个“对端”服务（都在命名空间里，碰不到虚拟机本身和真实网络）：
#   假外网服务器：isp 命名空间里的 198.51.100.1，HTTP 80 端口，日志记下每个访客的来源 IP，另有 1MB 文件测下载
#   局域网电脑上的服务：lanpc 命名空间里，HTTP 80（返回 hello-from-lan-pc）、UDP 9053（回 udp-pong）
# 用法：sudo fw-lab.sh up | down | log
# isp 命名空间里没有回 192.168.50.0/24 的路由：不做 NAT 时回包到不了，正好证明 NAT 是必需的。
source "$(dirname "$0")/common.sh"
require_lab_vm

WWW="$LAB_RUN/inet-www"
PCWWW="$LAB_RUN/pc-www"
LOG="$LAB_RUN/inet-http.log"

start_bg() { # 名字 命名空间 命令...
  local name=$1 ns=$2; shift 2
  ip netns exec "$ns" setsid "$@" </dev/null >>"$LAB_RUN/$name.out" 2>&1 &
  echo $! >"$LAB_RUN/$name.pid"
}

stop_bg() {
  local pidfile="$LAB_RUN/$1.pid" pid
  [ -f "$pidfile" ] || return 0
  pid=$(cat "$pidfile")
  if [ -n "$pid" ] && grep -q python3 "/proc/$pid/comm" 2>/dev/null; then kill "$pid" || true; fi
  rm -f "$pidfile"
}

case "${1:-}" in
  up)
    ip netns list | grep -qw "$LAB_NS" || die "实验运营商没有运行，请先 sudo $(dirname "$0")/isp-up.sh"
    ip netns list | grep -qw "$LAB_PC_NS" || die "局域网电脑不存在，请先 sudo $(dirname "$0")/lan-up.sh"
    "$0" down >/dev/null 2>&1 || true
    mkdir -p "$WWW" "$PCWWW"
    echo "ferrite-fake-internet" >"$WWW/index.html"
    head -c 1048576 /dev/urandom >"$WWW/1mb.bin"
    echo "hello-from-lan-pc" >"$PCWWW/index.html"
    : >"$LOG"
    ip -n "$LAB_NS" addr replace "$LAB_INET/32" dev lo
    info "假外网服务器 http://$LAB_INET/（访客日志 $LOG）"
    # http.server 把访问日志写到 stderr，每行第一个字段就是来源 IP
    ip netns exec "$LAB_NS" setsid python3 -I -m http.server 80 --bind "$LAB_INET" --directory "$WWW" </dev/null >/dev/null 2>>"$LOG" &
    echo $! >"$LAB_RUN/inet-http.pid"
    info "局域网电脑上的网页（80/tcp）和 UDP 应答（$LAB_FWD_UDP/udp）"
    start_bg pc-http "$LAB_PC_NS" python3 -I -m http.server 80 --directory "$PCWWW"
    start_bg pc-udp "$LAB_PC_NS" python3 -I -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', $LAB_FWD_UDP))
while True:
    data, addr = s.recvfrom(2048)
    s.sendto(b'udp-pong ' + data, addr)
"
    sleep 1
    info "就绪"
    ;;
  down)
    stop_bg inet-http; stop_bg pc-http; stop_bg pc-udp
    ip netns list | grep -qw "$LAB_NS" && ip -n "$LAB_NS" addr del "$LAB_INET/32" dev lo 2>/dev/null
    info "已停止"
    ;;
  log) tail -n "${2:-20}" "$LOG" ;;
  *) die "用法：sudo $0 up | down | log [行数]" ;;
esac
