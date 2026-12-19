#!/usr/bin/env bash
# 占用 / 释放虚拟机本身的 UDP 67 端口，模拟“已经有别的 DHCP 服务在跑”。
# 用来验证：dnsmasq 启动不起来 → 健康检查失败 → 整组 LAN 配置立即回滚。
# 用法：sudo port67.sh hold | free
source "$(dirname "$0")/common.sh"
require_lab_vm
pidfile="$LAB_RUN/port67.pid"
mkdir -p "$LAB_RUN"

case "${1:-}" in
  hold)
    [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null && die "已经在占了"
    command -v python3 >/dev/null || die "缺少 python3，请先 sudo $(dirname "$0")/prepare-lan.sh"
    # 普通 UDP 套接字绑 0.0.0.0:67（不设 SO_REUSEADDR），dnsmasq 再绑就会报 Address already in use。
    # Ferrite 的 dnsmasq 正在运行时端口在它手里，这里就每 5 毫秒重试一次：
    # 它一重启（应用时 agent 会重启它）、端口空出来的瞬间就抢走——模拟“另一个 DHCP 程序抢了端口”。
    python3 -c '
import socket, time
while True:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", 67))
        break
    except OSError:
        s.close()
        time.sleep(0.005)
time.sleep(86400)
' </dev/null >/dev/null 2>&1 &
    echo $! > "$pidfile"
    sleep 0.5
    if ss -ulpn 2>/dev/null | grep -q 'python3.*'"$(cat "$pidfile")"; then
      info "67 端口已被占用（pid $(cat "$pidfile")）"
    else
      info "67 端口现在在 Ferrite 的 dnsmasq 手里；已在后台等待（pid $(cat "$pidfile")），它下次重启时就会被抢走"
    fi
    ;;
  free)
    if [ -f "$pidfile" ]; then
      pid=$(cat "$pidfile")
      grep -q python3 "/proc/$pid/comm" 2>/dev/null && kill "$pid" || true
      rm -f "$pidfile"
    fi
    info "67 端口已释放"
    ;;
  *) die "用法：sudo $0 hold | free" ;;
esac
