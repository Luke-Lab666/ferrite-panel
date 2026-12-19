#!/usr/bin/env bash
# 在“局域网电脑”（lanpc 命名空间）里操作：
#   dhcp         向 Ferrite 的 DHCP 服务要一个地址（保留已有地址，方便测“新旧地址并存”）
#   release      清掉 pc0 上所有地址（下次 dhcp 就是一台“新设备”）
#   ping <IP>    从局域网电脑 ping 路由器
#   show         看 pc0 现在有哪些地址
# 用的是 busybox udhcpc，地址由同目录的 udhcpc-hook.sh 加到 pc0 上，不碰虚拟机本身的网络。
source "$(dirname "$0")/common.sh"
require_lab_vm
ip netns list | grep -qw "$LAB_PC_NS" || die "局域网电脑不存在，请先 sudo $(dirname "$0")/lan-up.sh"
pc() { ip netns exec "$LAB_PC_NS" "$@"; }

hook="$(cd "$(dirname "$0")" && pwd)/udhcpc-hook.sh"
[ -x "$hook" ] || die "找不到可执行的 $hook"

case "${1:-}" in
  dhcp)
    command -v busybox >/dev/null || die "缺少 busybox，请先 sudo $(dirname "$0")/prepare-lan.sh"
    info "pc0（MAC $LAB_PC_MAC）发起 DHCP，最多等 15 秒…"
    pc busybox udhcpc -i "$LAB_PC" -n -q -f -t 5 -T 3 -x "hostname:$LAB_PC_HOST" -s "$hook" || die "没有拿到地址"
    pc ip -4 -br addr show dev "$LAB_PC"
    ;;
  release) pc ip addr flush dev "$LAB_PC"; info "pc0 的地址已清空" ;;
  ping) [ -n "${2:-}" ] || die "用法：sudo $0 ping 192.168.50.1"; pc ping -c 3 -W 1 "$2" ;;
  show) pc ip -4 -br addr show dev "$LAB_PC" ;;
  *) die "用法：sudo $0 dhcp | release | ping <IP> | show" ;;
esac
