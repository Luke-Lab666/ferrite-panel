#!/usr/bin/env bash
# 单独停 / 开实验运营商的 DHCP 服务（PPPoE 服务端和静态网关不受影响）。
# 用来验证“静态 IP 切到 DHCP、但拿不到地址”时，健康检查会不会误判通过。
# 用法：sudo dhcp-server.sh stop | start
source "$(dirname "$0")/common.sh"
require_lab_vm
ip netns list | grep -qw "$LAB_NS" || die "实验环境没有运行，请先 sudo $(dirname "$0")/isp-up.sh"

case "${1:-}" in
  stop)  stop_lab_dhcp; info "DHCP 服务已停止" ;;
  start) stop_lab_dhcp; start_lab_dhcp; info "DHCP 服务已启动" ;;
  *) die "用法：sudo $0 stop | start" ;;
esac
