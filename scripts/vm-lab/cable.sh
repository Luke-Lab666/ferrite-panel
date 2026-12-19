#!/usr/bin/env bash
# 模拟“拔网线 / 插网线”：在运营商那一侧把 isp0 关掉或打开。
# 用来验证“应用后服务状态不对 → 立即自动回滚”这条真实路径。
# 用法：sudo cable.sh unplug | plug
source "$(dirname "$0")/common.sh"
require_lab_vm

case "${1:-}" in
  unplug) ip -n "$LAB_NS" link set "$LAB_ISP" down; info "已拔线：$LAB_WAN 会变成 no-carrier" ;;
  plug)   ip -n "$LAB_NS" link set "$LAB_ISP" up;   info "已插线" ;;
  *) die "用法：sudo $0 unplug | plug" ;;
esac
