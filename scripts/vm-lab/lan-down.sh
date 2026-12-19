#!/usr/bin/env bash
# 拆掉假“局域网电脑”和 67 端口占用器（如果开着）。Ferrite 写的 LAN 配置不动（那个用 clean-ferrite.sh）。
source "$(dirname "$0")/common.sh"
require_lab_vm

"$(dirname "$0")/port67.sh" free >/dev/null 2>&1 || true
if ip netns list | grep -qw "$LAB_PC_NS"; then
  for pid in $(ip netns pids "$LAB_PC_NS" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
  info "删除命名空间 $LAB_PC_NS（veth 网线两端会一起消失）"
  ip netns del "$LAB_PC_NS"
fi
ip link del "$LAB_LAN" 2>/dev/null || true
info "完成"
