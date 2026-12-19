#!/usr/bin/env bash
# 拆掉假“运营商”。加 --purge 还会删掉 prepare-vm.sh 写的 PPPoE 服务端配置和实验账号。
source "$(dirname "$0")/common.sh"
require_lab_vm

for name in pppoe-server dnsmasq; do
  pidfile="$LAB_RUN/$name.pid"
  if [ -f "$pidfile" ]; then
    pid=$(cat "$pidfile")
    # 只杀 pid 文件里记录的、而且确实是这个程序的进程
    if [ -n "$pid" ] && grep -q "$name" "/proc/$pid/comm" 2>/dev/null; then
      info "停止 $name（pid $pid）"
      kill "$pid" || true
    fi
    rm -f "$pidfile"
  fi
done

# pppoe-server 为每个会话拉起的服务端 pppd 也在 isp 命名空间里，一起结束
if ip netns list | grep -qw "$LAB_NS"; then
  for pid in $(ip netns pids "$LAB_NS" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
  info "删除命名空间 $LAB_NS（veth 网线两端会一起消失）"
  ip netns del "$LAB_NS"
fi
ip link del "$LAB_WAN" 2>/dev/null || true

if [ "${1:-}" = "--purge" ]; then
  info "删除实验用 PPPoE 服务端配置和实验账号"
  rm -f "$LAB_SERVER_OPTS"
  if [ -f /etc/ppp/pap-secrets ]; then
    sed -i "\|^$LAB_MARK_BEGIN\$|,\|^$LAB_MARK_END\$|d" /etc/ppp/pap-secrets
  fi
fi
info "完成"
