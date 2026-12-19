#!/usr/bin/env bash
# 一屏看清当前 WAN 和 LAN 的真实状态：文件、服务、地址、路由、日志。只读，不改任何东西。
# 只看 LAN：sudo status.sh lan
source "$(dirname "$0")/common.sh"
require_lab_vm
set +e

section() { echo; echo "──────── $* ────────"; }

lan_status() {
  section "LAN：Ferrite 写入的文件"
  ls -l /etc/systemd/network/20-ferrite-lan.netdev /etc/systemd/network/21-ferrite-lan-bridge.network \
        /etc/systemd/network/22-ferrite-lan-ports.network /etc/ferrite/dnsmasq-lan.conf \
        /etc/systemd/system/ferrite-dnsmasq.service 2>&1 | sed 's/^/  /'

  section "LAN：br-lan 的地址和挂在上面的网口"
  ip -4 addr show dev br-lan 2>/dev/null | sed 's/^/  /' || echo "  br-lan 不存在"
  ip -br link show master br-lan 2>/dev/null | sed 's/^/  /'

  section "LAN：DHCP 服务 ferrite-dnsmasq"
  echo "  enabled: $(systemctl is-enabled ferrite-dnsmasq.service 2>&1)   active: $(systemctl is-active ferrite-dnsmasq.service 2>&1)"
  echo "  租约（到期时间 MAC IP 主机名）："
  sed 's/^/    /' /var/lib/misc/ferrite-dnsmasq.leases 2>/dev/null || echo "    （还没有租约文件）"

  section "管理网卡（不应受任何影响）"
  ip -4 -br addr show | grep -vE '^(lo|br-lan|lan0|wan0|pppoe-wan) ' | sed 's/^/  /'

  section "最近的 dnsmasq 日志"
  journalctl -u ferrite-dnsmasq.service --since "-5min" --no-pager -n 15 | sed 's/^/  /'
}

if [ "${1:-}" = "lan" ]; then lan_status; exit 0; fi

section "Ferrite 写入的文件"
ls -l /etc/systemd/network/10-ferrite-wan.network /etc/ppp/peers/ferrite-wan \
      /etc/systemd/system/ferrite-pppoe.service 2>&1 | sed 's/^/  /'

section "agent 待确认 / 上次结果（/var/lib/ferrite）"
for f in /var/lib/ferrite/agent-pending.json /var/lib/ferrite/agent-last-outcome.json; do
  # 待确认文件里含旧配置备份，可能有密码，这里只看文件是否存在
  [ -f "$f" ] && echo "  存在：$f" || echo "  无：$f"
done

section "networkctl list"
networkctl list --no-pager

section "$LAB_WAN 的地址"
ip -4 addr show dev "$LAB_WAN" 2>&1 | sed 's/^/  /'

section "拨号服务 ferrite-pppoe"
echo "  enabled: $(systemctl is-enabled ferrite-pppoe.service 2>&1)   active: $(systemctl is-active ferrite-pppoe.service 2>&1)"
ip -4 addr show dev pppoe-wan 2>/dev/null | sed 's/^/  /' || echo "  pppoe-wan 不存在（没有在拨号）"

section "IPv4 路由表"
ip -4 route | sed 's/^/  /'

section "最近的 networkd / pppd 日志"
journalctl -u systemd-networkd -u ferrite-pppoe.service --since "-5min" --no-pager -n 20 | sed 's/^/  /'

lan_status
