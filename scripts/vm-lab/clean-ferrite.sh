#!/usr/bin/env bash
# 把虚拟机恢复到“从没用 Ferrite 应用过 WAN / LAN / 防火墙 / DNS”的样子：
# 停掉拨号服务和 DHCP 服务，删掉 Ferrite 写的文件和 agent 的状态文件，删掉 br-lan，让 networkd 重新加载。
# 运行前请先停掉 ferrite-agent（Ctrl+C）。
source "$(dirname "$0")/common.sh"
require_lab_vm

if pgrep -x ferrite-agent >/dev/null; then
  die "ferrite-agent 还在运行，请先在它的终端里按 Ctrl+C 停掉"
fi

if [ -f /etc/systemd/system/ferrite-pppoe.service ]; then
  info "停止并禁用 ferrite-pppoe.service"
  systemctl disable --now ferrite-pppoe.service || true
fi
if [ -f /etc/systemd/system/ferrite-dnsmasq.service ]; then
  info "停止并禁用 ferrite-dnsmasq.service"
  systemctl disable --now ferrite-dnsmasq.service || true
fi
if [ -f /etc/systemd/system/ferrite-firewall.service ]; then
  info "禁用 ferrite-firewall.service"
  systemctl disable ferrite-firewall.service || true
fi
if nft list table inet ferrite >/dev/null 2>&1; then
  info "删除 Ferrite 的防火墙表 inet ferrite（只删这一张，不碰其他规则）"
  nft delete table inet ferrite
fi
echo 0 > /proc/sys/net/ipv4/ip_forward
rm -f /etc/ferrite/firewall.nft /etc/sysctl.d/90-ferrite-forward.conf /etc/systemd/system/ferrite-firewall.service
rm -f /etc/ferrite/dnsmasq-dns.conf /etc/ferrite/dns-fallback.conf /run/ferrite-dns-upstream.conf
info "删除 Ferrite 写入的文件和 agent 状态"
rm -f /etc/systemd/network/20-ferrite-lan.netdev /etc/systemd/network/21-ferrite-lan-bridge.network \
      /etc/systemd/network/22-ferrite-lan-ports.network /etc/ferrite/dnsmasq-lan.conf \
      /etc/systemd/system/ferrite-dnsmasq.service
rm -f /etc/systemd/network/10-ferrite-wan.network /etc/ppp/peers/ferrite-wan \
      /etc/systemd/system/ferrite-pppoe.service \
      /var/lib/ferrite/agent-pending.json /var/lib/ferrite/agent-last-outcome.json
systemctl daemon-reload
networkctl reload
ip addr flush dev "$LAB_WAN" 2>/dev/null || true
ip link set "$LAB_LAN" nomaster 2>/dev/null || true
ip link delete dev br-lan 2>/dev/null || true
info "完成。面板自己的数据（账号、已保存的配置）在面板的数据目录里，不受影响"
