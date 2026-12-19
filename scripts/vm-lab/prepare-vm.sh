#!/usr/bin/env bash
# 一次性准备虚拟机：装软件、启用 systemd-networkd、写入实验用的 PPPoE 服务端配置。
# 只改虚拟机，不碰管理网卡（管理网卡继续由 ifupdown 管）。
source "$(dirname "$0")/common.sh"
require_lab_vm

if systemctl is-active --quiet NetworkManager; then
  die "NetworkManager 正在运行。Ferrite 不和它抢网卡——请重装一个不带桌面的 Debian 13（安装时只勾 SSH server 和 standard system utilities）。"
fi

info "安装 ppp、pppoe（含 pppoe-server）、dnsmasq-base（只有程序、不会启动系统级 DNS 服务）"
apt-get update
apt-get install -y ppp pppoe dnsmasq-base iproute2

info "让 systemd-networkd 不要动它没管理的网卡上的路由（保护管理网卡）"
mkdir -p /etc/systemd/networkd.conf.d
cat > /etc/systemd/networkd.conf.d/ferrite-lab.conf <<'EOF'
# ferrite-lab：实验环境里只让 networkd 管 Ferrite 写的那张网卡，别的网卡的路由和策略规则一概不动
[Network]
ManageForeignRoutes=no
ManageForeignRoutingPolicyRules=no
EOF

info "启用 systemd-networkd（没有任何 .network 文件匹配管理网卡，所以它不会接管管理网卡）"
systemctl enable --now systemd-networkd
# wan0 是开机后由脚本创建的，等待它“上线”只会让开机多卡 2 分钟
systemctl disable systemd-networkd-wait-online.service 2>/dev/null || true

info "写入 PPPoE 服务端的 pppd 选项：$LAB_SERVER_OPTS"
cat > "$LAB_SERVER_OPTS" <<'EOF'
# ferrite-lab：实验用 PPPoE 服务端（运行在 isp 命名空间里）
require-pap
lcp-echo-interval 10
lcp-echo-failure 3
mtu 1492
mru 1492
EOF

info "写入实验账号到 /etc/ppp/pap-secrets（只在虚拟机里，账号 $LAB_PPP_USER）"
if ! grep -qF "$LAB_MARK_BEGIN" /etc/ppp/pap-secrets 2>/dev/null; then
  {
    echo "$LAB_MARK_BEGIN"
    echo "\"$LAB_PPP_USER\" * \"$LAB_PPP_PASS\" *"
    echo "$LAB_MARK_END"
  } >> /etc/ppp/pap-secrets
  chmod 600 /etc/ppp/pap-secrets
fi

info "完成。接下来：sudo $(dirname "$0")/isp-up.sh"
