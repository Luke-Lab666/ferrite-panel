#!/usr/bin/env bash
# 搭一个假的“运营商”：
#   [虚拟机本身] wan0 ══ veth 网线 ══ isp0 [isp 命名空间：DHCP 服务 + PPPoE 服务端 + 静态网关 192.0.2.1]
# wan0 交给 Ferrite 配置；isp 命名空间里的东西 Ferrite 碰不到，用来扮演对端。
source "$(dirname "$0")/common.sh"
require_lab_vm

command -v pppoe-server >/dev/null || die "缺少 pppoe-server，请先运行 prepare-vm.sh"
command -v dnsmasq >/dev/null || die "缺少 dnsmasq，请先运行 prepare-vm.sh"

if ip netns list | grep -qw "$LAB_NS"; then
  die "实验环境已经在运行了。要重建请先 sudo $(dirname "$0")/isp-down.sh"
fi
ip link show "$LAB_WAN" >/dev/null 2>&1 && die "已经存在名为 $LAB_WAN 的网卡，为安全起见不覆盖它"

mkdir -p "$LAB_RUN"

info "创建命名空间 $LAB_NS 和网线 $LAB_WAN <-> $LAB_ISP"
ip netns add "$LAB_NS"
ip link add "$LAB_WAN" type veth peer name "$LAB_ISP"
ip link set "$LAB_ISP" netns "$LAB_NS"
ip -n "$LAB_NS" link set lo up
ip -n "$LAB_NS" addr add "$LAB_ISP_ADDR" dev "$LAB_ISP"
ip -n "$LAB_NS" link set "$LAB_ISP" up
# 路由器这一侧只把链路拉起来，不配地址——地址由 Ferrite 应用的配置决定
ip link set "$LAB_WAN" up

info "在 $LAB_NS 里启动 DHCP 服务（192.0.2.100-150）"
start_lab_dhcp

info "在 $LAB_NS 里启动 PPPoE 服务端（账号 $LAB_PPP_USER / 密码 $LAB_PPP_PASS）"
ip netns exec "$LAB_NS" pppoe-server \
  -I "$LAB_ISP" \
  -L "$LAB_PPP_LOCAL" -R "$LAB_PPP_POOL" -N 4 \
  -O "$LAB_SERVER_OPTS" \
  -X "$LAB_RUN/pppoe-server.pid"

info "就绪。Ferrite 里选网卡 $LAB_WAN 进行测试："
echo "    DHCP   ：应拿到 192.0.2.100~150 的地址"
echo "    静态 IP：地址 192.0.2.2/24，网关 192.0.2.1"
echo "    PPPoE  ：账号 $LAB_PPP_USER，密码 $LAB_PPP_PASS，应拿到 10.64.0.x"
echo "查看状态：sudo $(dirname "$0")/status.sh"
