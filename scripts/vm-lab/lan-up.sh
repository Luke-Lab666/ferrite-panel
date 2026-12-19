#!/usr/bin/env bash
# 搭一台假的“局域网电脑”：
#   [虚拟机本身] lan0 ══ veth 网线 ══ pc0 [lanpc 命名空间，MAC 02:00:00:00:50:10]
# lan0 交给 Ferrite 挂到 br-lan 上；lanpc 里的 pc0 用 lan-client.sh 向 Ferrite 的 DHCP 要地址。
source "$(dirname "$0")/common.sh"
require_lab_vm

ip netns list | grep -qw "$LAB_PC_NS" && die "局域网电脑已经在了。要重建请先 sudo $(dirname "$0")/lan-down.sh"
ip link show "$LAB_LAN" >/dev/null 2>&1 && die "已经存在名为 $LAB_LAN 的网卡，为安全起见不覆盖它"

info "创建命名空间 $LAB_PC_NS 和网线 $LAB_LAN <-> $LAB_PC"
ip netns add "$LAB_PC_NS"
ip link add "$LAB_LAN" type veth peer name "$LAB_PC"
ip link set "$LAB_PC" netns "$LAB_PC_NS"
ip -n "$LAB_PC_NS" link set "$LAB_PC" address "$LAB_PC_MAC"
ip -n "$LAB_PC_NS" link set lo up
ip -n "$LAB_PC_NS" link set "$LAB_PC" up
# 路由器这一侧只把链路拉起来，不配地址——挂网桥、配地址都由 Ferrite 决定
ip link set "$LAB_LAN" up

info "就绪。Ferrite 的 LAN 页面里勾选网口 $LAB_LAN 进行测试。"
echo "    局域网电脑要地址：sudo $(dirname "$0")/lan-client.sh dhcp"
echo "    查看 LAN 状态    ：sudo $(dirname "$0")/status.sh"
