#!/usr/bin/env bash
# LAN 实验的一次性准备：装 busybox（局域网电脑用它的 udhcpc 要地址）和 python3（占 67 端口用）。
# dnsmasq 程序在 prepare-vm.sh 里已经装了（dnsmasq-base，不会自己启动任何服务）。
source "$(dirname "$0")/common.sh"
require_lab_vm
apt-get install -y busybox python3
[ -x /usr/sbin/dnsmasq ] || die "没有 /usr/sbin/dnsmasq，请先运行 prepare-vm.sh"
if systemctl is-active --quiet dnsmasq.service 2>/dev/null; then
  die "系统自带的 dnsmasq.service 正在运行，会和 Ferrite 的 DHCP 抢 67 端口。实验虚拟机里请 apt purge dnsmasq（保留 dnsmasq-base）"
fi
info "完成。接下来：sudo $(dirname "$0")/lan-up.sh"
