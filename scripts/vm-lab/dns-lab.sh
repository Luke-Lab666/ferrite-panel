#!/usr/bin/env bash
# DNS 实验用的三台“上游 DNS 服务器”（都在 isp 命名空间里，文档专用地址，碰不到真实网络）：
#   198.51.100.53：PPPoE 拨号下发（PPPoE 服务端的 ms-dns）
#   198.51.100.54：WAN 的 DHCP 下发（option 6，common.sh 里的 start_lab_dhcp 一直带着）
#   198.51.100.55：给“备用 / 手动上游”用
# 三台对同一个名字 which.test 给出不同的回答（198.18.0.53 / 54 / 55），一查就知道路由器用的是哪一台；
# 回答故意不用 203.0.113.0/24 等文档网段：dnsmasq 把它们算作内网地址，路由器开着 stop-dns-rebind 会丢弃这类上游回答；
# 198.18.0.0/15（RFC 2544 基准测试网段）不在它的名单里。
# 每台的查询日志在 /run/ferrite-lab/dnsNN.log，用来证明“本地域名的查询没有发到上游”。
# 用法：sudo dns-lab.sh up | down | stop <53|54|55> | start <53|54|55>
source "$(dirname "$0")/common.sh"
require_lab_vm

IDS="53 54 55"
MS_DNS="ms-dns 198.51.100.53"

start_dns() {
  local id=$1 log="$LAB_RUN/dns$1.log"
  ip -n "$LAB_NS" addr replace "198.51.100.$id/32" dev lo
  : >"$log"
  chown nobody:nogroup "$log" # dnsmasq 降权成 nobody 后还要往里写
  ip netns exec "$LAB_NS" dnsmasq \
    --conf-file=/dev/null \
    --listen-address="198.51.100.$id" --bind-interfaces --port=53 \
    --no-resolv --no-hosts \
    --address="/which.test/198.18.0.$id" \
    --log-queries --log-facility="$log" \
    --user=nobody --group=nogroup \
    --pid-file="$LAB_RUN/dns$id.pid"
}

# 只停 pid 文件里记录的、确实是 dnsmasq 的那个进程
stop_dns() {
  local pidfile="$LAB_RUN/dns$1.pid" pid
  [ -f "$pidfile" ] || return 0
  pid=$(cat "$pidfile")
  if [ -n "$pid" ] && grep -q dnsmasq "/proc/$pid/comm" 2>/dev/null; then
    kill "$pid" || true
    for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  fi
  rm -f "$pidfile"
}

valid_id() { [[ " $IDS " == *" ${1:-} "* ]] || die "用法：sudo $0 stop|start <53|54|55>"; }

case "${1:-}" in
  up)
    ip netns list | grep -qw "$LAB_NS" || die "实验运营商没有运行，请先 sudo $(dirname "$0")/isp-up.sh"
    mkdir -p "$LAB_RUN"
    for id in $IDS; do stop_dns "$id"; start_dns "$id"; done
    # 两个命名空间各用自己的 resolv.conf（ip netns exec 会把 /etc/netns/<名字>/ 下的文件盖到 /etc 上）。
    # 否则 dig 读的是虚拟机自己的 /etc/resolv.conf：PPPoE 断开后它被还原成带 fe80::…%enp0s1 的版本，
    # 命名空间里没有 enp0s1，dig 直接报“parse of /etc/resolv.conf failed”。
    for n in lanpc isp; do
      mkdir -p "/etc/netns/$n"
      echo "nameserver 127.0.0.1" >"/etc/netns/$n/resolv.conf"
    done
    # PPPoE 服务端给客户端下发 DNS（新拨上的会话才生效）
    grep -qx "$MS_DNS" "$LAB_SERVER_OPTS" || echo "$MS_DNS" >>"$LAB_SERVER_OPTS"
    # 重启运营商 DHCP，确保带着 option 6
    stop_lab_dhcp; start_lab_dhcp
    info "就绪：上游 DNS 198.51.100.53（PPPoE）/ .54（DHCP）/ .55（备用、手动）"
    ;;
  down)
    for id in $IDS; do
      stop_dns "$id"
      ip netns list | grep -qw "$LAB_NS" && ip -n "$LAB_NS" addr del "198.51.100.$id/32" dev lo 2>/dev/null
    done
    [ -f "$LAB_SERVER_OPTS" ] && sed -i "/^$MS_DNS\$/d" "$LAB_SERVER_OPTS"
    rm -f /etc/netns/lanpc/resolv.conf /etc/netns/isp/resolv.conf
    rmdir /etc/netns/lanpc /etc/netns/isp /etc/netns 2>/dev/null || true
    info "已停止"
    ;;
  stop) valid_id "${2:-}"; stop_dns "$2"; info "198.51.100.$2 已停止" ;;
  start) valid_id "${2:-}"; stop_dns "$2"; start_dns "$2"; info "198.51.100.$2 已启动" ;;
  *) die "用法：sudo $0 up | down | stop <53|54|55> | start <53|54|55>" ;;
esac
