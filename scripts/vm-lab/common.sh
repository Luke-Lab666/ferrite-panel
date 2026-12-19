# Ferrite 虚拟机实验脚本的公共部分（被其他脚本 source，不单独运行）
# 安全闸门：不是 root、不在虚拟机里、不是 Debian，一律拒绝执行。

set -euo pipefail

LAB_NS=isp                 # 模拟“运营商”的网络命名空间
LAB_WAN=wan0               # 路由器这一侧的 WAN 网卡（交给 Ferrite 管）
LAB_ISP=isp0               # 运营商那一侧（在 isp 命名空间里）
LAB_ISP_ADDR=192.0.2.1/24  # 运营商侧地址（TEST-NET-1 文档专用网段，不会和真实网络冲突）
LAB_PPP_LOCAL=10.64.0.1    # PPPoE 服务端地址
LAB_PPP_POOL=10.64.0.100   # PPPoE 分给客户端的第一个地址
LAB_PPP_USER=ferrite-test
LAB_PPP_PASS=lab-pass-123
LAB_RUN=/run/ferrite-lab
LAB_SERVER_OPTS=/etc/ppp/ferrite-lab-server-options
# LAN 实验：路由器这一侧的 lan0 挂到 br-lan；另一头 pc0 在 lanpc 命名空间里，扮演一台局域网电脑
LAB_LAN=lan0
LAB_PC_NS=lanpc
LAB_PC=pc0
LAB_PC_MAC=02:00:00:00:50:10   # 固定 MAC，方便测静态分配
LAB_PC_HOST=lab-pc
# 防火墙实验：假外网服务器（在 isp 命名空间里，文档专用网段 198.51.100.0/24，不会和真实网络冲突）
LAB_INET=198.51.100.1
LAB_PC_IP=192.168.50.10        # 局域网电脑的固定地址（LAN 静态分配）
LAB_FWD_TCP=8080               # 端口转发实验：WAN:8080/tcp → 局域网电脑:80
LAB_FWD_UDP=9053               # WAN:9053/udp → 局域网电脑:9053
LAB_MARK_BEGIN="# >>> ferrite-lab（实验用，isp-down.sh --purge 会删除）"
LAB_MARK_END="# <<< ferrite-lab"

die() { echo "错误：$*" >&2; exit 1; }
info() { echo "==> $*"; }

require_lab_vm() {
  [ "$(id -u)" -eq 0 ] || die "请用 root 运行（sudo $0）"
  if ! systemd-detect-virt --vm --quiet; then
    die "没有检测到虚拟机环境。这些脚本只允许在虚拟机里运行，绝不在真实路由器/电脑上运行。"
  fi
  grep -q '^ID=debian' /etc/os-release || die "这些脚本只为 Debian 13 编写"
}

# 在 isp 命名空间里启动 DHCP 服务（isp-up.sh、dhcp-server.sh 共用）
# option 121（无类别静态路由）：让 WAN 用 DHCP 时，去假外网 198.51.100.0/24 的流量走 wan0，
# 而不是走虚拟机的管理网卡 enp0s1。按 RFC 3442 有 121 时客户端会忽略 router 选项，所以默认路由也写进 121。
# option 6（DNS）：198.51.100.54 是 dns-lab.sh 起的假上游 DNS（没起的话只是查不通，不影响别的实验）。
start_lab_dhcp() {
  mkdir -p "$LAB_RUN"
  ip netns exec "$LAB_NS" dnsmasq \
    --conf-file=/dev/null \
    --port=0 \
    --interface="$LAB_ISP" --bind-interfaces \
    --dhcp-range=192.0.2.100,192.0.2.150,255.255.255.0,1h \
    --dhcp-option=option:router,192.0.2.1 \
    --dhcp-option=121,198.51.100.0/24,192.0.2.1,0.0.0.0/0,192.0.2.1 \
    --dhcp-option=option:dns-server,198.51.100.54 \
    --leasefile-ro \
    --user=nobody --group=nogroup \
    --pid-file="$LAB_RUN/dnsmasq.pid"
}

# 只停 pid 文件里记录的、确实是 dnsmasq 的那个进程
stop_lab_dhcp() {
  local pidfile="$LAB_RUN/dnsmasq.pid" pid
  [ -f "$pidfile" ] || return 0
  pid=$(cat "$pidfile")
  if [ -n "$pid" ] && grep -q dnsmasq "/proc/$pid/comm" 2>/dev/null; then
    kill "$pid" || true
    # 等它真正退出、放开 67 端口，否则紧接着重启会绑定失败
    for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  fi
  rm -f "$pidfile"
}
