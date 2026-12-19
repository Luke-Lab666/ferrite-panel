#!/bin/sh
# lan-client.sh 用的 udhcpc 回调：拿到地址就加到网卡上（不删别的地址，方便测“新旧地址并存”）。
# 放在代码目录里而不是 /run：Debian 的 /run 挂载了 noexec，放那里 udhcpc 执行不了。
case "$1" in
  bound|renew)
    ip addr add "$ip/${mask:-24}" dev "$interface" 2>/dev/null
    # 只在 lanpc 命名空间里生效：让“局域网电脑”经路由器上外网（防火墙 NAT 实验用）
    [ -n "${router:-}" ] && ip route replace default via "${router%% *}" dev "$interface"
    echo "拿到地址 $ip/${mask:-24}，路由器 ${router:-无}，DNS ${dns:-无}"
    ;;
  leasefail|nak) echo "没有拿到地址（$1）" ;;
esac
exit 0
