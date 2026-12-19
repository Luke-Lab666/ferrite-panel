#!/bin/bash
# 仅限 Debian 13 实验机。用临时用户和网络命名空间，外部网络及管理接口不可见。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ $EUID != 0 ]]; then
    grep -q '^13\.' /etc/debian_version
    export ORIGINAL_NET=$(readlink /proc/self/ns/net)
    export ORIGINAL_MOUNT=$(readlink /proc/self/ns/mnt)
    exec unshare -Urnm bash "$0" "$@"
fi
[[ -n ${ORIGINAL_NET:-} && "$ORIGINAL_NET" != "$(readlink /proc/self/ns/net)" ]]
[[ $(ip -o link | cut -d: -f2 | xargs) = lo ]]
[[ $(awk 'NR==1{print $2}' /proc/self/uid_map) != 0 ]]
[[ -n ${ORIGINAL_MOUNT:-} && "$ORIGINAL_MOUNT" != "$(readlink /proc/self/ns/mnt)" ]]
[[ -f "$1" ]]
mount --make-rprivate /
for path in /run /var/lib/ferrite /var/lib/misc /etc/ferrite; do
    mount -t tmpfs tmpfs "$path"
    [[ $(stat -f -c %T "$path") = tmpfs ]]
done
mount -t sysfs -o ro sysfs /sys
[[ $(ls /sys/class/net) = lo ]]
lab=$(mktemp -d)
kids=()
cleanup() {
    for pid in "${kids[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
    for name in router.nft clean.nft; do [[ ! -f "$lab/$name" ]] || unlink "$lab/$name"; done
    rmdir "$lab"
}
trap cleanup EXIT
cp "$1" "$lab/router.nft"
ip link set lo up
ip link add br-lan type bridge
ip link set br-lan up
for dev in lan0 wan0; do
    unshare -n sleep 150 &
    pid=$!
    kids+=("$pid")
    for i in {1..50}; do
        [[ $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/self/ns/net)" ]] && break
        sleep .02
    done
    [[ $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/self/ns/net)" ]]
    ip link add "$dev" type veth peer name peer0
    ip link set peer0 netns "$pid"
    ip link set "$dev" up
    nsenter -t "$pid" -n ip link set peer0 up
done
lan() { nsenter -t "${kids[0]}" -n "$@"; }
wan() { nsenter -t "${kids[1]}" -n "$@"; }
ip link set lan0 master br-lan
ip addr add 192.0.2.1/24 dev br-lan
ip addr add 198.51.100.1/24 dev wan0
ip -6 addr add 2001:db8:1::1/64 dev br-lan nodad
ip -6 addr add 2001:db8:2::1/64 dev wan0 nodad
lan ip addr add 192.0.2.2/24 dev peer0
lan ip -6 addr add 2001:db8:1::2/64 dev peer0 nodad
wan ip addr add 198.51.100.2/24 dev peer0
wan ip -6 addr add 2001:db8:2::2/64 dev peer0 nodad
lan ip route add 198.51.100.0/24 via 192.0.2.1
lan ip -6 route add 2001:db8:2::/64 via 2001:db8:1::1
wan ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1
# 默认出口指向完全隔离的对端，供只读链路观察验证。
ip route add default via 198.51.100.2 dev wan0
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
nft -c -f "$lab/router.nft"
nft -f "$lab/router.nft"
lan ping -q -W 2 -c 1 192.0.2.1 >/dev/null
lan ping -q -W 2 -c 3 -i .2 -s 56 198.51.100.2 >/dev/null
lan ping -6 -q -W 2 -c 2 -i .2 -s 56 2001:db8:2::2 >/dev/null
python3 - <<'PY'
import json,subprocess
def query(*args):
    return json.loads(subprocess.check_output(args))
rules=query('nft','-j','-a','list','table','inet','ferrite')['nftables']
seen={}
for entry in rules:
    s=entry.get("set",{})
    if s.get("name","").startswith("traffic_"):
        assert len(s["elem"])==1
        element=s["elem"][0]["elem"]
        seen[s["name"]]=(element["val"],element["counter"]["packets"],element["counter"]["bytes"])
for direction in ["up","down"]:
    assert seen["traffic_"+direction+"4"]==("192.0.2.2",3,252),seen
    assert seen["traffic_"+direction+"6"]==("2001:db8:1::2",2,208),seen
rows=query('ip','-j','neigh','show','dev','br-lan')
macs={r['lladdr'] for r in rows if r['dst'] in ('192.0.2.2','2001:db8:1::2')}
assert len(macs)==1
assert any(r.get('mac') in macs and r.get('ifname',r.get('dev'))=='lan0' for r in query('bridge','-j','fdb','show','br','br-lan'))
print("双栈上下行计数与桥端口核对通过，访问路由器自身未计入")
PY
if [[ ${2:-} = --rule-stats ]]; then
    wan ip route add 192.0.2.0/24 via 198.51.100.1
    export RULE_STATS_WAN="${kids[1]}"
fi
if [[ ${2:-} = --panel || ${2:-} = --policy || ${2:-} = --rule-stats ]]; then
    cp "$lab/router.nft" /etc/ferrite/firewall.nft
    python3 "$(dirname "$0")/traffic-panel.py" "${kids[0]}" "$2"
fi
nft -f "$lab/router.nft"
nft -j list table inet ferrite | python3 -c 'import sys,json; assert not any(s.get("set",{}).get("elem") for s in json.load(sys.stdin)["nftables"] if s.get("set",{}).get("name","").startswith("traffic_"))'
echo "重新加载后计数器已清空"
