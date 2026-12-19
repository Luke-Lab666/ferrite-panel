#!/bin/bash
# 仅在 Debian 13 实验机由普通用户执行。执行前核对隔离条件和恢复步骤。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ $EUID != 0 ]]; then
    grep -q '^13\.' /etc/debian_version
    export ORIGINAL_NET=$(readlink /proc/self/ns/net)
    export ORIGINAL_MOUNT=$(readlink /proc/self/ns/mnt)
    exec unshare -Urnm bash "$0" "$@"
fi
[[ -n ${ORIGINAL_NET:-} && "$ORIGINAL_NET" != "$(readlink /proc/self/ns/net)" ]]
[[ -n ${ORIGINAL_MOUNT:-} && "$ORIGINAL_MOUNT" != "$(readlink /proc/self/ns/mnt)" ]]
[[ $(awk 'NR==1{print $2}' /proc/self/uid_map) != 0 ]]
[[ $(ip -o link | cut -d: -f2 | xargs) = lo && -f "$1" ]]
mount --make-rprivate /
mount -t tmpfs tmpfs /run
mount -t sysfs -o ro sysfs /sys
[[ $(stat -f -c %T /run) = tmpfs && $(ls /sys/class/net) = lo ]]
lab=/run/guest-lab
mkdir "$lab"
kids=()
cleanup(){
    for pid in "${kids[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'echo "访客实验未通过，脚本第 $LINENO 行" >&2' ERR
python3 - "$1" "$lab" <<'PY'
import json, pathlib, sys
config=json.loads(pathlib.Path(sys.argv[1]).read_text())
for name in ('main.nft','guest.nft','guest-dhcp.conf','ferrite-guest.service','ferrite-guest-link.service','09-ferrite-guest.network'):
    (pathlib.Path(sys.argv[2])/name).write_text(config[name])
assert 'Address=192.168.77.1/24\n' in config['09-ferrite-guest.network']
assert 'ExecStart=/usr/sbin/ip link add link lan0 name fg-guest type vlan id 33\nExecStart=/usr/sbin/ip link set dev fg-guest alias ferrite-guest-v1\n' in config['ferrite-guest-link.service']
PY
cd "$lab"
dnsmasq --test --conf-file="$lab/guest-dhcp.conf"
ip link set lo up
ip link add br-lan type bridge
ip link set br-lan up
for dev in lan0 lan1 wan0; do
    unshare -n sleep 120 &
    pid=$!
    kids+=("$pid")
    for i in {1..50}; do
        [[ "$(readlink /proc/$pid/ns/net)" != "$(readlink /proc/self/ns/net)" ]] && break
        sleep .02
    done
    [[ "$(readlink /proc/$pid/ns/net)" != "$(readlink /proc/self/ns/net)" ]]
    ip link add "$dev" type veth peer name peer0
    ip link set peer0 netns "$pid"
    ip link set "$dev" up
    nsenter -t "$pid" -n ip link set peer0 up
done
trunk(){ nsenter -t "${kids[0]}" -n "$@"; }
lan(){ nsenter -t "${kids[1]}" -n "$@"; }
wan(){ nsenter -t "${kids[2]}" -n "$@"; }
ip link set lan0 master br-lan
ip link set lan1 master br-lan
ip addr add 192.0.2.1/24 dev br-lan
ip addr add 198.51.100.1/24 dev wan0
trunk ip addr add 192.0.2.3/24 dev peer0
lan ip addr add 192.0.2.2/24 dev peer0
lan ip route add default via 192.0.2.1
wan ip addr add 198.51.100.2/24 dev peer0
# 两个模拟地址只存在于空网络空间的 WAN 对端，无物理出口。
wan ip addr add 1.1.1.1/32 dev peer0
wan ip addr add 100.65.0.9/32 dev peer0
ip route add default via 198.51.100.2 dev wan0
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
nft -f main.nft
tc qdisc add dev wan0 root handle 55: fq_codel
queue=$(tc qdisc show dev wan0)
main_ok(){
    lan ping -q -W 1 -c 1 1.1.1.1 >/dev/null
    trunk ping -q -W 1 -c 1 192.0.2.2 >/dev/null
    lan ping -q -W 1 -c 1 192.0.2.1 >/dev/null
    [[ "$(tc qdisc show dev wan0)" = "$queue" ]]
}
main_ok
lan ping -q -W 1 -c 1 100.65.0.9 >/dev/null
nft -j -a list table inet ferrite >before.json
for side in trunk lan; do
    "$side" ip link add link peer0 name tag33 type vlan id 33
    "$side" ip link set tag33 up
done
lan ip addr add 192.168.77.222/24 dev tag33
trunk ip addr add 192.168.77.223/24 dev tag33
# 正向对照，原始透明网桥能传递此标签。
trunk ping -q -W 1 -c 1 192.168.77.222 >/dev/null
trunk ip addr del 192.168.77.223/24 dev tag33
nft -c -f guest.nft
nft -f guest.nft
ip link add link lan0 name fg-guest type vlan id 33
ip link set dev fg-guest alias ferrite-guest-v1
[[ $(cat /sys/class/net/fg-guest/ifalias) = ferrite-guest-v1 ]]
ip addr add 192.168.77.1/24 dev fg-guest
ip link set fg-guest up
ip -j -d link show dev fg-guest | python3 -c 'import json,sys; a=json.load(sys.stdin)[0]; assert a["link"]=="lan0" and a["linkinfo"]["info_data"]["id"]==33'
dnsmasq --no-daemon --no-ping --conf-file="$lab/guest-dhcp.conf" \
    --dhcp-leasefile="$lab/leases" --pid-file="$lab/dhcp.pid" --log-facility=- >dhcp.log 2>&1 &
dhcp=$!
kids+=("$dhcp")
sleep .4
kill -0 "$dhcp" || { tail -4 dhcp.log; exit 1; }
cat >lease.sh <<'SH'
#!/bin/sh
if [ "$1" = bound ]; then
    printf '%s %s %s\n' "$ip" "$router" "$dns" >/run/guest-lab/lease
fi
SH
chmod 700 lease.sh
trunk busybox udhcpc -q -n -t 3 -T 2 -i tag33 -s "$lab/lease.sh" >/dev/null 2>&1
read -r client gateway resolver <lease
[[ $client =~ ^192\.168\.77\.([2-4][0-9]|50)$ && "$gateway" = 192.168.77.1 && "$resolver" = 1.1.1.1 ]]
trunk ip addr add "$client/24" dev tag33
trunk ip route add default via 192.168.77.1 dev tag33
trunk ping -q -I tag33 -c 2 -W 1 1.1.1.1 >/dev/null
echo "访客 DHCP、网关、公网 DNS 下发及模拟外网往返通过"
blocked(){
    local code=0
    "$@" >/dev/null 2>&1 || code=$?
    [[ $code = 1 ]] || { echo "隔离检查失败，返回 $code"; exit 1; }
}
blocked trunk ping -q -I tag33 -W 1 -c 1 192.168.77.1
blocked trunk ping -q -I tag33 -W 1 -c 1 192.168.77.222
blocked lan ping -q -I tag33 -W 1 -c 1 "$client"
blocked trunk ping -q -I tag33 -W 1 -c 1 100.65.0.9
# 确保测试主网目的时不走同一终端的未打标签接口。
trunk ip route add 192.0.2.2/32 via 192.168.77.1 dev tag33
blocked trunk ping -q -I tag33 -W 1 -c 1 192.0.2.2
trunk ip route del 192.0.2.2/32
lan ip addr del 192.168.77.222/24 dev tag33
blocked lan ping -q -W 1 -c 1 "$client"
ip -6 addr add 2001:db8:33::1/64 dev fg-guest nodad
trunk ip -6 addr add 2001:db8:33::2/64 dev tag33 nodad
trunk ip -6 route add default via 2001:db8:33::1 dev tag33
blocked trunk ping -6 -q -W 1 -c 1 2001:db8:33::1
main_ok
echo "标签不串口、路由器访问限制、主网双向隔离、共享地址限制、IPv6 阻断通过"
kill "$dhcp"
wait "$dhcp" || true
unset 'kids[3]'
ip link delete dev fg-guest
python3 - <<'PY'
import json,subprocess
def table():
    return json.loads(subprocess.check_output(['nft','-j','-a','list','table','inet','ferrite']))['nftables']
def main_handles(rows):
    return {e['rule']['handle'] for e in rows if 'rule' in e}
def packets(rows):
    return sum(e['elem']['counter']['packets'] for i in rows for e in i.get('set',{}).get('elem',[]) if 'elem' in e)
before=json.load(open('before.json'))['nftables']
lines=[]
for item in table():
    r=item.get('rule',{})
    if r.get('comment') in ('ferrite-guest-v1-dhcp','ferrite-guest-v1-wan'):
        assert r['chain'] in ('input','forward') and 'fg-guest' in str(r['expr'])
        lines.append('delete rule inet ferrite %s handle %d'%(r['chain'],r['handle']))
assert len(lines)==2
lines.extend(['delete table inet ferrite_guest','delete table bridge ferrite_guest'])
subprocess.run(['nft','-f','-'],input='\n'.join(lines)+'\n',text=True,check=True)
after=table()
assert main_handles(before)==main_handles(after) and packets(after)>packets(before)>0
PY
main_ok
echo "停用后主表句柄不变、计数增长，外部队列及主网保持正常"
