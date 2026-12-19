#!/usr/bin/env python3
"""IPv6 第 0 步：可行性验证（只在实验虚拟机里以 root 运行）。

要验证的事：
- pppd 加 +ipv6 后，systemd-networkd 能不能接管 pppd 建的 pppoe-wan 跑 DHCPv6，拿到前缀（/60、/56、/64），
  同时**不弄丢 pppd 配的 IPv4**（地址、默认路由）；
- networkd 的 DHCPPrefixDelegation 能不能给 br-lan 分 /64；
- radvd 在 br-lan 通告前缀 + RDNSS + MTU，局域网电脑 SLAAC 拿到地址，通 IPv6 外网，外面主动连不进来；
- 重拨换前缀：br-lan 换成新前缀；radvd 把旧前缀以“首选寿命 0”通告后，局域网电脑的旧地址变成弃用；
- 不给前缀：IPv4 不受影响。

改动全部是临时的：networkd 文件和 pppd 的启动参数放在 /run（重启就没了），实验用的 pppd 服务端选项先备份后恢复，
防火墙只临时插一条放行 DHCPv6 回包的规则。结束时全部恢复并重拨回只有 IPv4 的状态。

用法：sudo python3 v6-spike.py
结果摘要写到 /home/lab/v6-spike-result.txt，过程写到 /home/lab/v6-spike.log。
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = "/home/lab"
DETAIL, RESULT = f"{HOME}/v6-spike.log", f"{HOME}/v6-spike-result.txt"
RUN = "/run/ferrite-v6spike"
PD_STATE, PD_LOG = f"{RUN}/pd-state.json", f"{RUN}/pd-requests.jsonl"
NET_RUN = "/run/systemd/network"
WAN6_NET = f"{NET_RUN}/05-v6spike-pppoe-wan.network"
LAN_DROPIN_DIR = f"{NET_RUN}/21-ferrite-lan-bridge.network.d"
LAN_DROPIN = f"{LAN_DROPIN_DIR}/v6spike.conf"
NETWORKD_CONF = "/run/systemd/networkd.conf.d/v6spike.conf"
PPP_DROPIN_DIR = "/run/systemd/system/ferrite-pppoe.service.d"
PPP_DROPIN = f"{PPP_DROPIN_DIR}/v6spike.conf"
SERVER_OPTS = "/etc/ppp/ferrite-lab-server-options"
ISP_HOST6 = "2001:db8:ffff::1"
ULA = "fd12:3456:789a:1::1"
V4_INET = "198.51.100.1"
P60A, P60B, P56, P64 = "2001:db8:10:10::/60", "2001:db8:10:20::/60", "2001:db8:10:100::/56", "2001:db8:10:3000::/64"

results: list[tuple[bool, str, str]] = []
procs: dict[str, subprocess.Popen] = {}


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(DETAIL, "a") as f:
        f.write(line + "\n")


def check(name: str, ok: bool, detail: str = "") -> bool:
    results.append((ok, name, detail))
    log(f"{'通过' if ok else '失败'}  {name}  {detail[:300]}")
    return ok


def sh(cmd: str, timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired:
        return 124, "超时"


def write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def wait(pred, timeout: float, step: float = 1.0):
    end = time.time() + timeout
    while True:
        v = pred()
        if v or time.time() > end:
            return v
        time.sleep(step)


def wan4() -> str | None:
    m = re.search(r"inet (10\.64\.\d+\.\d+)", sh("ip -4 addr show dev pppoe-wan")[1])
    return m.group(1) if m else None


def v4_ok() -> tuple[bool, str]:
    """IPv4 是否完好：pppoe-wan 有 10.64.x、默认路由走它、能 ping 通假外网"""
    a = wan4()
    r = sh("ip -4 route show default")[1]
    p = sh(f"ping -c 3 -W 2 -I pppoe-wan {V4_INET}")[0] == 0
    return bool(a) and "pppoe-wan" in r and p, f"地址={a} 默认路由={r!r} ping={p}"


def lan_globals() -> list[str]:
    out = sh("ip -6 addr show dev br-lan scope global")[1]
    return re.findall(r"inet6 ([0-9a-f:]+)/64", out)


def pc_addrs() -> list[tuple[str, bool]]:
    """局域网电脑 pc0 的全局地址：(地址, 是否已弃用)"""
    out = sh("ip -n lanpc -6 addr show dev pc0 scope global")[1]
    res = []
    for m in re.finditer(r"inet6 ([0-9a-f:]+)/64[^\n]*\n\s+valid_lft (\S+) preferred_lft (\S+)", out):
        res.append((m.group(1), m.group(3) == "0sec" or "deprecated" in out.split(m.group(1))[1].split("\n")[0]))
    return res


def in_net(a: str, net: str) -> bool:
    return ipaddress.IPv6Address(a) in ipaddress.IPv6Network(net)


def first64(net: str) -> str:
    return str(next(ipaddress.IPv6Network(net).subnets(new_prefix=64)))


def set_pd(pd: str | None) -> None:
    write(PD_STATE, json.dumps({"pd": pd}))


def redial(why: str) -> bool:
    log(f"重拨 PPPoE（{why}）")
    sh("systemctl restart ferrite-pppoe.service", 30)
    a = wait(wan4, 60)
    if procs.get("isp-radvd"):
        time.sleep(2)
        procs["isp-radvd"].send_signal(signal.SIGHUP)  # 运营商侧 ppp0 重建了，让 radvd 重新认网卡
    return bool(a)


def lan_radvd(current: str, old: list[str]) -> None:
    """渲染并（重新）加载 br-lan 上的 radvd：当前前缀正常寿命，旧前缀首选寿命 0（立刻弃用）"""
    blocks = [f"  prefix {current} {{ AdvOnLink on; AdvAutonomous on; AdvPreferredLifetime 3600; AdvValidLifetime 86400; }};"]
    blocks += [f"  prefix {o} {{ AdvOnLink on; AdvAutonomous on; AdvPreferredLifetime 0; AdvValidLifetime 7200; }};" for o in old]
    blocks.append("  prefix fd12:3456:789a:1::/64 { AdvOnLink on; AdvAutonomous on; };")
    conf = ("interface br-lan {\n  AdvSendAdvert on;\n  MinRtrAdvInterval 3;\n  MaxRtrAdvInterval 10;\n  AdvLinkMTU 1492;\n"
            + "\n".join(blocks) + f"\n  RDNSS {ULA} {{ }};\n}};\n")
    write(f"{RUN}/lan-radvd.conf", conf)
    rc, out = sh(f"radvd --configtest -C {RUN}/lan-radvd.conf")
    check(f"radvd 配置预检通过（{current}{' + 旧前缀' if old else ''}）", rc == 0, out)
    p = procs.get("lan-radvd")
    if p and p.poll() is None:
        p.send_signal(signal.SIGHUP)
    else:
        procs["lan-radvd"] = subprocess.Popen(["radvd", "-n", "-C", f"{RUN}/lan-radvd.conf", "-p", f"{RUN}/lan-radvd.pid", "-m", "stderr"],
                                              stdout=open(f"{RUN}/lan-radvd.log", "a"), stderr=subprocess.STDOUT)


# ───────────── 准备 / 恢复 ─────────────

saved: dict[str, str] = {}


def prepare(keep_variant: str) -> None:
    """keep_variant："keep" = 只用 KeepConfiguration；"foreign" = 再加 ManageForeignRoutes=no"""
    os.makedirs(RUN, exist_ok=True)
    saved["opts"] = open(SERVER_OPTS).read()
    if "+ipv6" not in saved["opts"]:
        with open(SERVER_OPTS, "a") as f:
            f.write("+ipv6\n")
    saved["fwd"] = open("/proc/sys/net/ipv6/conf/all/forwarding").read().strip()
    saved["isp_fwd"] = sh("ip netns exec isp cat /proc/sys/net/ipv6/conf/all/forwarding")[1]
    sh("echo 1 > /proc/sys/net/ipv6/conf/all/forwarding")
    sh("ip netns exec isp sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'")
    sh(f"ip -n isp addr add {ISP_HOST6}/128 dev lo")
    # 假外网 IPv4 主机只在防火墙实验时才有：没有就临时加上，结束时删掉
    saved["inet4_added"] = "1" if V4_INET not in sh("ip -n isp -4 addr show dev lo")[1] else ""
    if saved["inet4_added"]:
        sh(f"ip -n isp addr add {V4_INET}/32 dev lo")
    ok, d = v4_ok()
    check("准备：改动前 IPv4 基线正常（能 ping 通假外网）", ok, d)
    # 防火墙：临时放行 DHCPv6 回包（正式代码里会写进规则）
    if sh("nft list table inet ferrite")[0] == 0:
        sh('nft insert rule inet ferrite input ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept comment "v6spike"')
    write(PPP_DROPIN, "[Service]\nExecStart=\nExecStart=/usr/sbin/pppd call ferrite-wan nodetach +ipv6\n")
    write(WAN6_NET, "[Match]\nName=pppoe-wan\n\n[Network]\nDHCP=ipv6\nIPv6AcceptRA=yes\nLinkLocalAddressing=ipv6\nKeepConfiguration=yes\n\n"
                    "[DHCPv6]\nWithoutRA=solicit\nUseDNS=no\n\n[IPv6AcceptRA]\nUseDNS=no\nDHCPv6Client=yes\nRouteMetric=100\n")
    write(LAN_DROPIN, f"[Network]\nDHCPPrefixDelegation=yes\nIPv6SendRA=no\nAddress={ULA}/64\n\n"
                      "[DHCPPrefixDelegation]\nUplinkInterface=pppoe-wan\nSubnetId=0\nAnnounce=no\nAssign=yes\nToken=::1\n")
    if keep_variant == "foreign":
        write(NETWORKD_CONF, "[Network]\nManageForeignRoutes=no\nManageForeignRoutingPolicyRules=no\n")
    set_pd(P60A)
    procs["pd"] = subprocess.Popen(["ip", "netns", "exec", "isp", "python3", f"{HERE}/pd-fake.py", PD_STATE, PD_LOG],
                                   stdout=open(f"{RUN}/pd-fake.out", "a"), stderr=subprocess.STDOUT)
    write(f"{RUN}/isp-radvd.conf", "interface ppp0 {\n  AdvSendAdvert on;\n  IgnoreIfMissing on;\n  AdvManagedFlag on;\n  AdvOtherConfigFlag on;\n"
                                   "  MinRtrAdvInterval 3;\n  MaxRtrAdvInterval 10;\n  AdvDefaultLifetime 1800;\n};\n")
    procs["isp-radvd"] = subprocess.Popen(["ip", "netns", "exec", "isp", "radvd", "-n", "-C", f"{RUN}/isp-radvd.conf", "-p", f"{RUN}/isp-radvd.pid", "-m", "stderr"],
                                          stdout=open(f"{RUN}/isp-radvd.log", "a"), stderr=subprocess.STDOUT)
    sh("systemctl daemon-reload")
    if keep_variant == "foreign":
        sh("systemctl restart systemd-networkd", 30)
    else:
        sh("networkctl reload", 30)


def restore() -> None:
    log("──── 恢复")
    p = procs.pop("lan-radvd", None)
    if p and p.poll() is None:
        p.terminate()  # radvd 退出时会发一次路由器寿命 0 的 RA
        p.wait(10)
    for f in [WAN6_NET, LAN_DROPIN, NETWORKD_CONF, PPP_DROPIN]:
        if os.path.exists(f):
            os.remove(f)
    for d in [LAN_DROPIN_DIR, PPP_DROPIN_DIR, os.path.dirname(NETWORKD_CONF)]:
        if os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)
    if "opts" in saved:
        write(SERVER_OPTS, saved["opts"])
    sh("systemctl daemon-reload")
    sh("systemctl restart systemd-networkd", 30)
    redial("回到只有 IPv4")
    for k in ["isp-radvd", "pd"]:
        p = procs.pop(k, None)
        if p and p.poll() is None:
            p.terminate()
            p.wait(10)
    sh("pkill -f pd-fake.py")
    sh(f"ip -n isp addr del {ISP_HOST6}/128 dev lo")
    out = sh("nft -a list chain inet ferrite input")[1]
    for h in re.findall(r'comment "v6spike" # handle (\d+)', out):
        sh(f"nft delete rule inet ferrite input handle {h}")
    if "fwd" in saved:
        sh(f"echo {saved['fwd']} > /proc/sys/net/ipv6/conf/all/forwarding")
    if saved.get("isp_fwd") in ("0", "1"):
        sh(f"ip netns exec isp sh -c 'echo {saved['isp_fwd']} > /proc/sys/net/ipv6/conf/all/forwarding'")
    sh("ip -6 addr flush dev br-lan scope global")  # 验证前 br-lan 上没有全局地址（只有 fe80）
    # 验证时加过的前缀路由（含不可达路由）：只删测试网段 2001:db8:10::/48 和测试 ULA 的
    for line in sh("ip -6 route show")[1].splitlines() + sh("ip -6 route show type unreachable")[1].splitlines():
        dst = line.split()[1] if line.startswith("unreachable") else line.split()[0]
        if dst.startswith("2001:db8:10:") or dst.startswith("fd12:3456:789a:"):
            sh(f"ip -6 route del {'unreachable ' if line.startswith('unreachable') else ''}{dst}" + ("" if line.startswith("unreachable") else f" dev {line.split(' dev ')[1].split()[0]}"))
    sh("ip -n lanpc -6 addr flush dev pc0 scope global")
    sh("ip -n lanpc -6 route flush dev pc0 proto ra")
    time.sleep(3)
    ok, d = v4_ok()
    check("恢复：PPPoE 回到只有 IPv4，IPv4 正常", ok, d)
    if saved.get("inet4_added"):
        sh(f"ip -n isp addr del {V4_INET}/32 dev lo")
    check("恢复：br-lan 上没有公网 / ULA 地址", not lan_globals() and ULA not in sh("ip -6 addr show dev br-lan")[1], str(lan_globals()))
    left = sh("ps -eo args | grep -E '[r]advd|[p]d-fake'")[1]
    check("恢复：没有残留的 radvd、假 PD 服务器", not left, left)
    left = [x for x in sh("ip -6 route show table all")[1].splitlines() if "2001:db8:10:" in x or "fd12:3456:789a:" in x]
    check("恢复：没有残留的测试前缀路由", not left, str(left))
    check("恢复：防火墙临时规则已删、IPv6 转发恢复原值",
          "v6spike" not in sh("nft list ruleset")[1] and open("/proc/sys/net/ipv6/conf/all/forwarding").read().strip() == saved.get("fwd", "0"))
    check("恢复：实验 PPPoE 服务端选项已还原", open(SERVER_OPTS).read() == saved.get("opts"))


# ───────────── 各步 ─────────────


def pd_given(pd: str, since: float) -> bool:
    try:
        lines = [json.loads(x) for x in open(PD_LOG)]
    except OSError:
        return False
    return any(x["t"] >= since and x["type"] in ("request", "renew", "rebind") and x["pd"] == pd for x in lines)


def wan6_up(pd: str, since: float) -> bool:
    """拿到了这个前缀：假服务器给出过、networkd 加了不可达路由、br-lan 上有子网 0 的 ::1"""
    want = str(ipaddress.IPv6Network(first64(pd))[1])
    # 整个 /64 都给了局域网时 networkd 不加不可达路由（没有剩下的子网要挡）
    unreach = ipaddress.IPv6Network(pd).prefixlen == 64 or f"unreachable {pd}" in sh("ip -6 route show")[1]
    return pd_given(pd, since) and unreach and want in lan_globals()


def step_takeover() -> str:
    log("──── S1 networkd 接管 pppoe-wan 跑 DHCPv6（/60），IPv4 不能丢")
    variant = "keep"
    prepare(variant)
    t = time.time()
    check("S1：加 +ipv6 重拨成功（有 IPv4 地址）", redial("加 +ipv6"), str(wan4()))
    ll = wait(lambda: re.search(r"inet6 (fe80::\S+)", sh("ip -6 addr show dev pppoe-wan")[1]), 20)
    check("S1：pppoe-wan 有链路本地地址（IPv6CP 协商成功）", bool(ll), ll.group(1) if ll else sh("ip addr show dev pppoe-wan")[1])
    got = wait(lambda: wan6_up(P60A, t), 45)
    time.sleep(5)
    ok, d = v4_ok()
    if not ok:
        check("S1：只用 KeepConfiguration=yes 时 IPv4 完好", False, d)
        log("改用 ManageForeignRoutes=no 再试")
        variant = "foreign"
        write(NETWORKD_CONF, "[Network]\nManageForeignRoutes=no\nManageForeignRoutingPolicyRules=no\n")
        sh("systemctl restart systemd-networkd", 30)
        t = time.time()
        redial("换方案后")
        got = wait(lambda: wan6_up(P60A, t), 45)
        time.sleep(5)
        ok, d = v4_ok()
    check(f"S1：networkd 接管后 IPv4 地址、默认路由、连通都完好（方案：{variant}）", ok, d)
    check("S1：拿到 /60 前缀，br-lan 分到子网 0 的 /64（::1）", bool(got),
          f"br-lan={lan_globals()} 路由={sh('ip -6 route show type unreachable')[1]!r} 假服务器={sh(f'tail -3 {PD_LOG}')[1]}")
    r6 = wait(lambda: "dev pppoe-wan" in sh("ip -6 route show default")[1], 20)
    check("S1：IPv6 默认路由走 pppoe-wan（来自运营商 RA）", bool(r6), sh("ip -6 route show default")[1])
    check("S1：路由器自己能 ping 通外网 IPv6 主机", sh(f"ping -6 -c 3 -W 2 {ISP_HOST6}")[0] == 0)
    sh("networkctl reload", 30)
    sh("networkctl reconfigure pppoe-wan br-lan", 30)
    time.sleep(8)
    ok, d = v4_ok()
    check("S1：networkctl reload / reconfigure 之后 IPv4 仍完好", ok, d)
    check("S1：reconfigure 之后前缀仍在", wait(lambda: str(ipaddress.IPv6Network(first64(P60A))[1]) in lan_globals(), 30) is True, str(lan_globals()))
    log("networkd 看到的 DHCPv6 信息：" + sh("networkctl status pppoe-wan --no-pager")[1][:1500])
    return variant


def step_lan() -> None:
    log("──── S2 radvd 在 br-lan 通告前缀 + RDNSS + MTU，局域网电脑 SLAAC")
    net = first64(P60A)
    lan_radvd(net, [])
    a = wait(lambda: [x for x, dep in pc_addrs() if in_net(x, net) and not dep], 40)
    check("S2：局域网电脑通过 SLAAC 拿到公网前缀里的地址", bool(a), str(pc_addrs()))
    check("S2：局域网电脑也拿到 ULA 地址", wait(lambda: any(in_net(x, "fd12:3456:789a:1::/64") for x, _ in pc_addrs()), 20) is True, str(pc_addrs()))
    ra = sh("ip netns exec lanpc rdisc6 -1 -w 3000 pc0", 20)[1]
    check("S2：RA 里的 RDNSS 是路由器的 ULA 地址", re.search(rf"Recursive DNS server\s*:\s*{ULA}", ra) is not None, ra)
    check("S2：RA 里的 MTU 是 1492", re.search(r"MTU\s*:\s*1492", ra) is not None, ra)
    many = sh("ip netns exec lanpc rdisc6 -m -w 4000 pc0", 30)[1]
    srcs = set(re.findall(r"from (fe80::[0-9a-f:]+)", many))
    check("S2：局域网里只有一个 RA 来源", len(srcs) == 1, str(srcs))
    check("S2：局域网电脑能 ping 通外网 IPv6 主机", sh(f"ip netns exec lanpc ping -6 -c 3 -W 2 {ISP_HOST6}")[0] == 0)
    if a:
        check("S2：外网主动 ping 局域网电脑不通（转发默认拒绝）", sh(f"ip netns exec isp ping -6 -c 2 -W 2 {a[0]}")[0] != 0)


def step_lengths() -> None:
    log("──── S3 /56、/64 也能正确识别")
    for pd in [P56, P64]:
        set_pd(pd)
        t = time.time()
        redial(f"换成 {pd}")
        got = wait(lambda: wan6_up(pd, t), 45)
        check(f"S3：{pd} → br-lan 分到 {first64(pd)}", bool(got), f"br-lan={lan_globals()} 路由={sh('ip -6 route show type unreachable')[1]!r}")
        ok, d = v4_ok()
        check(f"S3：{pd} 时 IPv4 完好", ok, d)


def step_rotate() -> None:
    log("──── S4 重拨换前缀：旧前缀弃用")
    set_pd(P60A)
    t = time.time()
    redial("回到 /60 A")
    wait(lambda: wan6_up(P60A, t), 45)
    old, new = first64(P60A), first64(P60B)
    lan_radvd(old, [])
    wait(lambda: [x for x, dep in pc_addrs() if in_net(x, old) and not dep], 40)
    set_pd(P60B)
    t = time.time()
    redial("运营商换前缀")
    got = wait(lambda: wan6_up(P60B, t), 45)
    check("S4：重拨后 br-lan 换成新前缀", bool(got), str(lan_globals()))
    check("S4：br-lan 上旧前缀的地址已被 networkd 删掉", not any(in_net(x, old) for x in lan_globals()), str(lan_globals()))
    lan_radvd(new, [old])
    n = wait(lambda: [x for x, dep in pc_addrs() if in_net(x, new) and not dep], 40)
    check("S4：局域网电脑拿到新前缀的地址", bool(n), str(pc_addrs()))
    d = wait(lambda: [x for x, dep in pc_addrs() if in_net(x, old) and dep], 30)
    check("S4：局域网电脑上旧前缀的地址已弃用（首选寿命 0）", bool(d), sh("ip -n lanpc -6 addr show dev pc0 scope global")[1])
    check("S4：换前缀后局域网电脑仍能 ping 通外网 IPv6 主机", sh(f"ip netns exec lanpc ping -6 -c 3 -W 2 {ISP_HOST6}")[0] == 0)


def step_nopd() -> None:
    log("──── S5 运营商不给前缀：IPv4 不受影响")
    set_pd(None)
    t = time.time()
    check("S5：不给前缀时 PPPoE 照样拨通", redial("运营商不给前缀"), str(wan4()))
    time.sleep(15)
    try:
        lines = [json.loads(x) for x in open(PD_LOG)]
    except OSError:
        lines = []
    check("S5：假服务器确实回了“没有前缀”", any(x["t"] >= t and x["type"] in ("request", "solicit") and x["pd"] is None for x in lines))
    check("S5：br-lan 上没有公网前缀地址（只剩 ULA）", not [x for x in lan_globals() if not x.startswith("fd")], str(lan_globals()))
    out = sh(f"ping -c 60 -i 0.5 -W 1 -I pppoe-wan {V4_INET}", 60)[1]
    loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
    check("S5：之后 30 秒持续 ping IPv4 不丢包", bool(loss) and float(loss.group(1)) == 0.0, loss.group(0) if loss else out[-200:])
    st = sh("networkctl status pppoe-wan --no-pager")[1]
    check("S5：networkd 没有把 pppoe-wan 标成失败", re.search(r"State:.*\(failed\)", st) is None, st[:400])


def main() -> None:
    open(DETAIL, "w").close()
    for cmd, why in [("ip netns list | grep -qw isp", "isp 命名空间"), ("ip netns list | grep -qw lanpc", "局域网电脑命名空间"),
                     ("command -v radvd", "radvd"), ("command -v rdisc6", "rdisc6（ndisc6 包）")]:
        if sh(cmd)[0] != 0:
            raise RuntimeError(f"实验环境没就绪：缺 {why}")
    if not wan4():
        raise RuntimeError("PPPoE 没拨通（pppoe-wan 没有 10.64.x）")
    if sh("pgrep -x radvd")[0] == 0:
        raise RuntimeError("已经有 radvd 在跑，为了“只有一个 RA 来源”先停掉它")
    variant = "keep"
    try:
        variant = step_takeover()
        step_lan()
        step_lengths()
        step_rotate()
        step_nopd()
    finally:
        restore()
    log(f"结论：networkd 接管 pppoe-wan 用的方案 = {variant}")


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("请用 root 运行")
    if subprocess.run(["systemd-detect-virt", "--vm", "--quiet"]).returncode != 0:
        sys.exit("没有检测到虚拟机环境，拒绝运行")
    try:
        main()
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果
        check("脚本意外中止", False, repr(e)[:400])
    bad = [r for r in results if not r[0]]
    with open(RESULT, "w") as f:
        f.write(f"IPv6 第 0 步可行性验证：{len(results)} 项，通过 {len(results) - len(bad)}，失败 {len(bad)}\n")
        for ok, name, d in results:
            f.write(f"{'通过' if ok else '失败'}  {name}  {'' if ok else d[:300]}\n")
    shutil.chown(RESULT, "lab", "lab")
    shutil.chown(DETAIL, "lab", "lab")
    log("全部完成")
