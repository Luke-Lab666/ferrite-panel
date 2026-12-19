#!/usr/bin/env python3
"""IPv6 虚拟机实测 V1～V8 的自动化脚本（只在实验虚拟机里以 root 运行）。

做法：
- isp 命名空间里起假运营商的 DHCPv6 服务器（pd-fake.py，按状态文件发 /60、/56、/64 或不发前缀）和 ppp0 上的 radvd，
  PPPoE 服务端选项临时加上 +ipv6。局域网电脑是 lanpc 命名空间里的 pc0（SLAAC 自己配地址）。
- 另起测试面板（临时服务 ferrite-panel.service，127.0.0.1:8081，一次性账号），通过面板接口走
  “保存 → 预览 → 应用 → 确认 / 不确认”，真实的 agent、networkd、radvd、nftables 都在干活。
  你的面板（8080）不受影响。任何一步出意外，agent 的 30 秒未确认自动回滚兜底。
- 会动网络的地方：启用 / 关闭 IPv6 和每次换前缀都要 PPPoE 重拨（IPv4 断几秒）；防火墙规则随 IPv6 一起改；
  dnsmasq 在应用 DNS 时重启一次。全部发生在虚拟机里的实验网络上。
- 脚本结束（或 V8 做完）时：IPv6 关掉、PPPoE 回到只有 IPv4、假运营商的 DHCPv6 / radvd 停掉、服务端选项还原。

用法：
  sudo python3 v6-e2e.py main           # V1～V7，并为 V8 准备现场（IPv6 保持启用）
  sudo python3 v6-e2e.py after-reboot   # V8：虚拟机重启后运行，并收尾
结果摘要写到 /home/lab/v6-e2e-result.txt，详细过程写到 /home/lab/v6-e2e.log。
"""

from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fw = _load("fw_e2e", "fw-e2e.py")
fw.DETAIL = f"{fw.HOME}/v6-e2e.log"
fw.RESULT = f"{fw.HOME}/v6-e2e-result.txt"
log, check = fw.log, fw.check


def sh(cmd: str, timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired:
        return 124, "超时"


fw.sh = sh
ns = lambda name, cmd, timeout=30: sh(f"ip netns exec {name} {cmd}", timeout)  # noqa: E731

REPO, LAB, HOME = fw.REPO, fw.LAB, fw.HOME
TEST_DATA = f"{HOME}/ferrite-v6test-data"
RUN = "/run/ferrite-v6e2e"
PD_STATE, PD_LOG = f"{RUN}/pd-state.json", f"{RUN}/pd-requests.jsonl"
SERVER_OPTS = "/etc/ppp/ferrite-lab-server-options"
STATE = "/root/v6-e2e-state.json"  # V8 用：指纹、前缀、测试面板的一次性密码（root 才能读）
ISP_HOST6 = "2001:db8:ffff::1"
V4_INET = "198.51.100.1"
PPPOE = {"mode": "pppoe", "iface": "wan0", "username": "ferrite-test", "password": "lab-pass-123",
         "mtu": 1492, "service_name": None, "use_peer_dns": True}
P60A, P60B = "2001:db8:10:10::/60", "240e:99:10:20::/60"  # P60B 用“像公网”的前缀，DDNS 才肯用
P56, P64 = "2001:db8:10:100::/56", "2001:db8:10:3000::/64"
PC_PORT_OPEN, PC_PORT_CLOSED = 8443, 8444
FILES = [  # IPv6 模块管理的全部文件（指纹用）
    "/etc/ferrite/radvd.conf", "/etc/systemd/system/ferrite-radvd.service",
    "/etc/systemd/network/05-ferrite-wan-ipv6.network", "/etc/systemd/network/10-ferrite-wan.network.d/20-ferrite-ipv6.conf",
    "/etc/systemd/network/21-ferrite-lan-bridge.network.d/20-ferrite-ipv6.conf",
    "/etc/systemd/system/ferrite-pppoe.service.d/20-ferrite-ipv6.conf", "/etc/ferrite/firewall.nft",
]
procs: dict[str, subprocess.Popen] = {}
bg_pids: dict[str, str] = {}


def write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def wait(pred, timeout: float, step: float = 1.0):
    """反复调用 pred，直到返回真值或超时；返回最后一次的结果"""
    end, r = time.time() + timeout, None
    while time.time() < end:
        r = pred()
        if r:
            return r
        time.sleep(step)
    return r


def wan4() -> str | None:
    m = re.search(r"inet (10\.64\.\d+\.\d+)", sh("ip -4 addr show dev pppoe-wan")[1])
    return m.group(1) if m else None


def v4_ok() -> tuple[bool, str]:
    """IPv4 是否完好：pppoe-wan 有 10.64.x、默认路由走它、能 ping 通假外网，局域网电脑也能上网"""
    a = wan4()
    r = sh("ip -4 route show default")[1]
    p = sh(f"ping -c 2 -W 2 -I pppoe-wan {V4_INET}")[0] == 0
    lan = fw.lan_http() if fw.pc_ip() else True
    return bool(a) and "pppoe-wan" in r and p and lan, f"地址={a} 默认路由={r!r} ping={p} 局域网上网={lan}"


def first64(net: str) -> str:
    return str(next(ipaddress.IPv6Network(net).subnets(new_prefix=64)))


def in_net(a: str, net: str) -> bool:
    return ipaddress.IPv6Address(a) in ipaddress.IPv6Network(net)


def iid_of(a: str) -> str:
    """地址的低 64 位，写成面板接受的形式（::xxxx:xxxx:xxxx:xxxx）"""
    return "::" + str(ipaddress.IPv6Address(int(ipaddress.IPv6Address(a)) & ((1 << 64) - 1))).lstrip(":")


def pc_addrs() -> list[tuple[str, bool]]:
    """局域网电脑 pc0 上的全局 IPv6 地址：(地址, 是否已弃用)"""
    out = ns("lanpc", "ip -6 -o addr show dev pc0 scope global")[1]
    return [(m.group(1), "deprecated" in line) for line in out.splitlines() if (m := re.search(r"inet6 (\S+?)/64", line))]


def pc_global(net: str | None = None) -> str | None:
    """pc0 上（可选：在 net 里的）未弃用的非 ULA 全局地址"""
    for a, dep in pc_addrs():
        if not dep and not a.startswith("fd") and (net is None or in_net(a, net)):
            return a
    return None


def set_pd(pd: str | None) -> None:
    write(PD_STATE, json.dumps({"pd": pd}))


def redial(why: str) -> bool:
    log(f"重拨 PPPoE（{why}）")
    sh("systemctl restart ferrite-pppoe.service", 30)
    a = wait(wan4, 60)
    time.sleep(2)
    if procs.get("isp-radvd"):
        procs["isp-radvd"].send_signal(signal.SIGHUP)  # 运营商侧 ppp0 重建了，让它的 radvd 重新认网卡
    return bool(a)


def bg_py(name: str, netns: str, code: str) -> None:
    """在命名空间里后台跑一小段 python（监听端口用），结束时统一清理"""
    path = f"{RUN}/{name}.py"
    write(path, code)
    procs[name] = subprocess.Popen(["ip", "netns", "exec", netns, "python3", "-I", path],
                                   stdout=open(f"{RUN}/{name}.out", "a"), stderr=subprocess.STDOUT, start_new_session=True)


def stop_procs(*names: str) -> None:
    for n in names or tuple(procs):
        p = procs.pop(n, None)
        if p and p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()


# 局域网电脑上的两个端口：8443（会被放行）和 8444（始终不放行），再加运营商侧回显来源地址的端口 9000
PC_LISTEN = """import socket, threading
def serve(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::", port)); s.listen(8)
    while True:
        c, a = s.accept()
        try:
            c.recv(1024); c.sendall(b"HTTP/1.0 200 OK\\r\\n\\r\\n" + ("peer=%s" % a[0]).encode())
        finally:
            c.close()
for p in (__PORTS__):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
"""
ISP_ECHO = PC_LISTEN.replace("__PORTS__", "9000,")
PC_LISTEN = PC_LISTEN.replace("__PORTS__", "%d, %d" % (PC_PORT_OPEN, PC_PORT_CLOSED))


def fetch(netns: str, addr: str, port: int) -> str | None:
    """从 netns 里用 curl 访问 [addr]:port，成功返回正文，不通返回 None"""
    rc, out = ns(netns, f"curl -g -s -m 4 http://[{addr}]:{port}/", 10)
    return out if rc == 0 and "peer=" in out else None


def ping6(netns: str, addr: str, size: int = 56, count: int = 2) -> tuple[bool, str]:
    rc, out = ns(netns, f"ping -6 -c {count} -W 2 -s {size} {addr}", 20)
    return rc == 0, out


def dns_aaaa(server: str, name: str) -> list[str]:
    """从局域网电脑向 [server]:53 查 AAAA（自己拼 DNS 报文，不依赖 dig）"""
    code = (
        "import socket,struct,sys,ipaddress\n"
        "q=b''.join(bytes([len(x)])+x.encode() for x in sys.argv[2].split('.'))+b'\\0'\n"
        "m=struct.pack('>HHHHHH',0x1234,0x0100,1,0,0,0)+q+struct.pack('>HH',28,1)\n"
        "s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(m,(sys.argv[1],53,0,0))\n"
        "d=s.recv(2048); an=struct.unpack('>H',d[6:8])[0]; i=12\n"
        "while d[i]: i+=d[i]+1\n"
        "i+=5\n"
        "for _ in range(an):\n"
        "    i+=2 if (d[i]&0xc0)==0xc0 else 0\n"
        "    t,_c,_ttl,l=struct.unpack('>HHIH',d[i:i+10]); i+=10\n"
        "    if t==28: print(ipaddress.IPv6Address(d[i:i+l]))\n"
        "    i+=l\n")
    rc, out = ns("lanpc", f"python3 -I -c \"{code}\" {server} {name}", 10)
    return out.split() if rc == 0 else []


# ───────────── 测试面板与 agent ─────────────


def stop_test_panel() -> None:
    sh("systemctl stop ferrite-panel.service; systemctl reset-failed ferrite-panel.service", 30)


def start_test_panel(fresh: bool) -> int:
    stop_test_panel()
    if fresh:
        sh(f"rm -rf {TEST_DATA}")
    t = int(time.time())
    rc, out = sh(
        f"systemd-run --unit=ferrite-panel --collect --uid=lab --gid=lab --working-directory={REPO} "
        f"--setenv=FERRITE_DATA_DIR={TEST_DATA} --setenv=FERRITE_LISTEN=127.0.0.1:8081 "
        f"{REPO}/target/debug/ferrite-panel", 30)
    if rc != 0:
        raise RuntimeError(f"测试面板启动失败：{out}")
    for _ in range(60):
        time.sleep(0.5)
        try:
            if fw.Panel().call("GET", "/api/auth/me", timeout=3)[0] in (200, 401):
                return t
        except OSError:
            pass
    raise RuntimeError("测试面板没有响应")


def login_fresh(since: int) -> fw.Panel:
    """用启动日志里的一次性初始密码登录并改成随机密码；新密码只存在 root 才能读的状态文件里（V8 重启后要用）"""
    j = sh(f"journalctl -u ferrite-panel.service --since=@{since} -o cat --no-pager", 60)[1]
    m = re.search(r"密\s*码: (\S+)", j)
    if not m:
        raise RuntimeError("测试面板的启动日志里没有初始密码")
    pw, pw2 = m.group(1), "V6-e2e-" + secrets.token_hex(8)
    p = fw.Panel()
    s, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    s2, _ = p.call("POST", "/api/auth/change-password", {"current_password": pw, "new_password": pw2})
    if (s, s2) != (200, 200):
        raise RuntimeError(f"测试面板登录 / 改密码失败 {s} {s2}")
    write(f"{RUN}/panel-pw", pw2)
    os.chmod(f"{RUN}/panel-pw", 0o600)
    return p


def login_saved(pw: str) -> fw.Panel:
    p = fw.Panel()
    s, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    if s != 200:
        raise RuntimeError(f"测试面板登录失败 {s}")
    return p


def lg_module():
    return _load("log_e2e", "log-e2e.py")


# ───────────── 面板接口小工具 ─────────────


def v6(p: fw.Panel) -> dict:
    """/api/ipv6/status 里路由器上的实际情况（Ipv6Status）：configured、radvd_running、delegated、lan_prefixes、old_prefixes…"""
    return p.status("ipv6").get("ipv6") or {}


def v6_cfg(enabled: bool = True, devices=None, pd_len: int | None = None, subnet_id: int = 0, ula: str = "") -> dict:
    """要保存的 IPv6 配置；ula 留空时面板沿用（或第一次生成）固定的 ULA"""
    return {"enabled": enabled, "subnet_id": subnet_id, "pd_prefix_len": pd_len, "ula_prefix": ula, "devices": list(devices or [])}


def device(name: str, iid: str, ports=(("tcp", PC_PORT_OPEN),), enabled: bool = True) -> dict:
    return {"name": name, "enabled": enabled, "iid": iid, "ports": [{"proto": pr, "port": n} for pr, n in ports]}


def sysfp_parts() -> dict[str, str]:
    """指纹的各个组成部分（文件内容的哈希、转发开关、radvd 单元状态），对不上时能看出是哪一项"""
    parts = {f: (hashlib.sha256(fw.read(f).encode()).hexdigest()[:12] if os.path.exists(f) else "<absent>") for f in FILES}
    parts["forwarding"] = open("/proc/sys/net/ipv6/conf/all/forwarding").read().strip()
    parts["radvd-enabled"] = sh("systemctl is-enabled ferrite-radvd.service")[1]
    parts["radvd-active"] = sh("systemctl is-active ferrite-radvd.service")[1]
    return parts


def sysfp() -> str:
    """IPv6 模块管理的所有文件 + 转发开关 + radvd 单元状态的指纹，用来证明“回滚后与之前一模一样”"""
    return hashlib.sha256(json.dumps(sysfp_parts(), sort_keys=True).encode()).hexdigest()[:16]


def fp_diff(before: dict, after: dict) -> str:
    return "; ".join(f"{k}: {before.get(k)} → {after.get(k)}" for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k))


def ula_of(p: fw.Panel) -> str:
    """已保存配置里固定的 ULA 网段（fd…::/64 的前半，不带长度）"""
    c = p.call("GET", "/api/ipv6/config")[1].get("config") or {}
    return c.get("ula_prefix", "")


def v6_apply(p: fw.Panel, cfg: dict, label: str, confirm: bool = True) -> dict:
    """保存 + 应用（+ 确认）；返回应用接口的响应体，失败时 result 不是 applied"""
    s, b = p.save("ipv6", cfg)
    if not check(f"{label}：保存", s == 200, f"{s} {json.dumps(b, ensure_ascii=False)[:300]}"):
        return {}
    s, b = p.apply("ipv6")
    ok = b.get("result") == "applied"
    check(f"{label}：应用", ok, f"{s} {json.dumps(b, ensure_ascii=False)[:600]}")
    if ok and confirm:
        check(f"{label}：确认", p.decide("ipv6", "confirm", b["change_id"]) == 200)
    return b


def ensure(p: fw.Panel, module: str, cfg: dict, label: str) -> None:
    """保存；有未应用的改动才应用（避免没必要的重拨 / 重启）"""
    s, b = p.save(module, cfg)
    check(f"准备 {label}：保存", s == 200, f"{s} {b}")
    st = p.status(module)
    if st.get("unapplied_changes"):
        fw.apply_confirm(p, module, cfg, f"准备 {label}")
    else:
        log(f"准备 {label}：已是最新，不重复应用")


# ───────────── 实验环境：搭建与收尾 ─────────────


def kill_leftovers() -> None:
    """停掉上次运行留下的假服务（模式里用 [x] 写法，免得 pkill 把执行它的 sh 自己也匹配上）"""
    sh("pkill -f '[p]d-fake.py'; pkill -f '[r]advd.*isp-radvd.conf'; pkill -f '[/]run/ferrite-v6e2e/'")
    time.sleep(1)


def setup_fakes(fresh_pd: str | None = P60A) -> None:
    """运营商侧的假 DHCPv6-PD 服务器 + ppp0 上的 radvd + 假外网 IPv6 主机 + 两个回显 / 监听服务（可重复调用）"""
    os.makedirs(RUN, exist_ok=True)
    kill_leftovers()
    opts = open(SERVER_OPTS).read()
    if "+ipv6" not in opts.split():
        with open(SERVER_OPTS, "a") as f:
            # 原文件已有换行时直接追加，避免每轮实验结束后多留一个空行。
            if opts and not opts.endswith("\n"):
                f.write("\n")
            f.write("+ipv6\n")
    sh("ip netns exec isp sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'")
    if ISP_HOST6 not in ns("isp", "ip -6 addr show dev lo")[1]:
        sh(f"ip -n isp addr add {ISP_HOST6}/128 dev lo")
    set_pd(fresh_pd)
    procs["pd"] = subprocess.Popen(["ip", "netns", "exec", "isp", "python3", f"{HERE}/pd-fake.py", PD_STATE, PD_LOG],
                                   stdout=open(f"{RUN}/pd-fake.out", "a"), stderr=subprocess.STDOUT, start_new_session=True)
    # 重拨后运营商侧的网卡可能叫 ppp1、ppp2（旧的还没完全消失），几个名字都写上
    write(f"{RUN}/isp-radvd.conf", "".join(
        f"interface ppp{i} {{\n  AdvSendAdvert on;\n  IgnoreIfMissing on;\n  AdvManagedFlag on;\n  AdvOtherConfigFlag on;\n"
        "  MinRtrAdvInterval 3;\n  MaxRtrAdvInterval 10;\n  AdvDefaultLifetime 1800;\n};\n" for i in range(4)))
    procs["isp-radvd"] = subprocess.Popen(["ip", "netns", "exec", "isp", "radvd", "-n", "-C", f"{RUN}/isp-radvd.conf", "-p", f"{RUN}/isp-radvd.pid", "-m", "stderr"],
                                          stdout=open(f"{RUN}/isp-radvd.log", "a"), stderr=subprocess.STDOUT, start_new_session=True)
    bg_py("isp-echo", "isp", ISP_ECHO)
    bg_py("pc-listen", "lanpc", PC_LISTEN)
    for k, v in (("accept_ra", 1), ("autoconf", 1), ("use_tempaddr", 0), ("accept_ra_defrtr", 1)):
        sh(f"ip netns exec lanpc sysctl -q -w net.ipv6.conf.pc0.{k}={v}")


def pc_wait_slaac(timeout: int = 40) -> str | None:
    """局域网电脑 pc0 上出现一个未弃用的公网 SLAAC 地址"""
    return wait(pc_global, timeout, 2)


def cleanup_lab(p: fw.Panel | None) -> None:
    """把一切还原：关 IPv6（走面板的正规流程）、PPPoE 回到只有 IPv4、停假服务、还原服务端选项"""
    log("──── 收尾")
    if p is not None:
        s, c = p.call("GET", "/api/ipv6/config")
        cur = c.get("config")
        if cur and cur.get("enabled"):
            cur["enabled"] = False
            cur["devices"] = []
            v6_apply(p, cur, "收尾 关闭 IPv6")
        stop = p.status("ipv6")
        if stop.get("pending"):
            p.decide("ipv6", "rollback-now", stop["pending"].get("change_id"))
    stop_procs()
    kill_leftovers()
    lines = [l for l in open(SERVER_OPTS).read().splitlines() if l.strip() != "+ipv6"]
    write(SERVER_OPTS, "\n".join(lines) + "\n")
    sh(f"ip -n isp addr del {ISP_HOST6}/128 dev lo")
    sh("ip netns exec isp sh -c 'echo 0 > /proc/sys/net/ipv6/conf/all/forwarding'")
    redial("回到只有 IPv4")
    for line in sh("ip -6 route show")[1].splitlines():  # 只删测试前缀留下的路由
        d = line.split()[0] if line.split() else ""
        if d.startswith(("2001:db8:10:", "240e:99:")):
            sh(f"ip -6 route del {d}")
    sh("ip -n lanpc -6 addr flush dev pc0 scope global")
    sh("ip -n lanpc -6 route flush dev pc0 proto ra")
    ok = bool(wait(lambda: v4_ok()[0], 40, 2))  # 刚重拨完，局域网电脑上网要等几秒
    check("收尾：PPPoE 回到只有 IPv4，IPv4 正常", ok, v4_ok()[1])
    sh(f"{LAB}/fw-lab.sh down", 30)
    check("收尾：ferrite-radvd 已停、IPv6 转发恢复为 0",
          sh("systemctl is-active ferrite-radvd.service")[1] != "active" and open("/proc/sys/net/ipv6/conf/all/forwarding").read().strip() == "0")
    left = sh("ps -eo args | grep -E '[r]advd.*isp-radvd|[p]d-fake|[f]errite-v6e2e/'")[1]
    check("收尾：没有残留的假 PD 服务器 / 假 radvd / 监听服务", not left, left)
    check("收尾：服务端选项已还原（没有 +ipv6）", "+ipv6" not in open(SERVER_OPTS).read().split())
    left = [x for x in sh("ip -6 route show table all")[1].splitlines() if "2001:db8:10:" in x or "240e:99:" in x]
    check("收尾：没有残留的测试前缀路由", not left, str(left))


# ───────────── 基础配置与小工具 ─────────────

DNS_CFG = {"enabled": True, "domain": "lan", "router_name": "ferrite", "upstream_mode": "wan",
           "fallback": ["223.5.5.5"], "servers": [], "records": []}
CONFLICT_FILES = ["/etc/dnsmasq.d/zz-v6e2e-ra.conf", "/etc/systemd/network/21-ferrite-lan-bridge.network.d/99-v6e2e-ra.conf"]
DB = f"{TEST_DATA}/ferrite.db"


def base(p: fw.Panel) -> None:
    """WAN（PPPoE）、LAN（含 DHCP）、防火墙、DNS 先各自应用好；已经是最新就不重复应用"""
    ensure(p, "wan", PPPOE, "WAN")
    ensure(p, "lan", fw.user_lan_config(), "LAN")
    ensure(p, "firewall", fw.fw_cfg(), "防火墙")
    ensure(p, "dns", DNS_CFG, "DNS")


def audit_count(action: str, since: int) -> int:
    import sqlite3
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    try:
        return con.execute("SELECT COUNT(*) FROM audit_log WHERE action = ? AND ts >= ?", (action, since)).fetchone()[0]
    finally:
        con.close()


def radvd_block(prefix: str) -> str:
    """ferrite 渲染的 radvd.conf 里某个 /64 前缀的块；没有返回空串"""
    m = re.search(r"prefix %s/64 \{.*?\n  \};" % re.escape(prefix.split("/")[0]), fw.read("/etc/ferrite/radvd.conf"), re.S)
    return m.group(0) if m else ""


def wait_lan_prefix(p: fw.Panel, net: str | None, timeout: int = 90) -> list[str]:
    """等路由器 br-lan 上出现 net 的第一个 /64（net 为 None 表示等到没有任何前缀）；返回当时的前缀列表"""
    want = first64(net).split("/")[0] if net else None

    def ok() -> bool:
        pre = v6(p).get("lan_prefixes") or []
        return (want in pre) if want else (not pre)
    wait(ok, timeout, 2)
    return v6(p).get("lan_prefixes") or []


def redial_to(p: fw.Panel, pd: str | None, why: str, timeout: int = 90) -> bool:
    """让运营商改发 pd（None = 不发前缀），重拨，等到 br-lan 的前缀符合预期"""
    set_pd(pd)
    redial(why)
    got = wait_lan_prefix(p, pd, timeout)
    return (not got) if pd is None else first64(pd).split("/")[0] in got


# ───────────── V1：配置与预检 ─────────────


def section_v1(p: fw.Panel) -> None:
    log("──── V1 配置与预检（什么都不应用）")
    fp0 = sysfp()
    for label, bad in (("设备地址不是地址", device("x", "not-an-addr")), ("端口 0", device("x", "::1:2:3:4", ports=(("tcp", 0),))),
                       ("设备没有任何端口", device("x", "::1:2:3:4", ports=()))):
        s, b = p.save("ipv6", v6_cfg(devices=[bad]))
        errs = [i for i in b.get("issues", []) if i.get("level") == "error"]
        check(f"V1：非法输入被拒绝（{label}）", s == 400 or bool(errs), f"{s} {json.dumps(b, ensure_ascii=False)[:200]}")
    s, b = p.save("ipv6", v6_cfg(devices=[device("测试电脑", "::ff:fe00:5010")]))
    ula = (b.get("config") or {}).get("ula_prefix", "")
    check("V1：合法配置保存成功，生成了固定的 fd 开头 ULA", s == 200 and ula.startswith("fd"), f"{s} ULA={ula}")
    s, b = p.save("ipv6", v6_cfg(devices=[device("测试电脑", "::ff:fe00:5010")], ula="fd00:dead:beef:1::"))
    check("V1：再次保存时 ULA 以第一次的为准，不变", (b.get("config") or {}).get("ula_prefix") == ula, str((b.get("config") or {}).get("ula_prefix")))
    s, b = p.call("POST", "/api/ipv6/preview", v6_cfg(devices=[device("测试电脑", "::ff:fe00:5010")], ula=ula))
    fails = [c for c in b.get("checks", []) if c.get("outcome") == "fail"]
    check("V1：预览成功、预检（radvd --configtest、nft -c 等）全部通过", s == 200 and b.get("agent_available") and b.get("checks") and not fails,
          json.dumps(fails or b, ensure_ascii=False)[:400])
    files = [d.get("file", "") for d in b.get("diff", [])]
    check("V1：预览给出 radvd、网络配置和防火墙的 diff", any("radvd" in f for f in files) and any("firewall" in f or "nft" in f for f in files), str(files))
    check("V1：radvd 样例里有 RDNSS、MTU 1492 和 ULA", "RDNSS" in (b.get("radvd_sample") or "") and "AdvLinkMTU 1492" in (b.get("radvd_sample") or ""))
    check("V1：预览不动系统（指纹不变）", sysfp() == fp0)
    # 另一个服务也在发 RA：必须拦住（只能一个服务发 RA）
    write(CONFLICT_FILES[0], "enable-ra\n")
    s, b = p.call("POST", "/api/ipv6/preview", v6_cfg(devices=[], ula=ula))
    fails = [c for c in b.get("checks", []) if c.get("outcome") == "fail"]
    check("V1：dnsmasq 里有 enable-ra 时预检失败（只能一个服务发 RA）", bool(fails) and "RA" in json.dumps(fails, ensure_ascii=False), json.dumps(fails, ensure_ascii=False)[:300])
    s, b = p.save("ipv6", v6_cfg(devices=[], ula=ula))
    s, b = p.apply("ipv6")
    check("V1：此时直接应用被拒、什么都没写", (b.get("result") == "failed" or s in (400, 409)) and sysfp() == fp0, f"{s} {json.dumps(b, ensure_ascii=False)[:300]}")
    os.remove(CONFLICT_FILES[0])
    write(CONFLICT_FILES[1], "[Network]\nIPv6SendRA=yes\n")  # 只写文件、不 reload networkd，紧接着就删
    s, b = p.call("POST", "/api/ipv6/preview", v6_cfg(devices=[], ula=ula))
    fails = [c for c in b.get("checks", []) if c.get("outcome") == "fail"]
    check("V1：br-lan 的 networkd drop-in 里有 IPv6SendRA=yes 时预检失败", bool(fails) and "99-v6e2e-ra.conf" in json.dumps(fails, ensure_ascii=False),
          json.dumps(fails, ensure_ascii=False)[:300])
    os.remove(CONFLICT_FILES[1])
    s, b = p.call("POST", "/api/ipv6/preview", v6_cfg(devices=[], ula=ula))
    check("V1：冲突文件删掉后预检恢复通过", s == 200 and not [c for c in b.get("checks", []) if c.get("outcome") == "fail"])
    check("V1：全程没有改动系统", sysfp() == fp0)
    check("V1：未登录访问 IPv6 接口一律 401", fw.Panel().call("GET", "/api/ipv6/status")[0] == 401)


# ───────────── V2：前缀识别（/60、/56、/64）─────────────


def section_v2(p: fw.Panel) -> None:
    log("──── V2 DHCPv6-PD 识别")
    ok, d = v4_ok()
    check("V2：启用前 IPv4 基线正常", ok, d)
    v6_apply(p, v6_cfg(devices=[device("测试电脑", "::ff:fe00:5010")]), "V2 启用 IPv6（运营商发 /60）")
    check("V2：应用后 PPPoE 重拨完成、IPv4 没丢", bool(wait(wan4, 60)) and v4_ok()[0], v4_ok()[1])
    got = wait_lan_prefix(p, P60A)
    st = v6(p)
    check("V2：/60 被识别：delegated 为 %s" % P60A, st.get("delegated") == P60A, str(st.get("delegated")))
    check("V2：br-lan 拿到第一个 /64（%s）" % first64(P60A), got == [first64(P60A).split("/")[0]], str(got))
    check("V2：radvd 在运行，并且只有它在发 RA", bool(st.get("radvd_running")) and sh("systemctl is-active ferrite-radvd.service")[1] == "active")
    check("V2：有指向 WAN 的 IPv6 默认路由", bool(wait(lambda: v6(p).get("default_route"), 30, 2)))
    for pd, label in ((P56, "/56"), (P64, "/64"), (P60A, "/60（换回）")):
        okp = redial_to(p, pd, f"运营商改发 {label}")
        st = v6(p)
        check(f"V2：{label} 被识别，delegated={pd}", okp and st.get("delegated") == pd, f"{st.get('delegated')} 前缀={st.get('lan_prefixes')}")
        check(f"V2：{label} 下 br-lan 取第一个 /64", (st.get("lan_prefixes") or [""])[0] == first64(pd).split("/")[0], str(st.get("lan_prefixes")))
        ok, d = v4_ok()
        check(f"V2：{label} 下 IPv4 完好", ok, d)


# ───────────── V3：局域网 SLAAC、入站默认拒绝、按设备放行、DNS ─────────────


def section_v3(p: fw.Panel) -> str:
    """返回局域网电脑当前的公网地址"""
    log("──── V3 局域网 SLAAC / 防火墙 / DNS")
    redial_to(p, P60A, "回到 /60")
    pc = pc_wait_slaac()
    check("V3：局域网电脑 SLAAC 自动配出公网地址（在 %s 里）" % first64(P60A), bool(pc) and in_net(pc, first64(P60A)), str(pc_addrs()))
    if not pc:
        raise RuntimeError("局域网电脑没有拿到公网 IPv6 地址，后面各节没法做")
    ula = ula_of(p)
    check("V3：局域网电脑同时有 ULA 地址", any(a.startswith(ula.split(":")[0]) and in_net(a, ula + "/64") for a, _ in pc_addrs()), str(pc_addrs()))
    rt = ns("lanpc", "ip -6 route show default")[1]
    check("V3：局域网电脑有指向路由器的 IPv6 默认路由", "fe80::" in rt and "pc0" in rt, rt)
    rd = ns("lanpc", "rdisc6 -1 -w 3000 pc0", 20)[1]
    check("V3：RA 里有 RDNSS（路由器的 ULA ::1）和 MTU 1492", f"{ula}1" in rd.replace(" ", "") and "1492" in rd, rd[:400])
    mtu = ns("lanpc", "cat /proc/sys/net/ipv6/conf/pc0/mtu")[1]
    check("V3：局域网电脑的 IPv6 MTU 被 RA 设成 1492", mtu == "1492", mtu)
    ok, out = ping6("lanpc", ISP_HOST6)
    check("V3：局域网电脑能 ping 通外网 IPv6 主机（无 NAT66 也通）", ok, out[-200:])
    body = fetch("lanpc", ISP_HOST6, 9000)
    check("V3：外网看到的来源就是电脑自己的公网地址（没有 NAT66）", bool(body) and body.endswith(f"peer={pc}"), str(body))
    # 入站默认拒绝：此时配置里已有设备规则，但先看“没有规则的端口”
    check("V3：外网主动连电脑的 %d 端口（已放行）可通" % PC_PORT_OPEN, bool(fetch("isp", pc, PC_PORT_OPEN)), "")
    check("V3：外网主动连电脑的 %d 端口（没放行）被拒" % PC_PORT_CLOSED, not fetch("isp", pc, PC_PORT_CLOSED), "")
    check("V3：外网 ping 电脑被拒（入站默认拒绝，只放 ND / PMTU 之类必需的 ICMPv6）", not ping6("isp", pc, count=2)[0], "")
    router = first64(P60A).split("/")[0] + "1"
    check("V3：外网连路由器自己的公网 IPv6 的 22 端口被拒", not fetch("isp", router, 22), "")
    # 设备规则：关掉 -> 拒绝；开启 -> 放行（前缀不用写，按后 64 位匹配）
    cur = p.call("GET", "/api/ipv6/config")[1]["config"]
    iid = iid_of(pc)
    cur["devices"] = [device("测试电脑", iid, enabled=False)]
    v6_apply(p, cur, "V3 设备规则关闭")
    check("V3：设备规则关闭后 %d 端口被拒" % PC_PORT_OPEN, not fetch("isp", pc, PC_PORT_OPEN), "")
    cur["devices"] = [device("测试电脑", iid, enabled=True)]
    v6_apply(p, cur, "V3 设备规则开启（按后 64 位 %s）" % iid)
    check("V3：设备规则开启后 %d 端口放行" % PC_PORT_OPEN, bool(wait(lambda: fetch("isp", pc, PC_PORT_OPEN), 10, 1)), "")
    check("V3：同一设备的其他端口 %d 仍被拒" % PC_PORT_CLOSED, not fetch("isp", pc, PC_PORT_CLOSED), "")
    rules = sh("nft list chain inet ferrite forward")[1]
    check("V3：规则里是按后 64 位匹配（ip6 daddr & ::ffff:ffff:ffff:ffff == …）", "ip6 daddr &" in rules and "ffff:ffff:ffff:ffff" in rules, rules[-400:])
    # 防火墙页面单独应用时，不能丢掉 IPv6 的那部分
    fw.apply_confirm(p, "firewall", fw.fw_cfg(ping=True), "V3 防火墙页面单独应用（开 WAN ping）")
    rules = sh("nft list chain inet ferrite forward")[1]
    check("V3：防火墙页面应用后，IPv6 设备规则仍在", "ip6 daddr &" in rules and bool(fetch("isp", pc, PC_PORT_OPEN)), rules[-300:])
    fw.apply_confirm(p, "firewall", fw.fw_cfg(ping=False), "V3 防火墙页面还原")
    # DNS：重新应用 DNS 才会把 ferrite.lan 的 AAAA（ULA ::1）发布出来
    st = p.status("dns")
    check("V3：IPv6 应用后 DNS 页面提示有未应用的改动（要发布 AAAA）", bool(st.get("unapplied_changes")), "")
    fw.apply_confirm(p, "dns", DNS_CFG, "V3 重新应用 DNS")
    aaaa = wait(lambda: dns_aaaa(f"{ula}1", "ferrite.lan"), 15, 2)
    check("V3：从电脑向 ULA ::1 查 ferrite.lan 的 AAAA，得到 %s1" % ula, aaaa == [f"{ula}1"], str(aaaa))
    ok, d = v4_ok()
    check("V3：IPv4 仍完好（DHCP / 上网 / DNS 重启后）", ok, d)
    return pc


# ───────────── V4：重拨换前缀 ─────────────


def section_v4(p: fw.Panel, pc_old: str) -> str:
    log("──── V4 重拨换前缀")
    t0 = int(time.time()) - 1
    old64 = first64(P60A).split("/")[0]
    ok = redial_to(p, P60B, f"运营商换前缀 → {P60B}")
    st = v6(p)
    new64 = first64(P60B).split("/")[0]
    check("V4：br-lan 换成新前缀 %s" % new64, ok and new64 in (st.get("lan_prefixes") or []) and old64 not in (st.get("lan_prefixes") or []), str(st))
    check("V4：旧前缀被记为 old_prefixes（radvd 以寿命 0 通告）", old64 in (st.get("old_prefixes") or []), str(st.get("old_prefixes")))
    blk_old, blk_new = radvd_block(old64), radvd_block(new64)
    check("V4：radvd.conf 里旧前缀 AdvPreferredLifetime 0、有效期 7200（决定 3）", "AdvPreferredLifetime 0;" in blk_old and "AdvValidLifetime 7200;" in blk_old, blk_old)
    check("V4：radvd.conf 里新前缀用标准寿命 3600 / 86400", "AdvPreferredLifetime 3600;" in blk_new and "AdvValidLifetime 86400;" in blk_new, blk_new)
    pc_new = wait(lambda: pc_global(first64(P60B)), 40, 2)
    check("V4：电脑 SLAAC 出新前缀的地址", bool(pc_new), str(pc_addrs()))
    old = [(a, dep) for a, dep in pc_addrs() if in_net(a, first64(P60A))]
    check("V4：电脑上旧地址被标成弃用（deprecated），不再用于新连接", all(dep for _, dep in old) if old else True, str(pc_addrs()))
    check("V4：用旧地址从外网连不进来（旧前缀路由已撤）", not fetch("isp", pc_old, PC_PORT_OPEN), "")
    check("V4：新地址上设备规则照样生效（按后 64 位匹配，规则不用改）", bool(pc_new) and bool(wait(lambda: fetch("isp", pc_new, PC_PORT_OPEN), 15, 1)), "")
    ok6, out = ping6("lanpc", ISP_HOST6)
    check("V4：换前缀后电脑仍能上外网 IPv6", ok6, out[-200:])
    ok, d = v4_ok()
    check("V4：换前缀过程中 IPv4 完好", ok, d)
    n = wait(lambda: audit_count("ipv6_prefix_changed", t0), 80, 5) or 0
    time.sleep(35)  # 再等一轮后台检查（30 秒一次），确认不会每轮都重复记
    n2 = audit_count("ipv6_prefix_changed", t0)
    check("V4：审计里记了“IPv6：局域网前缀变化”，且不会每轮重复记", n >= 1 and n2 == n, f"第一次={n} 一轮后={n2}")
    # DDNS：局域网设备来源 = 当前前缀 + 设备后 64 位
    iid = iid_of(pc_new or pc_old)
    ent = {"name": "lan6", "enabled": False, "zone": "example.org", "host": "nas", "ipv4": False, "ipv6": True, "v4_source": "wan",
           "v6_source": "lan_device", "device": iid,
           "provider": {"kind": "custom", "url": "https://203.0.113.9/u?host={domain}&ip={ip}&key={secret}", "method": "GET", "body": "",
                        "success_keyword": "good", "secret": "v6-test-secret", "allow_http": False}}
    s, b = p.call("POST", "/api/ddns/preview", {"interval_min": 5, "v4_query": [], "v6_query": [], "entries": [ent]})
    items = [i for e in b.get("entries", []) for i in e.get("items", []) if ":" in str(i.get("addr"))]
    want = str(ipaddress.IPv6Address((int(ipaddress.IPv6Address(new64)) & ~((1 << 64) - 1)) | (int(ipaddress.IPv6Address(pc_new or pc_old)) & ((1 << 64) - 1))))
    check("V4：DDNS 的“局域网设备”来源给出 新前缀 + 设备后 64 位（%s）" % want, bool(items) and items[0].get("addr") == want, json.dumps(b, ensure_ascii=False)[:400])
    return pc_new or pc_old


# ───────────── V5：拿不到前缀时降级 ─────────────


def section_v5(p: fw.Panel) -> None:
    log("──── V5 无 PD 降级")
    ok = redial_to(p, None, "运营商不再发前缀")
    st = v6(p)
    check("V5：没有前缀时 lan_prefixes 为空、delegated 为空", ok and not st.get("lan_prefixes") and not st.get("delegated"), str(st))
    check("V5：radvd 仍在运行（只通告 ULA）", bool(st.get("radvd_running")) and sh("systemctl is-active ferrite-radvd.service")[1] == "active")
    ok, d = v4_ok()
    check("V5：降级时 IPv4 完好（上网 / DHCP 不受影响）", ok, d)
    check("V5：局域网电脑仍有 ULA 地址（本地 IPv6 可用）", any(a.startswith("fd") for a, _ in pc_addrs()), str(pc_addrs()))
    s, b = p.call("GET", "/api/ipv6/status")
    check("V5：面板状态里能看到“降级”所需的信息（agent 在线、已配置）", b.get("agent_available") and (b.get("ipv6") or {}).get("configured"), "")
    # 无 PD 下关闭、再启用也必须成功，且 IPv4 不受影响
    cur = p.call("GET", "/api/ipv6/config")[1]["config"]
    off = dict(cur, enabled=False)
    v6_apply(p, off, "V5 无 PD 时关闭 IPv6")
    check("V5：关闭后 radvd 已停、IPv4 完好", sh("systemctl is-active ferrite-radvd.service")[1] != "active" and bool(wait(lambda: v4_ok()[0], 40, 2)), v4_ok()[1])
    v6_apply(p, cur, "V5 无 PD 时重新启用 IPv6")
    check("V5：重新启用后 radvd 运行、IPv4 完好", sh("systemctl is-active ferrite-radvd.service")[1] == "active" and bool(wait(lambda: v4_ok()[0], 40, 2)), v4_ok()[1])
    # 运营商恢复发前缀：自动恢复
    ok = redial_to(p, P60A, "运营商恢复发 /60")
    check("V5：运营商重新发前缀后自动恢复", ok and bool(pc_wait_slaac()), str(v6(p)))


# ───────────── V6：IPv6 防火墙 ─────────────


def section_v6(p: fw.Panel, pc: str) -> None:
    log("──── V6 IPv6 防火墙")
    rules = sh("nft list ruleset")[1]
    check("V6：放行 DHCPv6 回包（来自 fe80::/10 的 547→546），否则 PD 拿不到", "sport 547" in rules and "dport 546" in rules, "")
    check("V6：input 链放行 ND（邻居 / 路由器通告）和 PMTU（packet-too-big）", "nd-neighbor-solicit" in rules and "packet-too-big" in rules and "nd-router-advert" in rules, "")
    fwd = sh("nft list chain inet ferrite forward")[1]
    check("V6：forward 链也放行 PMTU / 目的不可达 / 超时等必需 ICMPv6", "packet-too-big" in fwd and "destination-unreachable" in fwd, fwd[-300:])
    nat = [l for l in rules.splitlines() if ("masquerade" in l or "dnat" in l) and "ct status" not in l]
    check("V6：所有地址转换规则都限定 IPv4（meta nfproto ipv4），没有 NAT66", bool(nat) and all("meta nfproto ipv4" in l for l in nat), "\n".join(nat))
    check("V6：IPv6 转发已打开（forwarding=1）", open("/proc/sys/net/ipv6/conf/all/forwarding").read().strip() == "1", "")
    # 让电脑暂时不听 RA 里的 MTU、按 1500 发大包：路由器转发到 pppoe-wan（1492）时必须回 packet-too-big
    sh("ip netns exec lanpc sysctl -q -w net.ipv6.conf.pc0.accept_ra_mtu=0 net.ipv6.conf.pc0.mtu=1500")
    ns("lanpc", "ip -6 route flush cache")
    ok, out = ping6("lanpc", ISP_HOST6, size=1460, count=2)
    sh("ip netns exec lanpc sysctl -q -w net.ipv6.conf.pc0.accept_ra_mtu=1")
    check("V6：PMTU 正常：电脑按 1500 发大包时，路由器回 packet-too-big（mtu=1492）", "mtu=1492" in out.replace(" ", ""), out[-300:])
    ok, out = ping6("lanpc", ISP_HOST6, size=1400, count=2)
    check("V6：1400 字节的包能正常往返（MSS / MTU 没有黑洞）", ok, out[-200:])
    check("V6：外网主动连电脑的未放行端口 / ping 仍被拒", not fetch("isp", pc, PC_PORT_CLOSED) and not ping6("isp", pc, count=1)[0], "")
    dev_rules = [l.strip() for l in fwd.splitlines() if "ip6 daddr &" in l]
    check("V6：按设备放行的规则只针对这台设备的后 64 位（%s）" % iid_of(pc), len(dev_rules) == 1 and f"== {iid_of(pc)} " in dev_rules[0], "\n".join(dev_rules))


# ───────────── V7：应用、30 秒未确认回滚、立即回滚 ─────────────


def section_v7(p: fw.Panel, pc: str) -> None:
    log("──── V7 应用与回滚")
    cur = p.call("GET", "/api/ipv6/config")[1]["config"]
    fp0 = sysfp()
    # (a) 修改后不确认：30 秒后自动回滚
    mod = json.loads(json.dumps(cur))
    mod["devices"][0]["ports"].append({"proto": "udp", "port": 5353})
    b = v6_apply(p, mod, "V7a 修改（加一条 udp 5353）", confirm=False)
    if b.get("change_id"):
        check("V7a：应用后状态是“待确认”（pending 有倒计时）", bool((p.status("ipv6").get("pending") or {}).get("deadline_ms")), "")
        check("V7a：确认前规则里已经有新端口", "5353" in sh("nft list ruleset")[1], "")
        last = p.wait_outcome("ipv6", b["change_id"], limit=90)
        check("V7a：超时未确认 → 自动回滚，结局为 rolled_back_timeout 且完整", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True, str(last))
        check("V7a：回滚后所有 IPv6 文件、转发、radvd 状态与之前完全一致", sysfp() == fp0, f"{sysfp()} vs {fp0}")
        check("V7a：回滚后原有的放行仍可用、IPv4 完好", bool(fetch("isp", pc, PC_PORT_OPEN)) and v4_ok()[0], v4_ok()[1])
    # (b) 立即回滚
    b = v6_apply(p, mod, "V7b 修改再来一次", confirm=False)
    if b.get("change_id"):
        check("V7b：点“立即回滚”成功", p.decide("ipv6", "rollback-now", b["change_id"]) == 200, "")
        last = p.wait_outcome("ipv6", b["change_id"], limit=20)
        check("V7b：结局为 rolled_back_manual 且完整，指纹一致", last.get("kind") == "rolled_back_manual" and last.get("clean") is True and sysfp() == fp0, str(last))
    # (c) 关闭 IPv6（确认），再“首次启用但不确认” → 回到只有 IPv4 的样子
    off = json.loads(json.dumps(cur))
    off["enabled"] = False
    v6_apply(p, off, "V7c 关闭 IPv6")
    wait(wan4, 60)
    time.sleep(3)
    fp_off = sysfp()
    unit = sh("systemctl cat ferrite-pppoe.service")[1]
    check("V7c：关闭后 radvd 停止、转发恢复 0、pppd 不再带 +ipv6、防火墙里没有 IPv6 放行",
          sh("systemctl is-active ferrite-radvd.service")[1] != "active" and open("/proc/sys/net/ipv6/conf/all/forwarding").read().strip() == "0"
          and "+ipv6" not in unit and "ip6 daddr" not in fw.read("/etc/ferrite/firewall.nft"), "")
    check("V7c：关闭后 IPv4 完好", bool(wait(lambda: v4_ok()[0], 40, 2)), v4_ok()[1])
    b = v6_apply(p, cur, "V7c 首次启用（不确认）", confirm=False)
    if b.get("change_id"):
        last = p.wait_outcome("ipv6", b["change_id"], limit=90)
        check("V7c：不确认 → 超时回滚完整", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True, str(last))
        check("V7c：回滚后与“关闭”时一模一样（文件、转发、radvd）", sysfp() == fp_off, f"{sysfp()} vs {fp_off}")
        check("V7c：回滚后 PPPoE 回到没有 +ipv6、IPv4 完好",
              "+ipv6" not in sh("systemctl cat ferrite-pppoe.service")[1] and bool(wait(lambda: v4_ok()[0], 60, 2)), v4_ok()[1])
    # 恢复启用，留给 V8
    v6_apply(p, cur, "V7 重新启用（确认），留给 V8")
    check("V7：重新启用后拿回前缀和电脑地址", bool(wait_lan_prefix(p, P60A)) and bool(pc_wait_slaac(60)), str(v6(p)))


# ───────────── V8：重启恢复（准备 / 验证）─────────────


def prepare_v8(p: fw.Panel, pc: str) -> None:
    log("──── V8 准备：留着 IPv6 启用并确认，记下指纹，等重启")
    ensure_no_pending(p)
    st = v6(p)
    state = {"sysfp": sysfp(), "parts": sysfp_parts(), "radvd_conf": fw.read("/etc/ferrite/radvd.conf"), "ula": ula_of(p), "lan_prefixes": st.get("lan_prefixes"), "delegated": st.get("delegated"),
             "fw": hashlib.sha256(fw.read("/etc/ferrite/firewall.nft").encode()).hexdigest()[:16], "pc_iid": iid_of(pc),
             "panel_pw": fw.read(f"{RUN}/panel-pw")}
    write(STATE, json.dumps(state))
    os.chmod(STATE, 0o600)
    log(f"重启前现场：{json.dumps({k: v for k, v in state.items() if k not in ('panel_pw', 'radvd_conf')})}")


def ensure_no_pending(p: fw.Panel) -> None:
    pend = p.status("ipv6").get("pending")
    if pend:
        p.decide("ipv6", "rollback-now", pend.get("change_id"))
        time.sleep(2)


# ───────────── 主流程 ─────────────


def need_lab() -> None:
    if "isp" not in sh("ip netns list")[1] or "lanpc" not in sh("ip netns list")[1]:
        raise RuntimeError("实验环境没就绪：需要 isp 和 lanpc 命名空间（先跑 isp-up.sh、lan-up.sh）")
    # 假运营商的 PPPoE 服务端不在了（比如上次是用 systemd-run 跑的脚本，结束时整组进程被收走）：重建运营商这一侧
    if "pppoe-server" not in sh("ip netns pids isp | xargs -r -n1 -I{} cat /proc/{}/comm")[1]:
        log("假运营商的 PPPoE 服务端不在了，重建 isp 命名空间")
        sh(f"{LAB}/isp-down.sh", 60)
        sh(f"{LAB}/isp-up.sh", 60)
        if not wait(wan4, 90):
            redial("重建运营商后重新拨号")
    if not wait(wan4, 30):
        raise RuntimeError("PPPoE 没有拨通（pppoe-wan 没有 10.64.x 地址）")
    if not os.path.exists(f"{REPO}/target/debug/ferrite-panel") or not os.path.exists(f"{REPO}/target/debug/ferrite-agent"):
        raise RuntimeError("虚拟机里还没编译：先在 ~/ferrite 里 cargo build --offline")


def main_phase() -> None:
    open(fw.DETAIL, "w").close()
    need_lab()
    for f in CONFLICT_FILES:
        if os.path.exists(f):
            os.remove(f)
    lg_module().start_agent_unit()
    t = start_test_panel(fresh=True)
    p = login_fresh(t)
    log("测试面板已启动（一次性账号，密码只存在 root 才能读的状态文件里）")
    try:
        base(p)
        sh(f"{LAB}/fw-lab.sh up", 30)
        sh(f"{LAB}/lan-client.sh dhcp", 40)
        setup_fakes(P60A)
        ok, d = v4_ok()
        check("准备：IPv6 之前 IPv4 基线正常（PPPoE、局域网电脑上网）", ok, d)
        section_v1(p)
        section_v2(p)
        pc = section_v3(p)
        pc = section_v4(p, pc)
        section_v5(p)
        pc = pc_global() or pc
        section_v6(p, pc)
        section_v7(p, pc)
        pc = pc_global() or pc
        prepare_v8(p, pc)
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果，并把实验环境还原
        check("脚本意外中止", False, repr(e)[:400])
        for f in CONFLICT_FILES:
            if os.path.exists(f):
                os.remove(f)
        cleanup_lab(p)
    finally:
        stop_test_panel()


def v8_prep_phase() -> None:
    """只为 V8 准备现场（不跑 V1～V7）：启用 IPv6 + 一条设备规则，等前缀和电脑地址都到位后记下指纹"""
    open(fw.DETAIL, "w").close()
    need_lab()
    lg_module().start_agent_unit()
    t = start_test_panel(fresh=True)
    p = login_fresh(t)
    try:
        base(p)
        sh(f"{LAB}/fw-lab.sh up", 30)
        sh(f"{LAB}/lan-client.sh dhcp", 40)
        setup_fakes(P60A)
        b = v6_apply(p, v6_cfg(devices=[device("测试电脑", "::ff:fe00:5010")]), "V8 准备 启用 IPv6")
        if b.get("result") != "applied":
            raise RuntimeError("IPv6 没有应用成功，不留 V8 现场")
        if not check("V8 准备：拿到前缀、电脑 SLAAC 出地址", bool(wait_lan_prefix(p, P60A)) and bool(pc_wait_slaac(60)), str(v6(p))):
            raise RuntimeError("前缀或电脑地址没到位，不留 V8 现场")
        check("V8 准备：页面没有未应用的改动", not p.status("ipv6").get("unapplied_changes"), "")
        time.sleep(15)  # 让后台前缀监视再跑一轮，确认 radvd.conf 已经稳定
        prepare_v8(p, pc_global() or "::ff:fe00:5010")
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
        cleanup_lab(p)
    finally:
        stop_test_panel()


def restore_user_services() -> None:
    log("恢复：启动 agent 和你的面板（8080）")
    lg_module().start_agent_unit()
    sh(f"cd {REPO} && runuser -u lab -- env FERRITE_DATA_DIR={fw.USER_DATA} setsid ./target/debug/ferrite-panel "
       f"> /tmp/ferrite-panel-user.log 2>&1 < /dev/null &")


def after_reboot_phase() -> None:
    open(fw.DETAIL, "a").close()
    log("──── V8 重启后")
    st = json.load(open(STATE))
    now = sysfp_parts()
    if now.get("radvd-active") != "active":  # 记下开机后 radvd 的情况，方便查原因
        log("开机后 radvd 状态：" + sh("systemctl status ferrite-radvd.service --no-pager -n 15")[1][-1500:])
    if fw.read("/etc/ferrite/radvd.conf") != st.get("radvd_conf"):
        log("radvd.conf 与重启前不同：\n重启前：\n" + str(st.get("radvd_conf")) + "\n现在：\n" + fw.read("/etc/ferrite/radvd.conf"))
    # 开机后 radvd 可能还在启动 / 自动重启中：最多等 30 秒，期间不做任何干预
    up = wait(lambda: sh("systemctl is-active ferrite-radvd.service")[1] == "active", 30, 2)
    check("V8：ferrite-radvd 开机后自己运行起来（不靠 agent / 脚本干预）", bool(up), sh("systemctl status ferrite-radvd.service --no-pager -n 8")[1][-800:])
    now = sysfp_parts()
    check("V8：重启后 IPv6 的文件、转发、radvd 状态与重启前一致（指纹）", sysfp() == st["sysfp"], fp_diff(st.get("parts", {}), now))
    check("V8：防火墙规则文件与重启前一致，ferrite-firewall 开机自动加载", hashlib.sha256(fw.read("/etc/ferrite/firewall.nft").encode()).hexdigest()[:16] == st["fw"]
          and sh("systemctl is-active ferrite-firewall.service")[1] == "active", "")
    check("V8：ferrite-radvd 已设为开机启动", sh("systemctl is-enabled ferrite-radvd.service")[1] == "enabled", sh("systemctl is-enabled ferrite-radvd.service")[1])
    check("V8：IPv6 转发开机即为 1、pppd 带 +ipv6",
          open("/proc/sys/net/ipv6/conf/all/forwarding").read().strip() == "1" and "+ipv6" in sh("systemctl cat ferrite-pppoe.service")[1], "")
    log("重建实验环境：运营商、局域网电脑、假 PD 服务器、agent、测试面板")
    sh(f"{LAB}/isp-up.sh", 60)
    sh(f"{LAB}/lan-up.sh", 30)
    lg_module().start_agent_unit()
    setup_fakes(P60A)
    a = fw.wait_wan("pppoe", 60) or (redial("开机后没自动拨通，手动重拨") and wan4())
    check("V8：PPPoE 开机自动拨通（带 +ipv6）", bool(a), f"WAN={a}")
    sh(f"{LAB}/fw-lab.sh up", 30)
    sh(f"{LAB}/lan-client.sh dhcp", 40)
    start_test_panel(fresh=False)
    p = login_saved(st["panel_pw"])
    got = wait_lan_prefix(p, P60A, 90)
    s6 = v6(p)
    check("V8：重启后重新拿到前缀 %s，br-lan 前缀恢复" % P60A, s6.get("delegated") == P60A and first64(P60A).split("/")[0] in got, str(s6))
    check("V8：ULA 与重启前相同（固定不变）", ula_of(p) == st["ula"], f"{ula_of(p)} vs {st['ula']}")
    check("V8：radvd 在运行、面板显示 IPv6 已应用且没有未应用改动",
          bool(s6.get("radvd_running")) and not p.status("ipv6").get("unapplied_changes"), str(p.status("ipv6"))[:300])
    pc = pc_wait_slaac(60)
    check("V8：局域网电脑重新 SLAAC 出公网地址，后 64 位不变", bool(pc) and iid_of(pc) == st["pc_iid"], f"{pc} {st['pc_iid']}")
    check("V8：设备规则重启后照样生效", bool(pc) and bool(wait(lambda: fetch("isp", pc, PC_PORT_OPEN), 20, 2)), "")
    check("V8：未放行端口照样被拒", bool(pc) and not fetch("isp", pc, PC_PORT_CLOSED), "")
    check("V8：电脑照样能上外网 IPv6", ping6("lanpc", ISP_HOST6)[0], "")
    ok, d = v4_ok()
    check("V8：重启后 IPv4 完好", ok, d)
    cleanup_lab(p)
    stop_test_panel()
    sh(f"rm -rf {TEST_DATA} {RUN}/panel-pw")
    os.remove(STATE)
    restore_user_services()


def cleanup_phase() -> None:
    """随时可单独运行：把 IPv6 关掉并还原实验环境（用在某次运行中途出意外的时候）"""
    open(fw.DETAIL, "a").close()
    p = None
    pw = None
    if os.path.exists(STATE):
        pw = json.load(open(STATE)).get("panel_pw")
    elif os.path.exists(f"{RUN}/panel-pw"):
        pw = fw.read(f"{RUN}/panel-pw").strip()
    if pw and os.path.isdir(TEST_DATA):
        lg_module().start_agent_unit()
        start_test_panel(fresh=False)
        p = login_saved(pw)
    cleanup_lab(p)
    stop_test_panel()
    if os.path.exists(STATE):
        os.remove(STATE)
    restore_user_services()


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("请用 root 运行")
    if subprocess.run(["systemd-detect-virt", "--vm", "--quiet"]).returncode != 0:
        sys.exit("没有检测到虚拟机环境，拒绝运行")
    phase = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        if phase == "main":
            main_phase()
        elif phase == "after-reboot":
            after_reboot_phase()
        elif phase == "cleanup":
            cleanup_phase()
        elif phase == "v8-prep":
            v8_prep_phase()
        else:
            sys.exit("用法：v6-e2e.py main | after-reboot | cleanup | v8-prep")
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果
        check("脚本意外中止", False, repr(e)[:400])
    fw.write_results({"main": "V1～V7（含 V8 准备）", "after-reboot": "V8", "cleanup": "收尾", "v8-prep": "V8 准备"}.get(phase, phase))
    log("全部完成")
