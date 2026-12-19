#!/usr/bin/env python3
"""迁移前补齐的 5 项功能（F1～F5）的虚拟机实测 G1～G6（只在实验虚拟机里以 root 运行）。

做法（沿用 v6-e2e 的实验环境和测试面板）：
- 测试面板：临时服务 ferrite-panel.service，127.0.0.1:8081，独立数据目录、一次性账号；你的面板（8080）不受影响。
- 光猫：isp 命名空间里 192.0.2.1（实验运营商自带的 DHCP 服务，会下发网关、121 路由、DNS——正好用来验证“这些都不用”）
  和手工加的 192.168.100.1/24，各起一个“光猫管理页”。
- 容器 / Tailscale：在虚拟机里新建 docker0、br-mig1 两个网桥和 tailscale0（veth），另一端分别放进命名空间
  ctr1、ctr2、tsnet；再建一张模拟 Docker 自己做 DNAT 的表 ip migsim（18087 → 容器 80）。全部是脚本自己建、自己删的。
- 路由器本机的“服务”：32123/tcp、32123/udp、41641/udp 是要开放的，32124/tcp、41642/udp 是对照（有服务但不开放）。
- 会动网络的地方：WAN 配置（光猫通道）会改 wan0 并让 PPPoE 重拨；防火墙规则多次应用 / 回滚；G5 临时启用 IPv6（重拨两次）。
  全部在虚拟机的实验网络里，不碰 enp0s1；任何一步出意外，agent 的 30 秒未确认自动回滚兜底。

用法：
  sudo python3 mig-e2e.py main           # G1～G6 主体，最后留下“迁移后的样子”等重启
  sudo python3 mig-e2e.py after-reboot   # G6 重启部分：虚拟机重启后运行，并把实验环境还原
结果摘要写到 /home/lab/mig-e2e-result.txt，详细过程写到 /home/lab/mig-e2e.log。
"""

from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v6 = _load("v6_e2e", "v6-e2e.py")
fw = v6.fw
fw.DETAIL = f"{fw.HOME}/mig-e2e.log"
fw.RESULT = f"{fw.HOME}/mig-e2e-result.txt"
v6.TEST_DATA = f"{fw.HOME}/ferrite-migtest-data"
log, check, sh, ns, wait = fw.log, fw.check, v6.sh, v6.ns, v6.wait
LAB = fw.LAB

RUN = "/run/ferrite-mige2e"
SRV = f"{RUN}/srv.py"
STATE = "/root/mig-e2e-state.json"  # 重启后要用：指纹、测试面板的一次性密码（root 才能读）
WAN_FILE = "/etc/systemd/network/10-ferrite-wan.network"
MODEM_DHCP_IP, MODEM_STATIC_IP, MODEM_STATIC_ME = "192.0.2.1", "192.168.100.1", "192.168.100.2/24"
CTR1, CTR2, TS_PEER = "172.17.0.2", "172.31.0.2", "100.88.0.2"
SIM_LINKS = ["docker0", "br-mig1", "tailscale0", "vmig1", "vmig2"]
SIM_NS = ["ctr1", "ctr2", "tsnet"]
FWD_IFS = ["docker0", "br-*", "tailscale0"]
OPEN = [
    {"name": "example-service", "proto": "both", "port": 32123, "enabled": True},
    {"name": "tailscale", "proto": "udp", "port": 41641, "enabled": True},
]
PPPOE_MODEM_DHCP = {**v6.PPPOE, "modem": {"mode": "dhcp"}}
PPPOE_MODEM_STATIC = {**v6.PPPOE, "modem": {"mode": "static", "address": MODEM_STATIC_ME}}

# 通用的小服务：http 模式回 “名字 peer=来源地址”，udp 模式原样回 “名字 peer=来源地址”
SRV_CODE = r'''
import http.server, socket, sys
kind, name, host, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
if kind == "udp":
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind((host, port))
    while True:
        d, a = s.recvfrom(2048)
        s.sendto(f"{name} peer={a[0]}".encode(), a)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = f"{name} peer={self.client_address[0]}\n".encode()
        self.send_response(200)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a):
        pass
class S(http.server.ThreadingHTTPServer):
    address_family = fam
S((host, port), H).serve_forever()
'''


# ───────────── 小工具 ─────────────


def start_srv(netns: str | None, kind: str, name: str, host: str, port: int) -> None:
    prefix = ["ip", "netns", "exec", netns] if netns else []
    subprocess.Popen(prefix + ["python3", "-I", SRV, kind, name, host, str(port)],
                     stdout=subprocess.DEVNULL, stderr=open(f"{RUN}/srv.err", "a"), start_new_session=True)


def stop_srvs() -> None:
    sh("pkill -f '[/]run/ferrite-mige2e/srv.py'")


def http_get(netns: str | None, addr: str, port: int = 80) -> str | None:
    cmd = f"curl -s -m 4 http://{addr}:{port}/"
    rc, out = ns(netns, cmd, 10) if netns else sh(cmd, 10)
    return out if rc == 0 and "peer=" in out else None


def udp_probe(netns: str, addr: str, port: int) -> str | None:
    code = (
        "import socket,sys;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);"
        "s.sendto(b'x',(sys.argv[1],int(sys.argv[2])));print(s.recvfrom(200)[0].decode())"
    )
    rc, out = ns(netns, f"python3 -I -c \"{code}\" {addr} {port}", 10)
    return out if rc == 0 and "peer=" in out else None


def dns_query(server: str, name: str) -> list[str] | None:
    """从局域网电脑向 server:53（IPv4 或 IPv6 地址都行）查 A 记录；没有应答返回 None，有应答返回答案列表（可能为空）"""
    code = (
        "import socket,struct,sys,ipaddress\n"
        "q=b''.join(bytes([len(x)])+x.encode() for x in sys.argv[2].split('.'))+b'\\0'\n"
        "m=struct.pack('>HHHHHH',0x1234,0x0100,1,0,0,0)+q+struct.pack('>HH',1,1)\n"
        "f=socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET\n"
        "s=socket.socket(f,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(m,(sys.argv[1],53))\n"
        "d=s.recv(2048); an=struct.unpack('>H',d[6:8])[0]; i=12\n"
        "print('ANSWERED')\n"
        "while d[i]: i+=d[i]+1\n"
        "i+=5\n"
        "for _ in range(an):\n"
        "    i+=2 if (d[i]&0xc0)==0xc0 else 0\n"
        "    t,_c,_ttl,l=struct.unpack('>HHIH',d[i:i+10]); i+=10\n"
        "    if t==1: print(ipaddress.IPv4Address(d[i:i+l]))\n"
        "    i+=l\n")
    rc, out = ns("lanpc", f"python3 -I -c \"{code}\" {server} {name}", 10)
    words = out.split()
    if rc != 0 or "ANSWERED" not in words:
        return None
    return [w for w in words if w != "ANSWERED"]


def dns_a(server: str, name: str) -> list[str]:
    return dns_query(server, name) or []


def modem_path(addr: str) -> str:
    """路由器去光猫地址走哪块网卡（实验里假运营商自己也有这个地址，所以“打不开”要看是不是经 wan0 直达）"""
    m = re.search(r" dev (\S+)", sh(f"ip -4 route get {addr}")[1])
    return m.group(1) if m else "?"


def addrs4(dev: str) -> list[str]:
    return re.findall(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", sh(f"ip -4 -o addr show dev {dev}")[1])


def file_hash(path: str) -> str:
    return hashlib.sha256(fw.read(path).encode()).hexdigest()[:16]


def unrelated_fp() -> tuple[str, str]:
    """和实验无关的网络状态：管理网卡 enp0s1 的地址和非默认路由、Ferrite 和本脚本以外的 nft 表、你的面板（8080）"""
    tables = "\n".join(l for l in sh("nft list tables")[1].splitlines() if l.strip() not in ("table inet ferrite", "table ip migsim"))
    # -s：不带计数器（计数器一直在变，不算状态变化）
    other = "".join(sh(f"nft -s list {t.strip()}")[1] for t in tables.splitlines() if t.startswith("table "))
    parts = {
        # 只看 IPv4：enp0s1 的 IPv6 SLAAC / 临时地址重启后要等路由通告才重新出现，和本项目无关
        "enp0s1-地址": sh("ip -4 -o addr show dev enp0s1 | awk '{print $3, $4}'")[1],
        "enp0s1-路由": "\n".join(l for l in sh("ip route show dev enp0s1")[1].splitlines() if not l.startswith("default")),
        "其它 nft 表": tables + other,
        "你的面板": str(sh("curl -s -o /dev/null -w '%{http_code}' -m 3 http://127.0.0.1:8080/api/health")[1]),
    }
    h = hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:12]
    return h, json.dumps(parts, ensure_ascii=False)[:600]


def default_via_pppoe() -> tuple[bool, str]:
    d = sh("ip -4 route show default")[1]
    g = sh(f"ip -4 route get {fw.INET}")[1]
    return "pppoe-wan" in d and "wan0" not in d and "dev pppoe-wan" in g, f"默认路由={d!r} 去假外网={g!r}"


def wan_up(limit: int = 60) -> str | None:
    return fw.wait_wan("pppoe", limit) or (v6.redial("没有自动拨通，手动重拨") and v6.wan4())


def mig_fw(pc: str, open_ports: bool = True, fwd: bool = True, dns: bool = False, ping: bool = False) -> dict:
    cfg = fw.fw_cfg(fw.forwards(pc), ping=ping)
    cfg["open_ports"] = [dict(o, enabled=open_ports) for o in OPEN]
    cfg["forward_ifaces"] = list(FWD_IFS) if fwd else []
    cfg["force_lan_dns"] = dns
    return cfg


# ───────────── 模拟环境：建与拆 ─────────────


def setup_sim() -> None:
    """docker0 / br-mig1 网桥 + 容器命名空间、tailscale0 + 对端命名空间、模拟 Docker 的 DNAT 表、各种小服务"""
    teardown_sim()
    os.makedirs(RUN, exist_ok=True)
    v6.write(SRV, SRV_CODE)
    for br, cidr, veth, nsn, ip in (("docker0", "172.17.0.1/16", "vmig1", "ctr1", CTR1), ("br-mig1", "172.31.0.1/16", "vmig2", "ctr2", CTR2)):
        sh(f"ip link add {br} type bridge && ip addr add {cidr} dev {br} && ip link set {br} up")
        sh(f"ip netns add {nsn} && ip -n {nsn} link set lo up")
        sh(f"ip link add {veth} type veth peer name eth0 netns {nsn} && ip link set {veth} master {br} up")
        sh(f"ip -n {nsn} addr add {ip}/16 dev eth0 && ip -n {nsn} link set eth0 up && ip -n {nsn} route add default via {cidr.split('/')[0]}")
        start_srv(nsn, "http", nsn, "0.0.0.0", 80)
    sh("ip netns add tsnet && ip -n tsnet link set lo up")
    sh("ip link add tailscale0 type veth peer name eth0 netns tsnet && ip addr add 100.88.0.1/24 dev tailscale0 && ip link set tailscale0 up")
    sh(f"ip -n tsnet addr add {TS_PEER}/24 dev eth0 && ip -n tsnet link set eth0 up && ip -n tsnet route add default via 100.88.0.1")
    # 模拟 Docker 发布端口：它自己的 DNAT（不在 Ferrite 的表里）
    v6.write(f"{RUN}/migsim.nft", f'table ip migsim {{\n\tchain pre {{\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n'
                                  f'\t\tiifname != "docker0" tcp dport 18087 dnat to {CTR1}:80\n\t}}\n}}\n')
    sh(f"nft -f {RUN}/migsim.nft")
    # 光猫管理页（两个网段各一个）
    sh(f"ip -n isp addr replace {MODEM_STATIC_IP}/24 dev isp0")
    start_srv("isp", "http", "modem-dhcp", MODEM_DHCP_IP, 80)
    start_srv("isp", "http", "modem-static", MODEM_STATIC_IP, 80)
    # 路由器本机的服务：开放的和对照的
    for kind, name, port in (("http", "router-32123", 32123), ("http", "router-32124", 32124),
                             ("udp", "router-32123u", 32123), ("udp", "router-41641", 41641), ("udp", "router-41642", 41642)):
        start_srv(None, kind, name, "0.0.0.0", port)
    time.sleep(1.5)


def teardown_sim() -> None:
    stop_srvs()
    sh("nft delete table ip migsim")
    for n in SIM_LINKS:
        sh(f"ip link del {n}")
    for n in SIM_NS:
        sh(f"ip netns del {n}")
    sh(f"ip -n isp addr del {MODEM_STATIC_IP}/24 dev isp0")


def sim_safe() -> None:
    """名字撞上了不是本脚本建的东西就不干（例如虚拟机里真装了 Docker / Tailscale）"""
    if sh("command -v dockerd")[0] == 0 or sh("command -v tailscaled")[0] == 0:
        raise RuntimeError("虚拟机里装了 Docker 或 Tailscale，本脚本要新建同名网卡，拒绝运行")
    if os.path.exists("/etc/systemd/system/ferrite-panel.service"):
        raise RuntimeError("虚拟机里装着正式版 ferrite-panel.service，会和测试面板的临时服务同名，请先卸载")


# ───────────── 各节 ─────────────


def g1(p) -> None:
    log("──── G1 光猫管理通道")
    check("G1：开通道前 wan0 没有 IPv4 地址", addrs4("wan0") == [], str(addrs4("wan0")))
    check("G1：开通道前去光猫地址不经 wan0（没有光猫通道）", modem_path(MODEM_DHCP_IP) != "wan0", modem_path(MODEM_DHCP_IP))

    if fw.apply_confirm(p, "wan", PPPOE_MODEM_DHCP, "G1 自动获取"):
        wan = wan_up()
        got = wait(lambda: [a for a in addrs4("wan0") if a.startswith("192.0.2.")], 30)
        check("G1：wan0 从光猫 DHCP 拿到 192.0.2.x", bool(got), str(addrs4("wan0")))
        ok, d = default_via_pppoe()
        check("G1：默认路由和去外网的路由仍走 PPPoE（光猫给的网关、121 路由都没用）", ok, d)
        st = sh("networkctl status wan0 --no-pager")[1]
        check("G1：没有采用光猫下发的 DNS", "198.51.100.54" not in st, st[-300:])
        body = http_get("lanpc", MODEM_DHCP_IP)
        me = got[0].split("/")[0] if got else "?"
        check("G1：局域网电脑能打开光猫页，光猫看到的来源是路由器 wan0 地址（已伪装）", bool(body) and f"peer={me}" in body, f"{body} wan0={me}")
        check("G1：局域网电脑上外网照常，来源是 PPPoE 地址", fw.lan_http() and fw.inet_last_client() == wan, f"记录={fw.inet_last_client()} WAN={wan}")

    if fw.apply_confirm(p, "wan", PPPOE_MODEM_STATIC, "G1 手动地址"):
        wan_up()
        ok4 = wait(lambda: addrs4("wan0") == [MODEM_STATIC_ME], 30)
        check("G1：wan0 只有手动指定的 192.168.100.2/24（DHCP 地址已释放）", bool(ok4), str(addrs4("wan0")))
        body = http_get("lanpc", MODEM_STATIC_IP)
        check("G1：局域网电脑能打开 192.168.100.1 光猫页，来源是 192.168.100.2", bool(body) and "peer=192.168.100.2" in body, str(body))
        ok, d = default_via_pppoe()
        check("G1：默认路由仍走 PPPoE", ok, d)

    if fw.apply_confirm(p, "wan", v6.PPPOE, "G1 关闭通道"):
        wan_up()
        check("G1：关闭后 wan0 没有 IPv4 地址", bool(wait(lambda: addrs4("wan0") == [], 30)), str(addrs4("wan0")))
        body = http_get("lanpc", MODEM_STATIC_IP)
        check("G1：关闭后去光猫地址不经 wan0，光猫看不到来自 wan0 的访问",
              modem_path(MODEM_STATIC_IP) != "wan0" and not (body and "peer=192.168.100.2" in body), f"{modem_path(MODEM_STATIC_IP)} {body}")
    # 后面一直开着“自动获取”（最像迁移后的样子）
    fw.apply_confirm(p, "wan", PPPOE_MODEM_DHCP, "G1 恢复自动获取")
    wan_up()
    wait(lambda: [a for a in addrs4("wan0") if a.startswith("192.0.2.")], 30)


def g2(p, pc: str) -> None:
    log("──── G2 对外开放本机端口")
    wan = fw.wan_addr()
    fw.apply_confirm(p, "firewall", mig_fw(pc, open_ports=False, fwd=False), "G2 基线（不开放）")
    check("G2：不开放时外网连不上 32123/tcp", http_get("isp", wan, 32123) is None)
    check("G2：不开放时外网连不上 41641/udp", udp_probe("isp", wan, 41641) is None)

    cfg = mig_fw(pc, fwd=False)
    fw.preflight_all_pass(p, cfg)
    if fw.apply_confirm(p, "firewall", cfg, "G2 开放"):
        check("G2：外网能连 32123/tcp", bool(http_get("isp", wan, 32123)))
        check("G2：外网能连 32123/udp", bool(udp_probe("isp", wan, 32123)))
        check("G2：外网能连 41641/udp", bool(udp_probe("isp", wan, 41641)))
        check("G2：没开放的 32124/tcp 仍被拒（服务在，但防火墙挡住）", http_get("isp", wan, 32124) is None and bool(http_get(None, "127.0.0.1", 32124)))
        check("G2：没开放的 41642/udp 仍被拒", udp_probe("isp", wan, 41642) is None)
        check("G2：WAN 入站 SSH 仍被拒", not fw.isp_tcp(wan, 22))
        check("G2：端口转发照常（WAN:8080 → 局域网电脑）", fw.isp_fwd_http(wan))
        check("G2：规则文件里没有开放端口的名称（名称不进 nft）", "example-service" not in fw.read(fw.RULES))
    bad = mig_fw(pc, fwd=False)
    bad["open_ports"].append({"name": "撞转发", "proto": "tcp", "port": fw.TCP_FWD, "enabled": True})
    s, b = p.save("firewall", bad)
    check("G2：开放端口和端口转发的外部端口冲突 → 保存被拦（400）", s == 400 and "端口转发" in str(b), f"{s} {b}")
    warn = mig_fw(pc, fwd=False)
    warn["open_ports"].append({"name": "面板", "proto": "tcp", "port": 8081, "enabled": True})
    _, pv = p.call("POST", "/api/firewall/preview", warn)
    check("G2：开放面板端口 → 预览给出提醒", any("面板" in i.get("message", "") and i.get("level") == "warning" for i in pv.get("issues", [])), str(pv.get("issues")))
    p.save("firewall", cfg)


def g3_g4(p, pc: str) -> None:
    log("──── G3 允许转发的网口（docker0、br-*、tailscale0）")
    wan = fw.wan_addr()
    check("G3：不允许转发时，容器上不了外网", ns("ctr1", f"curl -s -m 4 http://{fw.INET}/")[0] != 0)
    check("G3：不允许转发时，Tailscale 对端访问不了局域网电脑", ns("tsnet", f"curl -s -m 4 http://{pc}/")[0] != 0)
    for bad in (["wan0"], ["wan*"], ["ppp*"], ["*"]):
        s, b = p.save("firewall", dict(mig_fw(pc), forward_ifaces=bad))
        check(f"G3：允许转发写 {bad[0]} 会匹配 WAN 或不合法 → 保存被拦（400）", s == 400, f"{s} {b}")
    cfg = mig_fw(pc)
    fw.preflight_all_pass(p, cfg)
    if fw.apply_confirm(p, "firewall", cfg, "G3 允许转发"):
        live = fw.live_table() or ""
        check("G3：内核规则里有通配 br-*", 'iifname "br-*" accept' in live, live[-400:])
        rc, out = ns("ctr1", f"curl -s -m 4 http://{fw.INET}/")
        check("G3：docker0 里的容器能上外网，来源是 WAN 地址（已伪装）", rc == 0 and "ferrite-fake-internet" in out and fw.inet_last_client() == wan,
              f"{out[:60]} 记录={fw.inet_last_client()} WAN={wan}")
        rc, out = ns("ctr2", f"curl -s -m 4 http://{fw.INET}/")
        check("G3：br-mig1（通配 br-* 匹配）里的容器能上外网", rc == 0 and "ferrite-fake-internet" in out, out[:80])
        rc, out = ns("tsnet", f"curl -s -m 4 http://{pc}/")
        check("G3：Tailscale 对端能访问局域网电脑", rc == 0 and "hello-from-lan-pc" in out, out[:80])
        check("G3：局域网电脑能访问容器", bool(http_get("lanpc", CTR1)))
        check("G3：转发网口没进信任区：容器连不上路由器的 SSH", ns("ctr1", "timeout 4 bash -c 'exec 3<>/dev/tcp/172.17.0.1/22'")[0] != 0)

    log("──── G4 Docker 自己发布的端口不从外网放行")
    check("G4：模拟 Docker 的 DNAT 表在（ip migsim，18087 → 容器 80）", "18087" in sh("nft list table ip migsim")[1])
    check("G4：外网访问 WAN:18087 不通（不是 Ferrite 的转发，转发链不放行）", http_get("isp", wan, 18087) is None)
    body = http_get("lanpc", "192.168.50.1", 18087)
    check("G4：局域网访问路由器:18087 能到容器（局域网照常可用）", bool(body) and body.startswith("ctr1"), str(body))
    check("G4：Ferrite 自己的端口转发照常（WAN:8080）", fw.isp_fwd_http(wan))
    check("G4：Ferrite 自己的 UDP 转发照常（WAN:9053）", fw.isp_fwd_udp(wan))
    live = fw.live_table() or ""
    rules = fw.read(fw.RULES)
    check("G4：转发链里没有笼统的 ct status dnat accept，只按转发目标逐条放行",
          "ct status dnat accept" not in live and "ct status dnat accept" not in rules
          and "ct status dnat meta nfproto ipv4 ip daddr" in rules and "ct status dnat ip daddr" in live, "")


def g5(p, pc: str) -> None:
    log("──── G5 强制局域网用路由器 DNS")
    check("G5：不强制时，发给外部地址的 DNS 查询没有应答", dns_a(fw.INET, "ferrite.lan") == [])
    check("G5：直接问路由器能解析 ferrite.lan", dns_a("192.168.50.1", "ferrite.lan") == ["192.168.50.1"], str(dns_a("192.168.50.1", "ferrite.lan")))
    cfg = mig_fw(pc, dns=True)
    fw.preflight_all_pass(p, cfg)
    if fw.apply_confirm(p, "firewall", cfg, "G5 强制 DNS（IPv4）"):
        got = dns_a(fw.INET, "ferrite.lan")
        check("G5：发给外部地址 198.51.100.1:53 的查询被路由器接管（答 192.168.50.1）", got == ["192.168.50.1"], str(got))
        check("G5：IPv6 没启用时没有 IPv6 劫持规则", "nfproto ipv6" not in (fw.live_table() or ""))
        check("G5：局域网上外网照常", fw.lan_http())

    log("G5：临时启用 IPv6（PPPoE 会重拨）")
    v6.setup_fakes(v6.P60A)
    r = v6.v6_apply(p, v6.v6_cfg(), "G5 启用 IPv6")
    if r.get("result") == "applied":
        ula = ipaddress.IPv6Address(v6.ula_of(p))
        router = str(ipaddress.IPv6Address(int(ula) | 1))
        v6.pc_wait_slaac(60)
        live = fw.live_table() or ""
        check(f"G5：IPv6 启用后自动带上 IPv6 劫持（改送到 [{router}]:53）", f"dnat ip6 to [{router}]:53" in live, live[-500:])
        direct = wait(lambda: dns_query(router, "ferrite.lan"), 15, 3)
        check(f"G5：经 IPv6 直接问路由器 [{router}]:53 能答 ferrite.lan", direct == ["192.168.50.1"], str(direct))
        got = wait(lambda: dns_query(v6.ISP_HOST6, "ferrite.lan"), 15, 3)
        check(f"G5：发给外部 IPv6 地址 [{v6.ISP_HOST6}]:53 的查询被路由器接管（答 192.168.50.1）", got == ["192.168.50.1"], str(got))
        if fw.apply_confirm(p, "firewall", mig_fw(pc, dns=False), "G5 关闭强制 DNS"):
            check("G5：关闭后 IPv6 查询外部地址不再被接管", dns_query(v6.ISP_HOST6, "ferrite.lan") is None)
            check("G5：关闭后 IPv4 查询外部地址不再被接管", dns_a(fw.INET, "ferrite.lan") == [])
        fw.apply_confirm(p, "firewall", mig_fw(pc, dns=True), "G5 重新打开强制 DNS")
    v6.cleanup_lab(p)  # 关 IPv6、PPPoE 回到只有 IPv4、停假服务（里面也会关掉假外网，下面重新搭）
    sh(f"{LAB}/fw-lab.sh up", 30)
    sh(f"{LAB}/lan-client.sh dhcp", 40)
    check("G5：IPv6 关掉后不再有 IPv6 劫持规则，IPv4 劫持还在",
          "nfproto ipv6" not in (fw.live_table() or "") and dns_a(fw.INET, "ferrite.lan") == ["192.168.50.1"], "")


def g6(p, pc: str, ufp0: str) -> None:
    log("──── G6 回滚与无关网络")
    wan = fw.wan_addr()
    fp0, desc0 = fw.fingerprint()
    p.save("firewall", mig_fw(pc, open_ports=False, fwd=False, dns=False, ping=True))
    s, b = p.apply("firewall")
    if check("G6：防火墙改动应用（不确认）", b.get("result") == "applied", f"{s} {b}"):
        check("G6：待确认期间改动已生效（32123 关了）", http_get("isp", wan, 32123) is None)
        last = p.wait_outcome("firewall", b["change_id"])
        fp, desc = fw.fingerprint()
        check("G6：30 秒不确认 → 防火墙自动回滚完整", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True, str(last))
        check("G6：规则与改动前一字不差（指纹一致）", fp == fp0, f"{desc} / 之前 {desc0}")
        check("G6：回滚后开放端口、转发、DNS 劫持都恢复",
              bool(http_get("isp", wan, 32123)) and ns("ctr1", f"curl -s -m 4 http://{fw.INET}/")[0] == 0 and dns_a(fw.INET, "ferrite.lan") == ["192.168.50.1"], "")
    p.save("firewall", mig_fw(pc, dns=True))

    h0 = file_hash(WAN_FILE)
    p.save("wan", PPPOE_MODEM_STATIC)
    s, b = p.apply("wan")
    if check("G6：WAN 改成手动光猫地址（不确认）", b.get("result") == "applied", f"{s} {b}"):
        check("G6：待确认期间 wan0 是 192.168.100.2", bool(wait(lambda: MODEM_STATIC_ME in addrs4("wan0"), 20)), str(addrs4("wan0")))
        last = p.wait_outcome("wan", b["change_id"], 90)
        check("G6：WAN 30 秒不确认 → 自动回滚完整", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True, str(last))
        check("G6：WAN 配置文件与改动前一致", file_hash(WAN_FILE) == h0)
        back = wait(lambda: [a for a in addrs4("wan0") if a.startswith("192.0.2.")] and MODEM_STATIC_ME not in addrs4("wan0"), 40)
        check("G6：wan0 回到自动获取的地址", bool(back), str(addrs4("wan0")))
        check("G6：PPPoE 照常", bool(wan_up()))
    p.save("wan", PPPOE_MODEM_DHCP)

    ufp, udesc = unrelated_fp()
    check("G6：无关网络（enp0s1、其它 nft 表、你的 8080 面板）与开始时一致", ufp == ufp0, udesc)


def save_state(pw: str) -> None:
    st = {"fw": fw.fingerprint()[0], "wan": file_hash(WAN_FILE), "panel_pw": pw, "ufp": unrelated_fp()[0]}
    v6.write(STATE, json.dumps(st))
    os.chmod(STATE, 0o600)


def main_phase() -> None:
    open(fw.DETAIL, "w").close()
    sim_safe()
    v6.need_lab()
    os.makedirs(RUN, exist_ok=True)
    os.makedirs(v6.RUN, exist_ok=True)
    ufp0, udesc = unrelated_fp()
    log(f"开始时无关网络指纹 {ufp0}：{udesc}")
    v6.lg_module().start_agent_unit()
    t = v6.start_test_panel(fresh=True)
    p = v6.login_fresh(t)
    pw = fw.read(f"{v6.RUN}/panel-pw").strip()
    try:
        v6.base(p)
        sh(f"{LAB}/dhcp-server.sh start")
        sh(f"{LAB}/fw-lab.sh up", 30)
        sh(f"{LAB}/lan-client.sh dhcp", 40)
        pc = fw.pc_ip()
        if not pc or not fw.wan_addr():
            raise RuntimeError(f"前提不满足：局域网电脑={pc} WAN={fw.wan_addr()}")
        setup_sim()
        g1(p)
        g2(p, pc)
        g3_g4(p, pc)
        g5(p, pc)
        g6(p, pc, ufp0)
        save_state(pw)
        log("已留下迁移后的样子（光猫自动获取 + 开放端口 + 允许转发 + 强制 DNS），请重启虚拟机后运行 after-reboot")
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果，并把实验环境还原
        check("脚本意外中止", False, repr(e)[:400])
        restore(p)
    finally:
        fw.ensure_no_pending(p)
        v6.stop_test_panel()


def recheck_phase() -> None:
    """主阶段之后、重启之前：修了检查方法后重跑 G1、G3/G4、G5；结束状态和主阶段相同，重新记指纹"""
    fw.RESULT = f"{fw.HOME}/mig-e2e-recheck-result.txt"
    open(fw.DETAIL, "a").close()
    log("════ 复测 G1、G3、G4、G5")
    st = json.load(open(STATE))
    os.makedirs(RUN, exist_ok=True)
    os.makedirs(v6.RUN, exist_ok=True)
    v6.start_test_panel(fresh=False)
    p = v6.login_saved(st["panel_pw"])
    try:
        pc = fw.pc_ip()
        setup_sim()
        fw.apply_confirm(p, "firewall", mig_fw(pc, fwd=False), "复测前 防火墙回到 G3 之前")
        fw.apply_confirm(p, "wan", v6.PPPOE, "复测前 关闭光猫通道")
        wan_up()
        wait(lambda: addrs4("wan0") == [], 30)
        g1(p)
        g3_g4(p, pc)
        g5(p, pc)
        fw.apply_confirm(p, "firewall", mig_fw(pc, dns=True), "复测后 回到迁移后的样子")
        save_state(st["panel_pw"])
        log("复测结束，已重新记下指纹，请重启虚拟机后运行 after-reboot")
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
    finally:
        fw.ensure_no_pending(p)
        v6.stop_test_panel()


def lan_v6_global() -> list[str]:
    """br-lan 上现在的全局 IPv6 地址"""
    return re.findall(r"inet6 (\S+) .*scope global", sh("ip -6 -o addr show dev br-lan scope global")[1])


def v6off_phase(rounds: int = 5) -> None:
    """回归：反复启用 / 关闭 IPv6，每次关闭后 br-lan 上马上不能有残留的全局地址（原来偶尔会留一个前缀 ::1，等 2 小时才过期）"""
    fw.RESULT = f"{fw.HOME}/mig-e2e-v6off-result.txt"
    open(fw.DETAIL, "a").close()
    log(f"════ 回归：关闭 IPv6 后 br-lan 不残留地址（{rounds} 轮）")
    v6.need_lab()
    os.makedirs(v6.RUN, exist_ok=True)
    v6.lg_module().start_agent_unit()
    t = v6.start_test_panel(fresh=True)
    p = v6.login_fresh(t)
    try:
        v6.base(p)
        sh(f"{LAB}/fw-lab.sh up", 30)
        sh(f"{LAB}/lan-client.sh dhcp", 40)
        check("回归：开始前 br-lan 没有全局 IPv6 地址", lan_v6_global() == [], str(lan_v6_global()))
        v6.setup_fakes(v6.P60A)
        for i in range(1, rounds + 1):
            r = v6.v6_apply(p, v6.v6_cfg(), f"第 {i} 轮 启用 IPv6")
            if r.get("result") != "applied":
                break
            got = v6.wait_lan_prefix(p, v6.P60A, 90)
            check(f"回归 第 {i} 轮：启用后 br-lan 拿到前缀", v6.first64(v6.P60A).split("/")[0] in got, str(got))
            cur = (p.call("GET", "/api/ipv6/config")[1].get("config") or {})
            cur.update({"enabled": False, "devices": []})
            r = v6.v6_apply(p, cur, f"第 {i} 轮 关闭 IPv6")
            c = next((c for c in r.get("checks", []) if c.get("name") == "br-lan 上没有残留的 IPv6 地址"), None)
            check(f"回归 第 {i} 轮：关闭时健康检查确认没有残留", bool(c) and c.get("outcome") == "pass", str(c))
            check(f"回归 第 {i} 轮：关闭后 br-lan 上马上没有全局 IPv6 地址", lan_v6_global() == [], str(lan_v6_global()))
            time.sleep(10)
            check(f"回归 第 {i} 轮：10 秒后仍然没有（networkd 没有再配回来）", lan_v6_global() == [], str(lan_v6_global()))
            check(f"回归 第 {i} 轮：IPv4 正常", bool(wait(lambda: v6.v4_ok()[0], 40, 2)), v6.v4_ok()[1])
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
    finally:
        v6.cleanup_lab(p)
        fw.ensure_no_pending(p)
        v6.stop_test_panel()


def restore(p) -> None:
    """把实验环境还原到测试前：WAN 不开光猫通道、防火墙回到基线、拆掉模拟网卡和服务"""
    log("──── 还原")
    fw.ensure_no_pending(p)
    fw.apply_confirm(p, "wan", v6.PPPOE, "还原 WAN")
    fw.apply_confirm(p, "firewall", fw.fw_cfg(), "还原防火墙")
    teardown_sim()
    wan_up()
    check("还原：wan0 没有 IPv4 地址、模拟网卡已删", bool(wait(lambda: addrs4("wan0") == [], 30)) and not any(
        sh(f"ip link show {n}")[0] == 0 for n in SIM_LINKS), str(addrs4("wan0")))


def after_reboot_phase() -> None:
    open(fw.DETAIL, "a").close()
    log("──── G6 重启后")
    st = json.load(open(STATE))
    check("G6：重启后防火墙开机自动加载，指纹与重启前一致", fw.fingerprint()[0] == st["fw"] and sh("systemctl is-active ferrite-firewall.service")[1] == "active",
          fw.fingerprint()[1])
    check("G6：WAN 配置文件与重启前一致", file_hash(WAN_FILE) == st["wan"])
    log("重建实验环境：运营商、局域网电脑、agent、模拟网卡、测试面板")
    sh(f"{LAB}/isp-up.sh", 60)
    sh(f"{LAB}/lan-up.sh", 30)
    os.makedirs(RUN, exist_ok=True)
    os.makedirs(v6.RUN, exist_ok=True)
    v6.lg_module().start_agent_unit()
    wan = wan_up(90)
    check("G6：PPPoE 开机自动拨通", bool(wan), f"WAN={wan}")
    got = wait(lambda: [a for a in addrs4("wan0") if a.startswith("192.0.2.")], 40)
    check("G6：wan0 开机后自动从光猫拿到地址", bool(got), str(addrs4("wan0")))
    ok, d = default_via_pppoe()
    check("G6：默认路由仍走 PPPoE", ok, d)
    sh(f"{LAB}/fw-lab.sh up", 30)
    sh(f"{LAB}/lan-client.sh dhcp", 40)
    setup_sim()
    pc = fw.pc_ip()
    check("G6：局域网电脑上外网照常", fw.lan_http())
    check("G6：局域网电脑能打开光猫页", bool(http_get("lanpc", MODEM_DHCP_IP)))
    check("G6：外网能连开放的 32123/tcp、41641/udp", bool(wan) and bool(http_get("isp", wan, 32123)) and bool(udp_probe("isp", wan, 41641)))
    check("G6：容器能上外网、Tailscale 对端能访问局域网", ns("ctr1", f"curl -s -m 4 http://{fw.INET}/")[0] == 0 and ns("tsnet", f"curl -s -m 4 http://{pc}/")[0] == 0)
    check("G6：Docker 自己发布的 18087 外网仍不通", bool(wan) and http_get("isp", wan, 18087) is None)
    check("G6：强制 DNS 照常", dns_a(fw.INET, "ferrite.lan") == ["192.168.50.1"])
    v6.start_test_panel(fresh=False)
    p = v6.login_saved(st["panel_pw"])
    try:
        restore(p)
    finally:
        v6.stop_test_panel()
    # 你的面板（8080）重启后不会自己起来：照原样拉起来再比
    if sh("curl -s -o /dev/null -w '%{http_code}' -m 3 http://127.0.0.1:8080/api/health")[1] != "200":
        sh(f"cd {fw.REPO} && runuser -u lab -- env FERRITE_DATA_DIR={fw.USER_DATA} setsid ./target/debug/ferrite-panel "
           f"> /tmp/ferrite-panel-lab.log 2>&1 < /dev/null &")
        wait(lambda: sh("curl -s -o /dev/null -w '%{http_code}' -m 3 http://127.0.0.1:8080/api/health")[1] == "200", 20)
    ufp, udesc = unrelated_fp()
    check("G6：还原后无关网络与重启前一致", ufp == st["ufp"], udesc)
    os.remove(STATE)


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
        elif phase == "recheck":
            recheck_phase()
        elif phase == "v6off":
            v6off_phase()
        else:
            sys.exit("用法：mig-e2e.py main | recheck | v6off | after-reboot")
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果
        check("脚本意外中止", False, repr(e)[:400])
    fw.write_results({"main": "G1～G6 主体", "recheck": "复测 G1、G3、G4、G5", "v6off": "回归：关闭 IPv6 不残留地址"}.get(phase, "G6 重启后"))
    log("全部完成")
