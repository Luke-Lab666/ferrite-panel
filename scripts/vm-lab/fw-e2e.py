#!/usr/bin/env python3
"""防火墙虚拟机实测 S～Y 的自动化脚本（只在实验虚拟机里以 root 运行）。

做法：另起一个测试专用面板（127.0.0.1:8081，独立数据目录、一次性账号，初始密码从它自己的日志里读），
通过面板接口走“保存 → 预览 → 应用 → 确认 / 不确认”，再用命名空间里的命令检查效果。
你的面板（8080）不受影响。任何一步出意外，agent 的 30 秒未确认自动回滚兜底。

用法：
  sudo python3 fw-e2e.py main           # S、T、U、V、W、Y（约 10 分钟）
  sudo python3 fw-e2e.py after-reboot   # X：虚拟机重启后运行
结果摘要写到 /home/lab/fw-e2e-result.txt，详细过程写到 /home/lab/fw-e2e.log。
"""

import hashlib
import http.cookiejar
import json
import os
import pwd
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request

HOME = "/home/lab"
REPO = f"{HOME}/ferrite"
LAB = f"{REPO}/scripts/vm-lab"
TEST_DATA = f"{HOME}/ferrite-fwtest-data"
TEST_PANEL_LOG = f"{HOME}/ferrite-fwtest-panel.log"
USER_DATA = f"{HOME}/ferrite-data"
RESULT = f"{HOME}/fw-e2e-result.txt"
DETAIL = f"{HOME}/fw-e2e.log"
FP_FILE = f"{HOME}/fw-e2e-fingerprint.txt"
PANEL = "http://127.0.0.1:8081"
INET = "198.51.100.1"
LAB_RUN = "/run/ferrite-lab"
TCP_FWD, UDP_FWD = 8080, 9053
RULES = "/etc/ferrite/firewall.nft"
SYSCTL = "/etc/sysctl.d/90-ferrite-forward.conf"
UNIT_FILE = "/etc/systemd/system/ferrite-firewall.service"
LAB_UID = pwd.getpwnam("lab").pw_uid

results: list[tuple[str, bool, str]] = []


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(DETAIL, "a") as f:
        f.write(line + "\n")


def check(name: str, ok: bool, detail: str = "") -> bool:
    results.append((name, ok, detail))
    log(f"{'通过' if ok else '失败'}  {name}  {detail}")
    return ok


def write_results(title: str) -> None:
    failed = [r for r in results if not r[1]]
    with open(RESULT, "w") as f:
        f.write(f"{title}：{len(results)} 项，通过 {len(results) - len(failed)}，失败 {len(failed)}\n")
        for name, ok, detail in results:
            f.write(f"{'通过' if ok else '失败'}  {name}  {detail if not ok else ''}\n")


def sh(cmd: str, timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "超时"


def ns(name: str, cmd: str, timeout: int = 30) -> tuple[int, str]:
    return sh(f"ip netns exec {name} {cmd}", timeout)


# ───────────── 面板接口 ─────────────


class Panel:
    def __init__(self) -> None:
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method: str, path: str, body=None, timeout: int = 150) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(PANEL + path, data=data, method=method)
        if data is not None:
            req.add_header("content-type", "application/json")
        try:
            with self.opener.open(req, timeout=timeout) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}

    def save(self, module: str, cfg: dict) -> tuple[int, dict]:
        return self.call("POST", f"/api/{module}/save", cfg)

    def apply(self, module: str) -> tuple[int, dict]:
        _, c = self.call("GET", f"/api/{module}/config")
        return self.call("POST", f"/api/{module}/apply", {"acknowledge_risk": True, "revision": c.get("revision")})

    def decide(self, module: str, what: str, change_id) -> int:
        return self.call("POST", f"/api/{module}/{what}", {"change_id": change_id})[0]

    def status(self, module: str = "firewall") -> dict:
        return self.call("GET", f"/api/{module}/status")[1]

    def wait_outcome(self, module: str, change_id, limit: int = 50) -> dict:
        """等待这次变更有结局（超时回滚等），返回 last。"""
        for _ in range(limit):
            st = self.status(module)
            last = st.get("last") or {}
            if not st.get("pending") and last.get("change_id") == change_id:
                return last
            time.sleep(1)
        return {}


def start_test_panel() -> Panel:
    stop_test_panel()
    sh(f"rm -rf {TEST_DATA} {TEST_PANEL_LOG}")
    sh(
        f"cd {REPO} && runuser -u lab -- env FERRITE_DATA_DIR={TEST_DATA} FERRITE_LISTEN=127.0.0.1:8081 "
        f"setsid ./target/debug/ferrite-panel > {TEST_PANEL_LOG} 2>&1 < /dev/null &"
    )
    password = None
    for _ in range(60):
        time.sleep(0.5)
        try:
            m = re.search(r"密\s*码: (\S+)", open(TEST_PANEL_LOG).read())
        except FileNotFoundError:
            m = None
        if m:
            password = m.group(1)
            break
    if not password:
        raise RuntimeError("测试面板没有启动或日志里没有初始密码")
    time.sleep(1)
    p = Panel()
    s1, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": password})
    new_pw = hashlib.sha256(os.urandom(16)).hexdigest()[:20] + "-Aa1!"
    s2, _ = p.call("POST", "/api/auth/change-password", {"current_password": password, "new_password": new_pw})
    if (s1, s2) != (200, 200):
        raise RuntimeError(f"测试面板登录失败 {s1} {s2}")
    log("测试面板已启动并登录（一次性账号）")
    return p


def stop_test_panel() -> None:
    rc, out = sh("pgrep -u lab -f 'target/debug/ferrite-panel'")
    for pid in out.split():
        try:
            env = open(f"/proc/{pid}/environ", "rb").read()
        except OSError:
            continue
        if b"FERRITE_LISTEN=127.0.0.1:8081" in env:
            sh(f"kill {pid}")


# ───────────── 系统现状 ─────────────


def read(path: str) -> str:
    try:
        return open(path).read()
    except OSError:
        return "<无>"


def live_table() -> str | None:
    rc, out = sh("nft list table inet ferrite")
    return out if rc == 0 else None


def fingerprint() -> tuple[str, str]:
    """文件、内核里的表、转发开关、开机服务：四样一起算指纹。返回 (指纹, 简述)。"""
    live = live_table()
    fwd = read("/proc/sys/net/ipv4/ip_forward").strip()
    enabled = sh("systemctl is-enabled ferrite-firewall.service")[1].strip() or "无"
    # 开机链接单独看：unit 文件删了以后 is-enabled 看不出有没有残留的悬空链接
    link = os.path.lexists("/etc/systemd/system/sysinit.target.wants/ferrite-firewall.service")
    parts = [live or "<无表>", read(RULES), read(SYSCTL), read(UNIT_FILE), fwd, enabled, str(link)]
    h = hashlib.sha256("\x00".join(parts).encode()).hexdigest()[:12]
    return h, f"指纹 {h}（表{'有' if live else '无'}，ip_forward={fwd}，开机服务={enabled}，开机链接={'有' if link else '无'}）"


def wan_addr() -> str | None:
    for dev in ("pppoe-wan", "wan0"):
        _, out = sh(f"ip -4 -o addr show dev {dev}")
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    return None


def pc_ip() -> str | None:
    _, out = ns("lanpc", "ip -4 -o addr show dev pc0")
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def lan_http() -> bool:
    rc, out = ns("lanpc", f"curl -s -m 5 http://{INET}/")
    return rc == 0 and "ferrite-fake-internet" in out


def lan_ping() -> bool:
    return ns("lanpc", f"ping -c 2 -W 1 {INET}")[0] == 0


def inet_last_client() -> str:
    lines = [l for l in read(f"{LAB_RUN}/inet-http.log").splitlines() if l.strip()]
    return lines[-1].split()[0] if lines else "<无记录>"


def isp_tcp(addr: str, port: int) -> bool:
    return ns("isp", f"timeout 4 bash -c 'exec 3<>/dev/tcp/{addr}/{port}'")[0] == 0


def isp_ping(addr: str) -> bool:
    return ns("isp", f"ping -c 2 -W 1 {addr}")[0] == 0


def isp_fwd_http(addr: str) -> bool:
    rc, out = ns("isp", f"curl -s -m 5 http://{addr}:{TCP_FWD}/")
    return rc == 0 and "hello-from-lan-pc" in out


def isp_fwd_udp(addr: str) -> bool:
    code = (
        "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);"
        f"s.sendto(b'ping',('{addr}',{UDP_FWD}));print(s.recvfrom(100)[0].decode())"
    )
    rc, out = ns("isp", f"python3 -I -c \"{code}\"")
    return rc == 0 and "udp-pong" in out


def download_1mb() -> tuple[bool, str]:
    rc, out = ns("lanpc", f"curl -s -m 20 -o /dev/null -w '%{{size_download}} %{{time_total}}' http://{INET}/1mb.bin", 30)
    ok = rc == 0 and out.startswith("1048576 ")
    return ok, out


def preflight_all_pass(p: Panel, cfg: dict) -> bool:
    _, pv = p.call("POST", "/api/firewall/preview", cfg)
    checks = pv.get("checks") or []
    bad = [c["name"] for c in checks if c.get("outcome") == "fail"]
    names = " / ".join(c["name"] for c in checks)
    return check("预览：nft -c 与防锁死等预检全部通过", bool(checks) and not bad and not pv.get("issues"), f"失败项 {bad} {pv.get('issues')} {names}")


def ensure_no_pending(p: Panel) -> None:
    for m in ("firewall", "lan", "wan"):
        pend = p.status(m).get("pending")
        if pend:
            log(f"清理：{m} 还有待确认变更，立即回滚")
            p.decide(m, "rollback-now", pend["change_id"])


# ───────────── 配置 ─────────────


def fw_cfg(forwards=(), ping=False) -> dict:
    return {"trusted_ifaces": ["enp0s1"], "allow_wan_ping": ping, "forwards": list(forwards)}


def forwards(pc: str, extra: bool = False) -> list:
    out = [
        {"name": "网页", "proto": "tcp", "external_port": TCP_FWD, "internal_ip": pc, "internal_port": 80, "enabled": True},
        {"name": "UDP 应答", "proto": "udp", "external_port": UDP_FWD, "internal_ip": pc, "internal_port": UDP_FWD, "enabled": True},
    ]
    if extra:
        out.append({"name": "额外", "proto": "tcp", "external_port": 2222, "internal_ip": pc, "internal_port": 22, "enabled": True})
    return out


def apply_confirm(p: Panel, module: str, cfg: dict, label: str) -> bool:
    s, b = p.save(module, cfg)
    if not check(f"{label}：保存", s == 200, f"{s} {b}"):
        return False
    s, b = p.apply(module)
    if not check(f"{label}：应用", b.get("result") == "applied", f"{s} {json.dumps(b, ensure_ascii=False)[:600]}"):
        return False
    return check(f"{label}：确认", p.decide(module, "confirm", b["change_id"]) == 200)


def restart_agent() -> None:
    log_path = "/tmp/ferrite-agent.log"
    offset = os.path.getsize(log_path) if os.path.exists(log_path) else 0
    sh(
        f"cd {REPO} && setsid env FERRITE_AGENT_ALLOWED_UID={LAB_UID} ./target/debug/ferrite-agent "
        f">> /tmp/ferrite-agent.log 2>&1 < /dev/null &"
    )
    for _ in range(40):  # 等新进程在日志里报“已启动”（只看重启之后新写的部分）
        time.sleep(0.5)
        with open(log_path, "rb") as f:
            f.seek(offset)
            if "已启动" in f.read().decode(errors="replace"):
                break
    time.sleep(1)


# ───────────── 各节 ─────────────


def section_s(wan: str) -> str:
    log("──── S 基线（启用防火墙前）")
    fp, desc = fingerprint()
    check("S：内核里没有 Ferrite 的表、IPv4 转发关闭", live_table() is None and read("/proc/sys/net/ipv4/ip_forward").strip() == "0", desc)
    check("S：局域网电脑访问假外网不通", not lan_http())
    check("S：从运营商能连上路由器 WAN 口 SSH（目前是暴露的）", isp_tcp(wan, 22), f"WAN={wan}")
    check("S：从运营商能 ping 通路由器", isp_ping(wan))
    return fp


def section_v1(p: Panel, fp_none: str) -> None:
    log("──── V1 首次启用后不确认（30 秒超时回滚）")
    cfg = fw_cfg()
    p.save("firewall", cfg)
    preflight_all_pass(p, cfg)
    s, b = p.apply("firewall")
    if not check("V1：应用", b.get("result") == "applied", f"{s} {b}"):
        return
    check("V1：待确认期间 NAT 已生效（局域网电脑能访问假外网）", lan_http())
    last = p.wait_outcome("firewall", b["change_id"])
    fp, desc = fingerprint()
    check("V1：超时回滚，结局为 rolled_back_timeout 且完整", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True, str(last))
    check("V1：表被删掉、转发恢复 0、文件与开机服务恢复（指纹一致）", fp == fp_none, desc)
    check("V1：回滚后局域网电脑又访问不了外网", not lan_http())


def section_t(p: Panel, wan: str) -> None:
    log("──── T 启用 NAT 和入站防护")
    ssh_before = sh("ss -Htn state established '( sport = :22 )' | wc -l")[1]
    if not apply_confirm(p, "firewall", fw_cfg(), "T"):
        return
    _, desc = fingerprint()
    check("T：表已加载、IPv4 转发打开、开机服务已启用", live_table() is not None and "ip_forward=1" in desc and "开机服务=enabled" in desc, desc)
    check("T：局域网电脑能 ping 通假外网", lan_ping())
    check("T：局域网电脑 HTTP 访问假外网成功", lan_http())
    check("T：假外网服务器看到的来源是 WAN 地址（伪装生效）", inet_last_client() == wan, f"记录={inet_last_client()} WAN={wan}")
    check("T：从运营商连路由器 SSH 被拒", not isp_tcp(wan, 22))
    check("T：从运营商 ping 路由器被拒", not isp_ping(wan))
    rc, out = sh(f"curl -s -m 5 http://{INET}/")
    check("T：路由器自己访问外网正常", rc == 0 and "ferrite-fake-internet" in out, out[:100])
    check("T：局域网电脑 ping 路由器正常", ns("lanpc", "ping -c 2 -W 1 192.168.50.1")[0] == 0)
    rc, out = sh(f"{LAB}/lan-client.sh dhcp", 40)
    check("T：局域网电脑 DHCP 续租正常", rc == 0, out[-200:])
    ssh_after = sh("ss -Htn state established '( sport = :22 )' | wc -l")[1]
    check("T：enp0s1 上已有的 SSH 连接没断", int(ssh_after or 0) >= 1, f"之前 {ssh_before} 条，之后 {ssh_after} 条")


def section_u(p: Panel, wan: str, pc: str) -> None:
    log("──── U 端口转发")
    if not apply_confirm(p, "firewall", fw_cfg(forwards(pc)), "U"):
        return
    check(f"U：从运营商访问 WAN:{TCP_FWD} 返回局域网电脑的网页", isp_fwd_http(wan))
    check(f"U：UDP 转发 WAN:{UDP_FWD} 有应答", isp_fwd_udp(wan))
    check("U：规则文件里没有规则名称（名称不进 nft）", "网页" not in read(RULES) and "UDP 应答" not in read(RULES))
    if apply_confirm(p, "firewall", fw_cfg(), "U 删除转发"):
        check("U：删除规则后 TCP 转发不通", not isp_fwd_http(wan))
        check("U：删除规则后 UDP 转发不通", not isp_fwd_udp(wan))
    apply_confirm(p, "firewall", fw_cfg(forwards(pc)), "U 恢复转发")


def modified_apply(p: Panel, pc: str, label: str):
    p.save("firewall", fw_cfg(forwards(pc, extra=True), ping=True))
    s, b = p.apply("firewall")
    if not check(f"{label}：应用修改后的规则", b.get("result") == "applied", f"{s} {b}"):
        return None
    return b["change_id"]


def section_v(p: Panel, wan: str, pc: str) -> None:
    log("──── V 回滚")
    fp0, desc0 = fingerprint()
    log(f"修改前：{desc0}")

    cid = modified_apply(p, pc, "V2")
    if cid:
        check("V2：待确认期间新规则已生效（外网能 ping 通路由器）", isp_ping(wan))
        last = p.wait_outcome("firewall", cid)
        fp, desc = fingerprint()
        check("V2：修改后不确认 → 超时回滚完整", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True, str(last))
        check("V2：规则与修改前一字不差（指纹一致）", fp == fp0, desc)
        check("V2：回滚后外网又 ping 不通路由器", not isp_ping(wan))

    cid = modified_apply(p, pc, "V3")
    if cid:
        check("V3：立即回滚", p.decide("firewall", "rollback-now", cid) == 200)
        fp, desc = fingerprint()
        last = p.status().get("last") or {}
        check("V3：立即回滚后指纹一致、结局完整", fp == fp0 and last.get("kind") == "rolled_back_manual" and last.get("clean") is True, f"{desc} {last}")

    cid = modified_apply(p, pc, "V4")
    if cid:
        rc, pids = sh("pgrep -f '^./target/debug/ferrite-agent$|target/debug/ferrite-agent$'")
        sh(f"kill -9 {pids}")
        log(f"已 kill -9 agent（pid {pids}），重新启动")
        time.sleep(1)
        restart_agent()
        last = p.wait_outcome("firewall", cid, 60)
        fp, desc = fingerprint()
        check("V4：agent 被 kill -9 后重启，自动回滚完整", last.get("kind", "").startswith("rolled_back") and last.get("clean") is True, str(last))
        check("V4：指纹与修改前一致", fp == fp0, desc)
    p.save("firewall", fw_cfg(forwards(pc)))  # 让测试面板的“已保存”回到当前生效的配置


def user_lan_config() -> dict:
    try:
        with open(f"{USER_DATA}/config/lan.toml", "rb") as f:
            return tomllib.load(f)
    except OSError:
        return {
            "members": ["lan0"],
            "address": "192.168.50.1/24",
            "dhcp": {"enabled": True, "range_start": "192.168.50.100", "range_end": "192.168.50.199",
                     "lease_minutes": 720, "dns_servers": ["223.5.5.5"], "static_leases": []},
        }


def section_w(p: Panel, pc: str) -> None:
    log("──── W 跨模块互斥")
    fp0, _ = fingerprint()
    lan = user_lan_config()
    check("W：测试面板保存 WAN（只保存）", p.save("wan", {"mode": "dhcp", "iface": "wan0", "use_dns": False, "send_hostname": True})[0] == 200)
    check("W：测试面板保存 LAN（与当前一致）", p.save("lan", lan)[0] == 200)

    cid = modified_apply(p, pc, "W 防火墙待确认")
    if cid:
        s, b = p.apply("wan")
        check("W：防火墙待确认时 WAN 应用被拒（409）", s == 409 and "防火墙" in b.get("message", ""), f"{s} {b}")
        s, b = p.apply("lan")
        check("W：防火墙待确认时 LAN 应用被拒（409）", s == 409 and "防火墙" in b.get("message", ""), f"{s} {b}")
        check("W：在 LAN 页面确认防火墙的变更被拒（409）", p.decide("lan", "confirm", cid) == 409)
        p.decide("firewall", "rollback-now", cid)
        check("W：防火墙回滚后指纹一致", fingerprint()[0] == fp0)

    s, b = p.apply("lan")
    if check("W：LAN 应用（用于反向互斥）", b.get("result") == "applied", f"{s} {b}"):
        s2, b2 = p.apply("firewall")
        check("W：LAN 待确认时防火墙应用被拒（409）", s2 == 409 and "LAN" in b2.get("message", ""), f"{s2} {b2}")
        check("W：在防火墙页面回滚 LAN 的变更被拒（409）", p.decide("firewall", "rollback-now", b["change_id"]) == 409)
        p.decide("lan", "rollback-now", b["change_id"])
        last = p.status("lan").get("last") or {}
        check("W：LAN 回滚完整", last.get("clean") is True, str(last))

    bad = json.loads(json.dumps(lan))
    bad["address"] = "192.168.60.1/24"
    bad["dhcp"]["range_start"], bad["dhcp"]["range_end"] = "192.168.60.100", "192.168.60.199"
    bad["dhcp"]["static_leases"] = []
    s, b = p.save("lan", bad)
    check("W：LAN 改网段会让转发目标落到网段外 → 保存被拦（400）", s == 400 and "转发" in b.get("message", ""), f"{s} {b}")
    p.save("firewall", fw_cfg(forwards(pc)))
    check("W：防火墙仍是修改前的状态", fingerprint()[0] == fp0)


def wait_wan(mode: str, limit: int = 60) -> str | None:
    for _ in range(limit):
        a = wan_addr()
        if a and ((mode == "pppoe") == a.startswith("10.64.")):
            return a
        time.sleep(1)
    return None


def section_y(p: Panel) -> None:
    log("──── Y 两种 WAN 方式")
    ok, out = download_1mb()
    check("Y：PPPoE 下局域网电脑下载 1MB 文件完整且不卡", ok, out)
    check("Y：内核规则里有 MSS 修正", "maxseg size set rt mtu" in (live_table() or ""))

    sh(f"{LAB}/dhcp-server.sh start")  # 带上 option 121 路由
    dhcp = {"mode": "dhcp", "iface": "wan0", "use_dns": False, "send_hostname": True}
    if apply_confirm(p, "wan", dhcp, "Y 切到 DHCP"):
        wan = wait_wan("dhcp")
        _, route = sh(f"ip route get {INET}")
        check("Y：DHCP 拿到地址，去假外网走 wan0", bool(wan) and "dev wan0" in route, f"WAN={wan} 路由={route}")
        check("Y：DHCP 下局域网电脑能访问假外网", lan_http())
        check("Y：DHCP 下来源是 WAN 地址", inet_last_client() == wan, f"记录={inet_last_client()} WAN={wan}")
        check("Y：DHCP 下从运营商连路由器 SSH 被拒", bool(wan) and not isp_tcp(wan, 22))
        ok, out = download_1mb()
        check("Y：DHCP 下下载 1MB 文件", ok, out)

    pppoe = {"mode": "pppoe", "iface": "wan0", "username": "ferrite-test", "password": "lab-pass-123", "mtu": 1492, "service_name": None}
    if apply_confirm(p, "wan", pppoe, "Y 切回 PPPoE"):
        wan = wait_wan("pppoe")
        check("Y：切回 PPPoE 后局域网电脑能访问假外网", bool(wan) and lan_http(), f"WAN={wan}")
        check("Y：PPPoE 下来源是 WAN 地址", inet_last_client() == wan, f"记录={inet_last_client()} WAN={wan}")


def main_phase() -> None:
    open(DETAIL, "w").close()
    log("准备：搭假外网服务器和局域网电脑上的服务")
    rc, out = sh(f"{LAB}/fw-lab.sh up", 30)
    if rc != 0:
        raise RuntimeError(out)
    sh(f"{LAB}/lan-client.sh dhcp", 40)
    pc = pc_ip()
    wan = wan_addr()
    if not pc or not wan:
        raise RuntimeError(f"前提不满足：局域网电脑地址={pc}，WAN 地址={wan}")
    log(f"局域网电脑 {pc}，WAN {wan}")
    p = start_test_panel()
    ensure_no_pending(p)
    try:
        fp_none = section_s(wan)
        section_v1(p, fp_none)
        section_t(p, wan)
        section_u(p, wan, pc)
        section_v(p, wan, pc)
        section_w(p, pc)
        section_y(p)
    finally:
        ensure_no_pending(p)
        fp, desc = fingerprint()
        with open(FP_FILE, "w") as f:
            f.write(fp + "\n")
        log(f"结束时：{desc}")
        stop_test_panel()


def after_reboot_phase() -> None:
    open(DETAIL, "a").close()
    log("──── X 重启后")
    want = read(FP_FILE).strip()
    fp, desc = fingerprint()
    check("X：开机服务自动加载规则，指纹与重启前一致", fp == want, f"{desc}，重启前 {want}")
    rc, out = sh("systemctl is-active ferrite-firewall.service")
    check("X：ferrite-firewall.service 已运行", out.strip() == "active", out)
    log("重建实验环境：运营商、局域网电脑、agent、面板")
    sh(f"{LAB}/isp-up.sh", 60)
    sh(f"{LAB}/lan-up.sh", 30)
    restart_agent()
    sh(
        f"cd {REPO} && runuser -u lab -- env FERRITE_DATA_DIR={USER_DATA} setsid ./target/debug/ferrite-panel "
        f"> {HOME}/ferrite-panel.log 2>&1 < /dev/null &"
    )
    wan = wait_wan("pppoe", 90)
    check("X：PPPoE 自动重拨成功", bool(wan), f"WAN={wan}")
    sh(f"{LAB}/lan-client.sh dhcp", 40)
    sh(f"{LAB}/fw-lab.sh up", 30)
    pc = pc_ip()
    check("X：局域网电脑拿到地址", bool(pc), f"{pc}")
    check("X：局域网电脑照样能上外网", lan_http())
    check("X：来源是 WAN 地址", inet_last_client() == wan, f"记录={inet_last_client()} WAN={wan}")
    check("X：WAN 入站 SSH 照样被拒", bool(wan) and not isp_tcp(wan, 22))
    check("X：端口转发照样可用", bool(wan) and isp_fwd_http(wan))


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
        else:
            sys.exit("用法：fw-e2e.py main | after-reboot")
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果
        check("脚本意外中止", False, repr(e))
    write_results("S～W、Y" if phase == "main" else "X")
    log("全部完成")
