#!/usr/bin/env python3
"""DNS 虚拟机实测 D1～D8 的自动化脚本（只在实验虚拟机里以 root 运行）。

做法同防火墙实测：另起一个测试专用面板（127.0.0.1:8081，一次性账号），通过面板接口走
“保存 → 预览 → 应用 → 确认 / 不确认”，再从局域网电脑（lanpc 命名空间）用 dig 查询，
用 isp 命名空间里三台假上游 DNS 的回答（which.test → 198.18.0.53 / 54 / 55）判断路由器用的是哪一台。
你的面板（8080）不受影响；任何一步出意外，agent 的 30 秒未确认自动回滚兜底。

用法：
  sudo python3 dns-e2e.py main           # D1～D7
  sudo python3 dns-e2e.py after-reboot   # D8：虚拟机重启后运行
结果摘要写到 /home/lab/dns-e2e-result.txt，详细过程写到 /home/lab/dns-e2e.log。
"""

import copy
import hashlib
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("fw_e2e", os.path.join(HERE, "fw-e2e.py"))
fw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fw)
# 复用防火墙脚本的面板客户端和结果记录，只把输出文件换成 DNS 的
fw.DETAIL = f"{fw.HOME}/dns-e2e.log"
fw.RESULT = f"{fw.HOME}/dns-e2e-result.txt"
sh, ns, log, check, read = fw.sh, fw.ns, fw.log, fw.check, fw.read

LAB = fw.LAB
LAB_RUN = fw.LAB_RUN
FP_FILE = f"{fw.HOME}/dns-e2e-fingerprint.txt"
DNS_CONF = "/etc/ferrite/dnsmasq-dns.conf"
FALLBACK = "/etc/ferrite/dns-fallback.conf"
LAN_CONF = "/etc/ferrite/dnsmasq-lan.conf"
UPSTREAM = "/run/ferrite-dns-upstream.conf"
ROUTER = "192.168.50.1"
UP = {"53": "198.51.100.53", "54": "198.51.100.54", "55": "198.51.100.55"}
ANS = {k: f"198.18.0.{k}" for k in UP}  # 不能用文档网段，见 dns-lab.sh 开头
PPPOE = {"mode": "pppoe", "iface": "wan0", "username": "ferrite-test", "password": "lab-pass-123",
         "mtu": 1492, "service_name": None, "use_peer_dns": True}
DHCP = {"mode": "dhcp", "iface": "wan0", "use_dns": True, "send_hostname": True}
DHCP_NO_DNS = {**DHCP, "use_dns": False}
NAS = {"name": "nas", "ip": "192.168.50.20"}
TV = {"name": "tv", "ip": "192.168.50.30"}


def dns_cfg(enabled=True, mode="wan", servers=(), records=(NAS,)) -> dict:
    return {"enabled": enabled, "domain": "lan", "router_name": "ferrite", "upstream_mode": mode,
            "fallback": [UP["55"]], "servers": list(servers), "records": list(records)}


def lan_cfg(router_dns: bool) -> dict:
    c = copy.deepcopy(fw.user_lan_config())
    c["dhcp"]["dns_router"] = router_dns
    return c


# ───────────── 查询与现状 ─────────────


def dig(name: str, server: str = ROUTER, where: str | None = "lanpc") -> tuple[str, list[str]]:
    """返回 (状态, A 记录列表)。状态：NOERROR / NXDOMAIN / SERVFAIL / REFUSED / TIMEOUT …"""
    cmd = f"dig +time=2 +tries=1 +nocookie @{server} {name} A"
    rc, out = ns(where, cmd, 15) if where else sh(cmd, 15)
    if "timed out" in out or "no servers could be reached" in out or "communications error" in out:
        return "TIMEOUT", []
    m = re.search(r"status: (\w+)", out)
    if not m:  # dig 自己出错（不是“没应答”），带上原文，避免被当成“查不到”而误判通过
        return f"DIGERR rc={rc} {out.strip()[-120:]}", []
    return m.group(1), re.findall(r"\sIN\s+A\s+(\d+\.\d+\.\d+\.\d+)", out)


def answer(name: str, **kw) -> str | None:
    st, ips = dig(name, **kw)
    return ips[0] if st == "NOERROR" and ips else None


def wait_answer(name: str, want: str, limit: int = 15) -> tuple[bool, float, str | None]:
    t0 = time.time()
    got = None
    while time.time() - t0 < limit:
        got = answer(name)
        if got == want:
            return True, time.time() - t0, got
        time.sleep(1)
    return False, time.time() - t0, got


def dnsmasq_pid() -> str:
    return sh("systemctl show -p MainPID --value ferrite-dnsmasq.service")[1].strip()


def dnsmasq_active() -> bool:
    return sh("systemctl is-active ferrite-dnsmasq.service")[1].strip() == "active"


def listening53() -> list[str]:
    _, out = sh("ss -Hlnu 'sport = :53'")
    return [l.split()[3] for l in out.splitlines() if len(l.split()) >= 4]


def sha(path: str) -> str:
    return hashlib.sha256(read(path).encode()).hexdigest()[:12]


def files_fp() -> str:
    return "/".join(sha(p) for p in (DNS_CONF, FALLBACK, LAN_CONF))


def upstream(p) -> tuple[str, list[str]]:
    u = p.status("dns").get("upstream") or {}
    return u.get("source", "?"), u.get("servers", [])


def wait_upstream(p, source: str, servers: list[str], limit: int = 30) -> tuple[bool, float, tuple]:
    t0 = time.time()
    got = ("?", [])
    while time.time() - t0 < limit:
        got = upstream(p)
        if got == (source, servers):
            return True, time.time() - t0, got
        time.sleep(1)
    return False, time.time() - t0, got


def upstream_logs_mention(text: str) -> bool:
    return any(text in read(f"{LAB_RUN}/dns{k}.log") for k in UP)


def pc_dhcp() -> tuple[bool, str]:
    rc, out = sh(f"{LAB}/lan-client.sh dhcp", 40)
    return rc == 0, out


def ensure_no_pending(p) -> None:
    for m in ("dns", "firewall", "lan", "wan"):
        pend = p.status(m).get("pending")
        if pend:
            log(f"清理：{m} 还有待确认变更，立即回滚")
            p.decide(m, "rollback-now", pend["change_id"])


def apply_dns(p, cfg: dict, label: str):
    """保存并应用 DNS，返回应用结果（不确认）。"""
    s, b = p.save("dns", cfg)
    if not check(f"{label}：保存", s == 200, f"{s} {b}"):
        return None
    s, b = p.apply("dns")
    if not check(f"{label}：应用", b.get("result") == "applied", f"{s} {json.dumps(b, ensure_ascii=False)[:600]}"):
        return None
    return b


def agent_raw(req: dict) -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
    s.connect("/run/ferrite/agent.sock")
    s.sendall((json.dumps(req) + "\n").encode())
    s.shutdown(socket.SHUT_WR)
    data = b""
    while chunk := s.recv(65536):
        data += chunk
    return json.loads(data or b"{}")


# ───────────── 各节 ─────────────


def reset_baseline(p) -> None:
    """上次跑完会留下“DNS 启用 + LAN 用路由器自己”；重跑前先退回 DNS 关闭的起点。"""
    if not conf_on():
        return
    log("重跑：先把 LAN 改回手动 DNS、再关闭 DNS")
    fw.apply_confirm(p, "lan", lan_cfg(False), "重跑准备：LAN 改回手动 DNS")
    fw.apply_confirm(p, "dns", dns_cfg(enabled=False), "重跑准备：关闭 DNS")


def conf_on() -> bool:
    return any(l == "port=53" for l in read(DNS_CONF).splitlines())


def section_d1(p) -> None:
    log("──── D1 基线与升级路径")
    check("D1：路由器 53 端口没有在监听（DNS 未启用）", listening53() == [], str(listening53()))
    st, _ = dig("ferrite.lan")
    check("D1：局域网电脑查 ferrite.lan 没有应答", st != "NOERROR", st)
    for k, ip in UP.items():
        got = answer("which.test", server=ip, where=None)
        check(f"D1：实验上游 {ip} 正常（路由器直接查）", got == ANS[k], f"{got}")
    if any(l.startswith("port=") for l in read(LAN_CONF).splitlines()):
        s, b = p.save("dns", dns_cfg())
        check("D1：LAN 配置还是旧格式时，启用 DNS 被拦（400）", s == 400 and "旧版本格式" in b.get("message", ""), f"{s} {b}")
    else:
        log("D1：LAN 配置已经是新格式，跳过“旧格式被拦”这一项")
    if fw.apply_confirm(p, "lan", lan_cfg(False), "D1 重新应用 LAN（新格式）"):
        lan = read(LAN_CONF)
        check("D1：LAN 配置里没有 port 行", not any(l.startswith("port=") for l in lan.splitlines()))
        check("D1：补上了“DNS 关闭”的 DNS 文件", read(DNS_CONF).endswith("port=0\n"), read(DNS_CONF)[-80:])
        check("D1：dnsmasq 在运行、53 端口仍未监听", dnsmasq_active() and listening53() == [], str(listening53()))
        ok, out = pc_dhcp()
        check("D1：局域网电脑 DHCP 续租正常", ok, out[-200:])


def section_d2(p, wan_addr_fn) -> None:
    log("──── D2 启用 DNS")
    if fw.apply_confirm(p, "wan", PPPOE, "D2 WAN 打开“使用运营商 DNS”"):
        wan = fw.wait_wan("pppoe", 60)
        ok = False
        for _ in range(30):
            if UP["53"] in read("/etc/ppp/resolv.conf"):
                ok = True
                break
            time.sleep(1)
        check("D2：PPPoE 重拨后拿到运营商 DNS（/etc/ppp/resolv.conf）", bool(wan) and ok, read("/etc/ppp/resolv.conf"))
    _, pv = p.call("POST", "/api/dns/preview", dns_cfg())
    checks = pv.get("checks") or []
    bad = [c["name"] for c in checks if c.get("outcome") == "fail"]
    names = " / ".join(c["name"] for c in checks)
    check("D2：预览预检全部通过（含 dnsmasq --test、53 端口）", bool(checks) and not bad and "dnsmasq --test" in names and "53 端口" in names,
          f"失败 {bad} {pv.get('issues')} {names}")

    # 第一次启用就不确认
    before = files_fp()
    b = apply_dns(p, dns_cfg(), "D2 首次启用不确认")
    if b:
        check("D2：待确认期间已能解析 ferrite.lan", answer("ferrite.lan") == ROUTER)
        last = p.wait_outcome("dns", b["change_id"])
        check("D2：超时回滚完整", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True, str(last))
        check("D2：回滚后文件一字不差、53 端口不再监听", files_fp() == before and listening53() == [], f"{files_fp()} vs {before} {listening53()}")
        ok, out = pc_dhcp()
        check("D2：回滚后 DHCP 正常", ok, out[-200:])

    b = apply_dns(p, dns_cfg(), "D2 启用")
    if not b:
        return
    hc = [c for c in b.get("checks", []) if "回答 DNS 查询" in c["name"]]
    check("D2：应用时的健康检查真实查询成功", bool(hc) and hc[0].get("outcome") == "pass", str(hc))
    check("D2：确认", p.decide("dns", "confirm", b["change_id"]) == 200)
    check("D2：ferrite.lan → 路由器", answer("ferrite.lan") == ROUTER, str(dig("ferrite.lan")))
    check("D2：nas.lan → 自定义记录", answer("nas.lan") == NAS["ip"], str(dig("nas.lan")))
    check("D2：lab-pc.lan → DHCP 设备名自动解析", answer("lab-pc.lan") == "192.168.50.10", str(dig("lab-pc.lan")))
    ok, t, got = wait_answer("which.test", ANS["53"])
    check("D2：外部域名走 PPPoE 下发的上游（.53）", ok, f"得到 {got}，用时 {t:.1f}s")
    st, _ = dig("nosuch.lan")
    check("D2：本地域里不存在的名字 → NXDOMAIN，且没有发给上游", st == "NXDOMAIN" and not upstream_logs_mention("nosuch.lan"), st)
    check("D2：面板显示上游来源 pppoe、列表 [.53]", upstream(p) == ("pppoe", [UP["53"]]), str(upstream(p)))
    addrs = listening53()
    exposed = [a for a in addrs if a.startswith(("0.0.0.0", "*", "[::]", "10.64.", "192.0.2."))]
    check("D2：只在 br-lan 和本机回环上监听 53", f"{ROUTER}:53" in addrs and not exposed, str(addrs))
    wan = wan_addr_fn()
    st, _ = dig("which.test", server=wan or "10.64.0.100", where="isp")
    check("D2：从运营商一侧查路由器 WAN 地址没有应答", st in ("TIMEOUT", "REFUSED"), f"WAN={wan} {st}")

    if fw.apply_confirm(p, "lan", lan_cfg(True), "D2 LAN 改成“路由器自己”"):
        check("D2：LAN 配置下发 dns-server=0.0.0.0", "dhcp-option=option:dns-server,0.0.0.0" in read(LAN_CONF))
        ok, out = pc_dhcp()
        check("D2：局域网电脑拿到的 DNS 是路由器", ok and f"DNS {ROUTER}" in out, out[-200:])
    log(f"（副作用记录）路由器自己的 /etc/resolv.conf：{read('/etc/resolv.conf').strip()!r}")


def section_d3(p) -> None:
    log("──── D3 WAN 切换，上游自动跟随，dnsmasq 不重启")
    pid0 = dnsmasq_pid()
    if fw.apply_confirm(p, "wan", DHCP, "D3 WAN 切到 DHCP"):
        wan = fw.wait_wan("dhcp", 60)
        ok, t, got = wait_upstream(p, "dhcp", [UP["54"]])
        check("D3：上游自动换成 DHCP 下发的 .54", bool(wan) and ok, f"WAN={wan} 得到 {got}，用时 {t:.1f}s")
        ok, t, got = wait_answer("which.test", ANS["54"])
        check("D3：外部域名改走 .54", ok, f"得到 {got}，用时 {t:.1f}s")
        check("D3：dnsmasq 没有重启（PID 不变）", dnsmasq_pid() == pid0, f"{pid0} → {dnsmasq_pid()}")
    if fw.apply_confirm(p, "wan", PPPOE, "D3 WAN 切回 PPPoE"):
        wan = fw.wait_wan("pppoe", 60)
        ok, t, got = wait_upstream(p, "pppoe", [UP["53"]])
        check("D3：上游自动换回 PPPoE 下发的 .53", bool(wan) and ok, f"WAN={wan} 得到 {got}，用时 {t:.1f}s")
        ok, t, got = wait_answer("which.test", ANS["53"])
        check("D3：外部域名改回走 .53", ok, f"得到 {got}，用时 {t:.1f}s")
        check("D3：dnsmasq 仍没有重启（PID 不变）", dnsmasq_pid() == pid0, f"{pid0} → {dnsmasq_pid()}")


def section_d4(p) -> None:
    log("──── D4 上游失效")
    pid0 = dnsmasq_pid()
    sh(f"{LAB}/dns-lab.sh stop 53")
    t0 = time.time()
    st, ips = dig("which.test")
    check("D4：上游 .53 停掉后外部域名查不到", not (st == "NOERROR" and ips), f"{st} {ips}，用时 {time.time() - t0:.1f}s")
    check("D4：本地名字照样能解析（ferrite.lan、nas.lan）", answer("ferrite.lan") == ROUTER and answer("nas.lan") == NAS["ip"])
    check("D4：dnsmasq 没受影响（在运行、PID 不变）", dnsmasq_active() and dnsmasq_pid() == pid0)
    sh(f"{LAB}/dns-lab.sh start 53")
    ok, t, got = wait_answer("which.test", ANS["53"])
    check("D4：上游恢复后外部域名自动恢复", ok, f"得到 {got}，用时 {t:.1f}s")

    if fw.apply_confirm(p, "wan", DHCP_NO_DNS, "D4 WAN 改成不下发 DNS"):
        fw.wait_wan("dhcp", 60)
        ok, t, got = wait_upstream(p, "fallback", [UP["55"]])
        check("D4：WAN 没给 DNS 时自动用备用 .55", ok, f"得到 {got}，用时 {t:.1f}s")
        ok, t, got = wait_answer("which.test", ANS["55"])
        check("D4：外部域名改走备用 .55", ok, f"得到 {got}，用时 {t:.1f}s")
    if fw.apply_confirm(p, "wan", PPPOE, "D4 WAN 恢复 PPPoE"):
        fw.wait_wan("pppoe", 60)
        ok, _, got = wait_upstream(p, "pppoe", [UP["53"]])
        check("D4：恢复 PPPoE 后上游回到 .53", ok, str(got))


def section_d5(p) -> None:
    log("──── D5 手动上游")
    if fw.apply_confirm(p, "dns", dns_cfg(mode="manual", servers=[UP["55"]]), "D5 改成手动 .55"):
        conf = read(DNS_CONF)
        check("D5：配置是 no-resolv + server=.55", "no-resolv" in conf and f"server={UP['55']}" in conf and "resolv-file" not in conf)
        check("D5：面板显示上游来源 manual", upstream(p) == ("manual", [UP["55"]]), str(upstream(p)))
        ok, t, got = wait_answer("which.test", ANS["55"])
        check("D5：外部域名走手动指定的 .55（不管 WAN 给的是 .53）", ok, f"得到 {got}，用时 {t:.1f}s")
    if fw.apply_confirm(p, "dns", dns_cfg(), "D5 改回跟随 WAN"):
        ok, t, got = wait_answer("which.test", ANS["53"])
        check("D5：改回跟随 WAN 后走 .53", ok, f"得到 {got}，用时 {t:.1f}s")


def section_d6(p) -> None:
    log("──── D6 回滚")
    fp0 = files_fp()
    changed = dns_cfg(records=(NAS, TV))

    b = apply_dns(p, changed, "D6 修改后不确认")
    if b:
        check("D6：待确认期间新记录已生效（tv.lan）", answer("tv.lan") == TV["ip"])
        last = p.wait_outcome("dns", b["change_id"])
        check("D6：超时回滚完整", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True, str(last))
        check("D6：DNS、备用、LAN 三个文件与修改前一字不差", files_fp() == fp0, f"{files_fp()} vs {fp0}")
        st = dig("tv.lan")
        check("D6：回滚后 tv.lan 查不到", st[0] == "NXDOMAIN", str(st))
        ok, t, got = wait_answer("which.test", ANS["53"], 5)  # 回滚会重启 dnsmasq，给它几秒起来
        check("D6：回滚后外部域名照常走 .53", ok, f"得到 {got}，用时 {t:.1f}s")
        ok, out = pc_dhcp()
        check("D6：回滚后 DHCP 正常", ok and dnsmasq_active(), out[-200:])

    b = apply_dns(p, changed, "D6 立即回滚")
    if b:
        check("D6：立即回滚", p.decide("dns", "rollback-now", b["change_id"]) == 200)
        last = p.status("dns").get("last") or {}
        check("D6：立即回滚后文件一致、结局完整", files_fp() == fp0 and last.get("kind") == "rolled_back_manual" and last.get("clean") is True,
              f"{files_fp()} {last}")

    b = apply_dns(p, changed, "D6 agent 被 kill -9")
    if b:
        _, pids = sh("pgrep -f 'target/debug/ferrite-agent$'")
        sh(f"kill -9 {pids}")
        log(f"已 kill -9 agent（pid {pids}），重新启动")
        time.sleep(1)
        fw.restart_agent()
        last = p.wait_outcome("dns", b["change_id"], 60)
        check("D6：agent 重启后自动回滚完整", last.get("kind", "").startswith("rolled_back") and last.get("clean") is True, str(last))
        check("D6：文件与修改前一致", files_fp() == fp0, f"{files_fp()} vs {fp0}")

    # 53 端口被别的程序占着：预检拦下，什么都不改
    squatter = subprocess.Popen(
        ["python3", "-I", "-c", "import socket,time;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
         "s.bind(('127.0.0.2',53));time.sleep(300)"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    time.sleep(1)
    p.save("dns", changed)
    _, pv = p.call("POST", "/api/dns/preview", changed)
    c53 = [c for c in pv.get("checks", []) if "53 端口" in c["name"]]
    check("D6：预览里 53 端口检查失败并指出占用者", bool(c53) and c53[0].get("outcome") == "fail" and "127.0.0.2:53" in c53[0].get("detail", ""), str(c53))
    s, b = p.apply("dns")
    check("D6：应用在预检阶段被拦、没有改动", b.get("result") == "failed" and b.get("stage") == "preflight" and files_fp() == fp0, f"{s} {str(b)[:300]}")
    squatter.kill()
    squatter.wait()
    p.save("dns", dns_cfg())  # 让测试面板的“已保存”回到当前生效的配置


def section_d7(p) -> None:
    log("──── D7 互斥与防注入")
    fp0 = files_fp()
    s, b = p.save("dns", dns_cfg(enabled=False))
    check("D7：设备在用路由器 DNS 时不能关 DNS（400）", s == 400 and "路由器自己" in b.get("message", ""), f"{s} {b}")
    off = lan_cfg(True)
    off["dhcp"]["enabled"] = False
    s, b = p.save("lan", off)
    check("D7：DNS 在用时 LAN 不能关 DHCP（400）", s == 400 and "DNS" in b.get("message", ""), f"{s} {b}")

    pc = fw.pc_ip() or "192.168.50.10"
    p.save("firewall", fw.fw_cfg(fw.forwards(pc)))
    b = apply_dns(p, dns_cfg(records=(NAS, TV)), "D7 DNS 待确认")
    if b:
        for m in ("firewall", "lan", "wan"):
            s, r = p.apply(m)
            check(f"D7：DNS 待确认时 {m} 应用被拒（409）", s == 409 and "DNS" in r.get("message", ""), f"{s} {r}")
        check("D7：在 LAN 页面确认 DNS 的变更被拒（409）", p.decide("lan", "confirm", b["change_id"]) == 409)
        p.decide("dns", "rollback-now", b["change_id"])
        check("D7：DNS 回滚后文件一致", files_fp() == fp0)

    s, b = p.save("dns", dns_cfg(records=({"name": "nas\nserver=/x/1.1.1.1", "ip": "192.168.50.20"},)))
    check("D7：记录名夹带换行和指令被拒（400）", s == 400, f"{s} {b}")
    s, b = p.save("dns", dns_cfg(mode="manual", servers=["1.1.1.1#53"]))
    check("D7：上游带端口被拒（400）", s == 400, f"{s} {b}")
    spec = {"enabled": True, "domain": "lan", "router_name": "ferrite",
            "upstream": {"mode": "manual", "servers": ["198.51.100.55"]}, "records": []}
    base = {"op": "apply", "writes": [], "reload": {"kind": "dns", "spec": spec}, "request_id": 1}
    extra = copy.deepcopy(base)
    extra["reload"]["spec"]["raw"] = "conf-file=/tmp/x"
    port = copy.deepcopy(base)
    port["reload"]["spec"]["upstream"]["servers"] = ["1.1.1.1#5353"]
    for label, req in (("多余字段 raw", extra), ("上游带端口", port)):
        r = agent_raw(req)
        check(f"D7：直接发给 agent 的请求（{label}）被拒", r.get("status") == "error", str(r)[:200])
    ensure_no_pending(p)
    check("D7：防注入后文件一致", files_fp() == fp0)
    p.save("dns", dns_cfg())
    p.save("lan", lan_cfg(True))


def main_phase() -> None:
    open(fw.DETAIL, "w").close()
    log("准备：起三台假上游 DNS，局域网电脑要地址")
    rc, out = sh(f"{LAB}/dns-lab.sh up", 30)
    if rc != 0:
        raise RuntimeError(out)
    fw.sh(f"{LAB}/lan-client.sh dhcp", 40)
    p = fw.start_test_panel()
    ensure_no_pending(p)
    try:
        reset_baseline(p)
        section_d1(p)
        section_d2(p, fw.wan_addr)
        section_d3(p)
        section_d4(p)
        section_d5(p)
        section_d6(p)
        section_d7(p)
    finally:
        ensure_no_pending(p)
        with open(FP_FILE, "w") as f:
            f.write(files_fp() + "\n")
        log(f"结束时：文件指纹 {files_fp()}，53 端口 {listening53()}，上游 {upstream(p)}")
        fw.stop_test_panel()


def after_reboot_phase() -> None:
    open(fw.DETAIL, "a").close()
    log("──── D8 重启后")
    want = read(FP_FILE).strip()
    check("D8：DNS、备用、LAN 文件与重启前一致", files_fp() == want, f"{files_fp()} vs {want}")
    check("D8：开机后 dnsmasq 自动运行并在 br-lan 上监听 53", dnsmasq_active() and f"{ROUTER}:53" in listening53(), str(listening53()))
    check("D8：agent 还没起时本地名字就能解析", answer("ferrite.lan", where=None) == ROUTER and answer("nas.lan", where=None) == NAS["ip"])
    log(f"agent 启动前上游文件：{read(UPSTREAM).strip()!r}")
    log("重建实验环境：运营商、局域网电脑、假上游 DNS、agent、面板")
    sh(f"{LAB}/isp-up.sh", 60)
    sh(f"{LAB}/lan-up.sh", 30)
    sh(f"{LAB}/dns-lab.sh up", 30)
    fw.restart_agent()
    sh(
        f"cd {fw.REPO} && runuser -u lab -- env FERRITE_DATA_DIR={fw.USER_DATA} setsid ./target/debug/ferrite-panel "
        f"> {fw.HOME}/ferrite-panel.log 2>&1 < /dev/null &"
    )
    wan = fw.wait_wan("pppoe", 90)
    check("D8：PPPoE 自动重拨成功", bool(wan), f"WAN={wan}")
    ok, out = pc_dhcp()
    check("D8：局域网电脑拿到地址，DNS 是路由器", ok and f"DNS {ROUTER}" in out, out[-200:])
    ok, t, got = wait_answer("which.test", ANS["53"], 30)
    check("D8：agent 起来后上游自动同步，外部域名走 .53", ok, f"得到 {got}，用时 {t:.1f}s；上游文件 {read(UPSTREAM).strip()!r}")
    check("D8：局域网电脑查本地名字正常", answer("nas.lan") == NAS["ip"] and answer("lab-pc.lan") == "192.168.50.10")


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
            sys.exit("用法：dns-e2e.py main | after-reboot")
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果
        check("脚本意外中止", False, repr(e))
    fw.write_results("D1～D7" if phase == "main" else "D8")
    log("全部完成")
