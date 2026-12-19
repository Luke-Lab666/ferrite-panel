#!/usr/bin/env python3
"""隔离虚拟机中的安装与仅保存草稿演练。
- 用 ~/install-pkgs 里 GitHub Actions 打的 arm64 安装包。
- 用一个假 nginx（python 监听 80、443，IPv4 + IPv6）模拟已有服务占用端口。
- 按说明的命令走：拷文件 → sha256 → 8080/8443 空闲 → 不写 panel.env 先预检（8080 空闲可通过，什么都没装）
  → 写 panel.env 用 8080 → 安装 → 登录改密码 → WAN / LAN / 防火墙 / IPv6 / DDNS 依次只保存 → HTTPS 8443 只保存
  → ferrite-ctl status → 切换工具只读预检。
- 全程不应用。网络指纹（地址、路由、nftables、resolv.conf）和网络配置文件，从头到尾不能变。
- 结束后卸载干净（--purge），恢复开发用的 agent 和你的面板（8080）。
用法：sudo python3 install-lab.py run
结果摘要 /home/lab/install-lab-result.txt，详细过程 /home/lab/install-lab.log。
"""
from __future__ import annotations

import glob
import hashlib
import importlib.util
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


de = _load("deploy_e2e", "deploy-e2e.py")  # 复用：停 / 恢复开发环境、网络指纹、run
fw, v6m = de.fw, de.v6m
fw.DETAIL = f"{fw.HOME}/install-lab.log"
fw.RESULT = f"{fw.HOME}/install-lab-result.txt"
fw.PANEL = "http://127.0.0.1:8080"
log, check, sh, wait = fw.log, fw.check, v6m.sh, v6m.wait
HOME, REPO = fw.HOME, fw.REPO

PKGS = f"{HOME}/install-pkgs"
WORK = "/root/install-lab"
de.VAR_BACKUP = f"{WORK}/var-lib-ferrite.tgz"
SETUP = "/root/ferrite-setup"  # 和说明里一样的目录
PANEL_ENV = "/etc/ferrite/panel.env"
CTL = "/usr/local/sbin/ferrite-ctl"
ULA = "fddd:8fd6:161b:1::"
# 网络配置文件：整个演练前后必须一字不差（安装器自己写的 panel.env、agent.env 除外）
NET_DIRS = ["/etc/systemd/network", "/etc/ferrite", "/etc/ppp/peers", "/etc/sysctl.d", "/etc/nftables.conf",
            "/etc/systemd/system/ferrite-pppoe.service", "/etc/systemd/system/ferrite-dnsmasq.service",
            "/etc/systemd/system/ferrite-firewall.service", "/etc/systemd/system/ferrite-radvd.service"]


def net_files() -> str:
    h = hashlib.sha256()
    for top in NET_DIRS:
        paths = [top] if os.path.isfile(top) else sorted(glob.glob(f"{top}/**", recursive=True))
        for p in paths:
            if os.path.isfile(p) and p not in (PANEL_ENV, "/etc/ferrite/agent.env"):
                h.update(p.encode() + b"\0" + open(p, "rb").read())
    return h.hexdigest()[:16]


def bash(cmd: str, timeout: int = 600) -> tuple[int, str]:
    return de.run(["bash", "-c", cmd], timeout=timeout)


# ───────────── 假 nginx ─────────────


class FakeNginx:
    def __init__(self) -> None:
        self.socks: list[socket.socket] = []

    def start(self) -> None:
        for port in (80, 443):
            for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
                s = socket.socket(fam, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if fam == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                s.bind((addr, port))
                s.listen(16)
                self.socks.append(s)
                threading.Thread(target=self._serve, args=(s,), daemon=True).start()

    @staticmethod
    def _serve(s: socket.socket) -> None:
        while True:
            try:
                c, _ = s.accept()
                c.close()
            except OSError:
                return

    def stop(self) -> None:
        for s in self.socks:
            s.close()
        self.socks = []


def listening(port: int) -> str:
    return sh(f"ss -Hltnp 'sport = :{port}'")[1].strip()


# ───────────── 各步 ─────────────


def s1_copy(tgz: str) -> None:
    log("──── S1 拷文件（说明第 1 步）")
    shutil.rmtree(SETUP, ignore_errors=True)
    os.makedirs(SETUP)
    for f in (tgz, tgz + ".sha256", f"{REPO}/scripts/cutover/ferrite-cutover.py", f"{REPO}/scripts/cutover/profile-example.json"):
        shutil.copy(f, SETUP)
    check("S1：安装包、校验文件、切换工具、profile 都拷到了 /root/ferrite-setup", len(os.listdir(SETUP)) == 4, str(os.listdir(SETUP)))


def s2_precheck() -> None:
    log("──── S2 装之前的只读检查（说明第 2 步）")
    rc, out = bash(f"cd {SETUP} && sha256sum -c ferrite-*-arm64.tar.gz.sha256")
    check("S2：sha256sum -c 显示 OK", rc == 0 and out.strip().endswith(": OK"), out[-200:])
    rc, out = bash("ss -Hltn '( sport = :8080 or sport = :8443 )'")
    check("S2：8080、8443 没人用（命令什么都不输出）", rc == 0 and out.strip() == "", out[-200:])
    check("S2：假 nginx 占着 80 和 443（IPv4 + IPv6）",
          all(len(listening(p).splitlines()) >= 2 for p in (80, 443)),
          listening(80).replace("\n", " / ")[:200])


def s2b_without_env() -> None:
    log("──── S2b：新安装预检不抢占原 80 与 443")
    check("S2b：开始前没有 /etc/ferrite/panel.env", not os.path.exists(PANEL_ENV))
    rc, out = bash(f"cd {SETUP} && tar -xzf ferrite-*-arm64.tar.gz && cd ferrite-*-arm64/ && ./install.sh --check")
    check("S2b：默认使用回环 8080，预检通过", rc == 0 and "预检通过" in out, out[-300:])
    check("S2b：什么都没装（没有 /opt/ferrite、ferrite 用户、服务文件）",
          not os.path.exists("/opt/ferrite") and sh("id ferrite")[0] != 0
          and not os.path.exists("/etc/systemd/system/ferrite-panel.service"))


def s3_env() -> None:
    log("──── S3 指定面板端口 8080（说明第 3 步）")
    rc, out = bash("install -d -m 0755 /etc/ferrite && echo 'FERRITE_LISTEN=127.0.0.1:8080' > /etc/ferrite/panel.env && cat /etc/ferrite/panel.env")
    check("S3：panel.env 写好，显示 FERRITE_LISTEN=127.0.0.1:8080", rc == 0 and out.strip() == "FERRITE_LISTEN=127.0.0.1:8080", out)


def s4_install(fp0: str, nf0: str) -> str:
    log("──── S4 安装（说明第 4 步）")
    rc, out = bash(f"cd {SETUP} && tar -xzf ferrite-*-arm64.tar.gz && cd ferrite-*-arm64/ && ./install.sh", 900)
    check("S4：install.sh 成功", rc == 0, out[-400:])
    for name, text in (("端口 8080 空闲", "✓ 端口 8080 空闲"), ("443 被占只提醒", "443 端口已被别的程序占用"),
                       ("依赖齐全或已安装", "依赖已"), ("服务正常运行", "agent 和面板都已正常运行"),
                       ("网络状态没有变化", "网络状态没有变化"), ("回环监听", "回环监听")):
        check(f"S4：输出里有“{name}”", text in out)
    check("S4：没有“网络状态和开始前不一样”", "网络状态和开始前不一样" not in out)
    pw0 = fw.read(f"{de.DATA}/initial-password").strip()
    check("S4：安装器不输出凭据", bool(pw0) and pw0 not in out)
    check("S4：网络指纹没变", de.net_fp() == fp0, f"{fp0} → {de.net_fp()}")
    check("S4：网络配置文件没变", net_files() == nf0)
    lp = listening(8080)
    check("S4：面板监听回环 8080", "ferrite-panel" in lp and "127.0.0.1:8080" in lp, lp[:200])
    check("S4：面板没有去抢 80 / 443，也没开 8443",
          "ferrite-panel" not in listening(80) + listening(443) and not listening(8443))
    check("S4：假 nginx 仍占着 80 / 443", bool(listening(80)) and bool(listening(443)))
    rc, o2 = bash("systemctl is-active ferrite-agent ferrite-panel; ls /etc/systemd/network/ | grep -c ferrite-pppoe; "
                  "systemctl is-enabled ferrite-pppoe ferrite-firewall 2>&1 | head -2")
    check("S4：两个服务 active", o2.splitlines()[:2] == ["active", "active"], o2)
    return pw0


def s5_login(pw0: str) -> tuple[fw.Panel, str]:
    log("──── S5 第一次登录（说明第 5 步）")
    p = fw.Panel()
    s1, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw0})
    pw = "Install-lab-" + secrets.token_hex(8)
    s2, _ = p.call("POST", "/api/auth/change-password", {"current_password": pw0, "new_password": pw})
    check("S5：初始密码登录、改密码", (s1, s2) == (200, 200), f"{s1} {s2}")
    p = fw.Panel()
    s3, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    check("S5：新密码能登录", s3 == 200)
    return p, pw


def s6_save(p: fw.Panel) -> None:
    log("──── S6 按顺序只保存（说明第 6 步；网卡名换成虚拟机的）")
    wan = {"mode": "pppoe", "iface": "wan0", "username": "install-lab", "password": "lab-pass-123", "mtu": 1492,
           "service_name": None, "use_peer_dns": False, "modem": {"mode": "dhcp"}}
    lan = {"members": ["lan0"], "address": "192.168.50.1/24",
           "dhcp": {"enabled": True, "range_start": "192.168.50.2", "range_end": "192.168.50.254", "lease_minutes": 1440,
                    "dns_router": False, "dns_servers": ["192.168.50.1"], "static_leases": []}}
    fwc = {"trusted_ifaces": ["tailscale0"], "allow_wan_ping": True, "forwards": [],
           "open_ports": [{"name": "example-service", "proto": "both", "port": 32123, "enabled": True},
                          {"name": "tailscale", "proto": "udp", "port": 41641, "enabled": True}],
           "forward_ifaces": ["docker0", "br-*", "tailscale0"], "forward_ifaces_dns": True, "force_lan_dns": True}
    ip6 = {"enabled": True, "subnet_id": 0, "pd_prefix_len": None, "ula_prefix": ULA + "/64", "devices": []}
    ddns = {"interval_min": 5, "v4_query": [], "v6_query": [],
            "entries": [{"name": "cf", "enabled": False, "zone": "example.com", "host": "home", "ipv4": True, "ipv6": True,
                         "v4_source": "external", "v6_source": "wan",
                         "provider": {"kind": "cloudflare", "token": "install-lab-" + secrets.token_hex(8)}}]}
    for m, c in (("wan", wan), ("lan", lan), ("firewall", fwc), ("ipv6", ip6), ("ddns", ddns)):
        s, b = p.call("POST", f"/api/{m}/save", c)
        check(f"S6：保存 {m}", s == 200, f"{s} {str(b)[:300]}")
    for m in ("wan", "lan", "firewall", "ipv6"):
        _, st = p.call("GET", f"/api/{m}/status")
        check(f"S6：{m} 是“已保存，尚未应用”", st.get("unapplied_changes") is True and not st.get("pending"), str(st)[:200])
    _, c6 = p.call("GET", "/api/ipv6/config")
    check("S6：IPv6 的 ULA 沿用旧路由器的网段（带 /64 填进去也行）",
          (c6.get("config") or {}).get("ula_prefix") == ULA and c6.get("router_ula") == ULA + "1" and c6.get("ula_locked") is False,
          str({k: c6.get(k) for k in ("router_ula", "ula_locked")}))
    _, cd = p.call("GET", "/api/ddns/config")
    ents = (cd.get("config") or {}).get("entries", [])
    check("S6：DDNS 条目已保存、未启用", len(ents) == 1 and ents[0].get("enabled") is False)
    _, cdns = p.call("GET", "/api/dns/config")
    check("S6：DNS 模块没动（没保存过或保持关闭）", not (cdns.get("config") or {}).get("enabled"), str(cdns)[:150])


def s7_https(p: fw.Panel) -> None:
    log("──── S7 HTTPS 8443 只保存（说明第 7 步，可选）")
    _, cfg = p.call("GET", "/api/tls/config")
    log(f"HTTPS 建议端口：{(cfg.get('suggested') or {}).get('port')}")
    s, b = p.call("POST", "/api/tls/save", {"mode": "local_ca", "domain": "ferrite.lan", "port": 443,
                                             "acme": {"email": "", "token": "", "wildcard": True}})
    log(f"（反例）HTTPS 端口填 443：{s} {str(b)[:200]}")
    s, b = p.call("POST", "/api/tls/save", {"mode": "local_ca", "domain": "ferrite.lan", "port": 8443,
                                             "acme": {"email": "", "token": "", "wildcard": True}})
    check("S7：HTTPS 本地证书 8443 保存成功", s == 200, f"{s} {str(b)[:200]}")
    check("S7：只保存不应用：8443 没有监听", not listening(8443))


def s8_verify(pw: str) -> None:
    log("──── S8 确认全部保存成功（说明第 8 步）")
    rc, out = bash(f"{CTL} status")
    check("S8：ferrite-ctl status：agent、面板都响应正常，监听 8080",
          rc == 0 and out.count("响应正常") == 2 and ":8080" in out, out[-300:])
    check("S8：ferrite-ctl status 没有“等确认”", "等确认" not in out, out[-200:])
    pwf = f"{WORK}/pw"
    with open(pwf, "w") as f:
        f.write(pw)
    os.chmod(pwf, 0o600)
    rc, out = bash(f"cd {SETUP} && FERRITE_CUTOVER_DIR={WORK}/cutover python3 ferrite-cutover.py precheck "
                   f"--profile profile-example.json --password-file {pwf}")
    check("S8：切换工具预检能连上 8080 的面板并列出计划", "将要做的改动（现在什么都没改）" in out, out[-300:])
    probs = [l.strip()[2:] for l in out.splitlines() if l.strip().startswith("✗")]
    mod = [x for x in probs if re.search(r"面板里|有待确认|agent 不在线|DNS 模块|DDNS|使用路由器的 DNS", x)]
    check("S8：预检里和“面板保存”有关的问题一个都没有", not mod, "；".join(mod)[:400])
    log("预检里其余的问题（虚拟机不是旧路由器的复制品，属预期）：" + "；".join(x for x in probs if x not in mod)[:800])
    check("S8：预检没有建任何状态目录（只读）", not os.path.exists(f"{WORK}/cutover"))
    check("S8：没有任何待确认的网络变更（agent-pending.json 不存在）", not os.path.exists("/var/lib/ferrite/agent-pending.json"))


def cleanup(fp0: str, nf0: str, nginx: FakeNginx) -> None:
    log("──── 收尾：卸载、恢复开发环境")
    if os.path.exists(CTL):
        rc, out = de.run([CTL, "uninstall", "--yes", "--purge"])
        check("收尾：卸载干净（--purge）", rc == 0, out[-300:])
    for p in (PANEL_ENV, "/usr/local/sbin/ferrite-ctl"):
        if os.path.lexists(p):
            os.remove(p)
    shutil.rmtree(SETUP, ignore_errors=True)
    nginx.stop()
    de.restore_dev()
    check("收尾：开发用的 agent 正常", de.run([f"{REPO}/target/debug/ferrite-agent", "ping"])[0] == 0)
    check("收尾：你的面板（8080）在运行", wait(lambda: de.health(8080).get("status") == "ok", 30) is not None)
    check("收尾：网络指纹和开始前一样", de.net_fp() == fp0, f"{fp0} → {de.net_fp()}")
    check("收尾：网络配置文件和开始前一样", net_files() == nf0)
    check("收尾：没有残留（/opt/ferrite、ferrite 用户、panel.env、/root/ferrite-setup）",
          not os.path.exists("/opt/ferrite") and sh("id ferrite")[0] != 0 and not os.path.exists(PANEL_ENV)
          and not os.path.exists(SETUP))


def main() -> None:
    for p in (fw.DETAIL, fw.RESULT):
        open(p, "w").close()
    tgz = (glob.glob(f"{PKGS}/ferrite-*-arm64.tar.gz") or [""])[0]
    if not tgz or not os.path.exists(tgz + ".sha256"):
        raise SystemExit(f"缺少安装包：{PKGS}/ferrite-*-arm64.tar.gz 和 .sha256")
    if os.path.exists("/opt/ferrite") or sh("id ferrite")[0] == 0 or os.path.exists(PANEL_ENV):
        raise SystemExit("已经装过正式版或有 /etc/ferrite/panel.env，先清理")
    log(f"安装包：{os.path.basename(tgz)}")
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK, mode=0o700)
    sh(f"tar -C /var/lib/ferrite -czf {de.VAR_BACKUP} . 2>/dev/null")
    de.stop_dev()
    nginx = FakeNginx()
    fp0, nf0 = de.net_fp(), net_files()
    log(f"开始时：网络指纹 {fp0}，网络配置文件 {nf0}")
    try:
        nginx.start()
        s1_copy(tgz)
        s2_precheck()
        s2b_without_env()
        s3_env()
        pw0 = s4_install(fp0, nf0)
        p, pw = s5_login(pw0)
        s6_save(p)
        s7_https(p)
        s8_verify(pw)
        check("S9：全程结束时网络指纹没变", de.net_fp() == fp0, f"{fp0} → {de.net_fp()}")
        check("S9：全程结束时网络配置文件没变", net_files() == nf0)
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
    finally:
        cleanup(fp0, nf0, nginx)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("请用 root 运行")
    if subprocess.run(["systemd-detect-virt", "--vm", "--quiet"]).returncode != 0:
        sys.exit("没有检测到虚拟机环境，拒绝运行")
    if sys.argv[1:] != ["run"]:
        sys.exit("用法：install-lab.py run")
    try:
        main()
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
    fw.write_results("安装 + 只保存演练 S1～S9")
    log("全部完成")
