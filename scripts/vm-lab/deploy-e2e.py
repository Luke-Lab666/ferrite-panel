#!/usr/bin/env python3
"""正式部署（安装器 / 升级 / 回滚 / 卸载）在虚拟机里的端到端测试：I1～I8。

- 用 ~/deploy-pkgs 里事先打好的两个安装包（0.1.0+e2e.1、0.1.0+e2e.2，scripts/package.sh 生成），
  脚本自己再做一个“装上就起不来”的坏包和一个被改过的包。
- 测试期间把开发用的 agent（临时服务）和你的面板（8080）停掉，换成正式安装的 ferrite-agent / ferrite-panel；
  全部结束后卸载干净，恢复开发环境。agent 的状态文件（/var/lib/ferrite）测试前备份、结束后还原。
- 不改网络：安装、升级、回滚、卸载前后都比对网络指纹（地址、路由、nftables 规则、resolv.conf），
  并检查 PPPoE 的 IPv4 和局域网电脑上网正常。唯一的例外是开 HTTPS（只是面板多监听一个 443 端口）。

用法：
  sudo python3 deploy-e2e.py main           # I7（冲突 / 篡改）、I1、I8、I3、I4、I5、I7（重装），留着 e2e.1 等重启
  sudo reboot
  sudo python3 deploy-e2e.py after-reboot   # I2、I6，然后恢复开发环境
  sudo python3 deploy-e2e.py cleanup        # 中途出意外时单独收尾
结果摘要 /home/lab/deploy-e2e-result.txt，详细过程 /home/lab/deploy-e2e.log。
"""

from __future__ import annotations

import glob
import hashlib
import http.client
import importlib.util
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tm = _load("tls_e2e", "tls-e2e.py")  # 复用 HTTPS 客户端（连 127.0.0.1、按域名校验证书）
v6m, fw = tm.v6m, tm.fw
fw.DETAIL = f"{fw.HOME}/deploy-e2e.log"
fw.RESULT = f"{fw.HOME}/deploy-e2e-result.txt"
fw.PANEL = "http://127.0.0.1:8080"  # 新安装只监听回环
log, check, sh, wait = fw.log, fw.check, v6m.sh, v6m.wait
HOME, LAB = fw.HOME, fw.LAB

PKGS = f"{HOME}/deploy-pkgs"
V1, V2, VBAD = "0.1.0+e2e.1", "0.1.0+e2e.2", "0.1.0+e2e.bad"
WORK = "/root/deploy-e2e"
STATE = f"{WORK}/state.json"
VAR_BACKUP = f"{WORK}/var-lib-ferrite.tgz"
CTL = "/opt/ferrite/current/ferrite-ctl"
DATA = "/var/lib/ferrite/panel"
LOCAL = "ferrite.lan"
CA = f"{WORK}/ca-{LOCAL}.pem"
SOCK = "/run/ferrite/agent.sock"
NET_FILES = ["/etc/ferrite/firewall.nft", "/etc/ferrite/dnsmasq-lan.conf", "/etc/ferrite/dnsmasq-dns.conf",
             "/etc/systemd/network/10-ferrite-wan.network", "/etc/systemd/network/21-ferrite-lan-bridge.network",
             "/etc/systemd/system/ferrite-pppoe.service", "/etc/systemd/system/ferrite-dnsmasq.service",
             "/etc/systemd/system/ferrite-firewall.service", "/etc/ppp/peers/ferrite-wan"]


# ───────────── 小工具 ─────────────


def run(cmd: list[str], stdin: str = "", timeout: int = 600) -> tuple[int, str]:
    """执行命令（不经过 shell），返回退出码和合并后的输出；输出写进详细日志"""
    try:
        p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
        out = p.stdout + p.stderr
        rc = p.returncode
    except subprocess.TimeoutExpired as e:
        out, rc = f"超时：{e}", 124
    with open(fw.DETAIL, "a") as f:
        f.write(f"$ {' '.join(cmd)}  → {rc}\n{out}\n")
    return rc, out


def net_fp() -> str:
    """和 ferrite-ctl 一样的网络指纹：地址、路由、nftables 规则、resolv.conf"""
    parts = [
        "\n".join(sorted(sh("ip -br addr")[1].splitlines())),
        "\n".join(sorted(sh("ip -4 route")[1].splitlines())),
        "\n".join(sorted(l for l in sh("ip -6 route")[1].splitlines() if not l.startswith("fe80") and "expires" not in l)),
        sh("nft -s list ruleset")[1],
        fw.read("/etc/resolv.conf"),
    ]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]


def net_ok(label: str, fp_before: str | None = None) -> None:
    if fp_before is not None:
        check(f"{label}：网络指纹没变", net_fp() == fp_before, f"{fp_before} → {net_fp()}")
    ok, d = v6m.v4_ok()
    check(f"{label}：PPPoE IPv4 正常、局域网电脑能上网", ok, d)


def version_file() -> str:
    return fw.read("/opt/ferrite/current/VERSION").strip()


def health(port: int = 8080) -> dict:
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/api/health")
        r = c.getresponse()
        return json.loads(r.read() or b"{}") if r.status == 200 else {}
    except (OSError, ValueError):
        return {}


def https(port: int = 443):
    return tm.HP(LOCAL, CA, port=port)


def https_health() -> dict:
    try:
        s, d, _ = https().raw("GET", "/api/health", timeout=10)
        return json.loads(d) if s == 200 else {}
    except (OSError, ValueError, ssl.SSLError):
        return {}


def cert_fp() -> str:
    _, _, der = https().raw("GET", "/api/health")
    return hashlib.sha256(der).hexdigest()


def main_pid(unit: str) -> int:
    return int(sh(f"systemctl show -p MainPID --value {unit}")[1].strip() or 0)


def proc_status(pid: int) -> dict:
    out = {}
    for line in fw.read(f"/proc/{pid}/status").splitlines():
        k, _, v = line.partition(":")
        out[k] = v.strip()
    return out


def mode_owner(path: str) -> tuple[str, str, str]:
    st = os.stat(path)
    import grp
    import pwd

    return oct(st.st_mode & 0o777), pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name


def extract(tgz: str, dest: str) -> str:
    """解压安装包，返回包目录"""
    os.makedirs(dest, exist_ok=True)
    sh(f"tar -C {dest} -xzf {tgz}")
    return glob.glob(f"{dest}/ferrite-*")[0]


def pkg(ver: str) -> str:
    return glob.glob(f"{PKGS}/ferrite-{ver}-*.tar.gz")[0]


def save_state(**kw) -> None:
    st = load_state()
    st.update(kw)
    with open(STATE, "w") as f:
        json.dump(st, f)
    os.chmod(STATE, 0o600)


def load_state() -> dict:
    try:
        return json.load(open(STATE))
    except (OSError, ValueError):
        return {}


def login_http(pw: str) -> fw.Panel:
    p = fw.Panel()
    s, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    if s != 200:
        raise RuntimeError(f"http 登录失败 {s}")
    return p


def login_https(pw: str, port: int = 443):
    try:
        h = https(port)
        return h if h.login(pw) == 200 else None
    except (OSError, ssl.SSLError):
        return None


def port_listening(port: int) -> bool:
    return bool(sh(f"ss -Hltn 'sport = :{port}'")[1].strip())


# ───────────── 开发环境 ─────────────


def stop_dev() -> None:
    log("停掉开发用的面板（8080）和 agent（临时服务）")
    sh("pkill -u lab -f '[t]arget/debug/ferrite-panel'")
    sh("systemctl stop ferrite-agent.service; systemctl reset-failed ferrite-agent.service", 30)
    sh("pkill -f '[t]arget/debug/ferrite-agent'")
    wait(lambda: not os.path.exists("/run/systemd/transient/ferrite-agent.service"), 10)


def restore_dev() -> None:
    if os.path.exists(VAR_BACKUP) and not os.path.exists("/var/lib/ferrite/agent-ipv6-spec.json"):
        sh(f"mkdir -p /var/lib/ferrite && tar -C /var/lib/ferrite -xzf {VAR_BACKUP}")
        log("已还原 agent 的状态文件（/var/lib/ferrite）")
    v6m.restore_user_services()


# ───────────── 占用 8080 端口的假程序（I7） ─────────────


class _Busy(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


class _V6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


# ───────────── 各节 ─────────────


def section_i7_before() -> None:
    log("──── I7 冲突与篡改（安装前）")
    v1dir = extract(pkg(V1), f"{WORK}/v1")
    srv = _V6Server(("::", 8080), _Busy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        rc, out = run(["bash", f"{v1dir}/install.sh"])
        check("I7：8080 端口被占用时明确报错并停下", rc != 0 and "端口 8080 已被别的程序占用" in out, out[-300:])
    finally:
        srv.shutdown()
        srv.server_close()
    check("I7：报错后什么都没装（没有 /opt/ferrite、没有服务文件、没有 ferrite 用户）",
          not os.path.exists("/opt/ferrite") and not os.path.exists("/etc/systemd/system/ferrite-panel.service")
          and sh("id ferrite")[0] != 0)
    bad = f"{WORK}/v1-tampered"
    shutil.rmtree(bad, ignore_errors=True)
    shutil.copytree(v1dir, bad, symlinks=True)
    with open(f"{bad}/bin/ferrite-agent", "ab") as f:
        f.write(b"\0")
    rc, out = run(["bash", f"{bad}/install.sh"])
    check("I7：安装包被改过时拒绝安装", rc != 0 and "校验失败" in out, out[-300:])
    check("I7：拒绝后什么都没装", not os.path.exists("/opt/ferrite"))


def section_i1(fp0: str) -> str:
    log("──── I1 全新安装")
    v1dir = glob.glob(f"{WORK}/v1/ferrite-*")[0]
    t0 = time.time()
    rc, out = run(["bash", f"{v1dir}/install.sh"])
    check("I1：install.sh 成功", rc == 0, out[-500:])
    log(f"安装用时 {time.time() - t0:.0f} 秒")
    initial = f"{DATA}/initial-password"
    check("I1：初始口令写入独立 0600 文件", os.path.isfile(initial) and mode_owner(initial)[0]=="0o600")
    pw0 = fw.read(initial).strip()
    check("I1：安装器不输出凭据", bool(pw0) and pw0 not in out)
    check("I1：安装器报告网络状态没有变化", "网络状态没有变化" in out)
    net_ok("I1 安装后", fp0)
    j = sh("journalctl -u ferrite-panel -u ferrite-agent --no-pager -o cat", 60)[1]
    check("I1：初始密码没有进 journald", pw0 not in j)
    for u in ("ferrite-agent", "ferrite-panel"):
        check(f"I1：{u} 运行中且开机自启", sh(f"systemctl is-active {u}")[1].strip() == "active"
              and sh(f"systemctl is-enabled {u}")[1].strip() == "enabled")
    check("I1：版本正确", version_file() == V1 and health().get("version") == V1, f"{version_file()} {health()}")
    pid = main_pid("ferrite-panel")
    st = proc_status(pid) if pid else {}
    import pwd
    uid = pwd.getpwnam("ferrite").pw_uid if sh("id ferrite")[0] == 0 else -1
    check("I1：面板以 ferrite 用户运行", st.get("Uid", "").split()[:1] == [str(uid)], st.get("Uid", ""))
    caps = (st.get("CapEff"), st.get("CapPrm"), st.get("CapBnd"))
    check("I1：面板只有 CAP_NET_BIND_SERVICE 一项权限", caps == ("0000000000000400",) * 3, str(caps))
    check("I1：agent 以 root 运行", proc_status(main_pid("ferrite-agent")).get("Uid", "").split()[:1] == ["0"])
    ls = sh("ss -Hltnp 'sport = :8080'")[1]
    check("I1：面板仅监听回环 8080", "ferrite-panel" in ls and "127.0.0.1:8080" in ls and len(ls.splitlines()) == 1, ls)

    # 首次登录改密码
    p = fw.Panel()
    s1, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw0})
    pw = "Deploy-e2e-" + secrets.token_hex(8)
    s2, _ = p.call("POST", "/api/auth/change-password", {"current_password": pw0, "new_password": pw})
    check("I1：初始密码能登录并改密码", (s1, s2) == (200, 200), f"{s1} {s2}")

    check("I1：首次修改后移除初始口令", not os.path.exists(initial))
    # HTTPS 用 443
    s, b = p.call("GET", "/api/tls/config")
    check("I1：HTTPS 建议端口是 443（面板有绑低端口权限）", b.get("suggested", {}).get("port") == 443, str(b.get("suggested")))
    s, b = p.call("POST", "/api/tls/save", {"mode": "local_ca", "domain": LOCAL, "port": 443,
                                             "acme": {"email": "", "token": "", "wildcard": True}})
    check("I1：保存 HTTPS（本地证书，443）", s == 200, f"{s} {b}")
    s, b = p.call("POST", "/api/tls/apply")
    check("I1：应用 HTTPS（进入待确认）", s == 200 and b.get("pending") is True, f"{s} {b}")
    sh(f"install -m 0644 {DATA}/tls/ca-{LOCAL}.pem {CA}")
    h = login_https(pw)
    check(f"I1：https://{LOCAL}（443）能登录", h is not None)
    s, b = h.call("POST", "/api/tls/confirm") if h else (0, {})
    check("I1：通过 HTTPS 确认", s == 200, f"{s} {b}")
    c = http.client.HTTPConnection("127.0.0.1", 8080, timeout=10)
    c.request("GET", "/login")
    resp = c.getresponse()
    check("I1：http 跳转到 https://ferrite.lan/（不带端口号）",
          resp.status == 308 and (resp.getheader("location") or "").startswith(f"https://{LOCAL}/"), str(resp.getheader("location")))
    check("I1：/api/health 在 http 上不跳转（ferrite-ctl 健康检查要用）", health().get("status") == "ok")
    net_ok("I1 开 HTTPS 后")
    save_state(pw=pw, fp=cert_fp())
    return pw


def section_i8() -> None:
    log("──── I8 权限")
    m, o, g = mode_owner(SOCK)
    check("I8：agent socket 是 root:ferrite 0660", (m, o, g) == ("0o660", "root", "ferrite"), f"{m} {o}:{g}")
    m, o, g = mode_owner(DATA)
    check("I8：面板数据目录是 ferrite 0700", (m, o) == ("0o700", "ferrite"), f"{m} {o}:{g}")
    m, o, _ = mode_owner(f"{DATA}/ferrite.db")
    check("I8：数据库属于 ferrite、别人不能读", o == "ferrite" and m in ("0o600", "0o640", "0o644"), f"{m} {o}")
    check("I8：数据目录里的文件其他用户进不去", run(["runuser", "-u", "lab", "--", "ls", DATA])[0] != 0)
    agent = "/opt/ferrite/current/bin/ferrite-agent"
    check("I8：ferrite 用户能连 agent", run(["runuser", "-u", "ferrite", "--", agent, "ping"])[0] == 0)
    rc, out = run(["runuser", "-u", "lab", "--", agent, "ping"])
    check("I8：其他用户（lab）连不上 agent", rc != 0, out[-200:])
    pid = main_pid("ferrite-panel")
    import pwd
    u = pwd.getpwnam("ferrite")
    as_panel = ["nsenter", "-t", str(pid), "-m", "-S", str(u.pw_uid), "-G", str(u.pw_gid), "--"]
    rc, out = run(as_panel + ["sh", "-c", "touch /var/lib/ferrite/panel/.w && rm /var/lib/ferrite/panel/.w"])
    check("I8：面板能写自己的数据目录", rc == 0, out[-200:])
    for path in ("/etc/ferrite/x", "/var/lib/ferrite/x", "/opt/ferrite/x", "/usr/local/x", "/home/lab/x"):
        rc, out = run(as_panel + ["sh", "-c", f"touch {path}"])
        check(f"I8：面板写不了 {path}", rc != 0, out[-120:])
    _, out = run(["systemd-analyze", "security", "ferrite-panel.service", "--no-pager"])
    m2 = re.search(r"Overall exposure level for ferrite-panel\.service: ([\d.]+)", out)
    log(f"systemd-analyze security 面板暴露评分：{m2.group(1) if m2 else '未知'}（越低越好，10 是完全没限制）")
    check("I8：面板的 systemd 暴露评分 ≤ 5.0", bool(m2) and float(m2.group(1)) <= 5.0, m2.group(1) if m2 else out[-200:])


def section_i3(pw: str) -> None:
    log("──── I3 升级")
    st = load_state()
    h = login_https(pw)
    # 有待确认的 HTTPS 变更时拒绝升级
    s, _ = h.call("POST", "/api/tls/save", {"mode": "local_ca", "domain": LOCAL, "port": 8443,
                                             "acme": {"email": "", "token": "", "wildcard": True}})
    s2, b2 = h.call("POST", "/api/tls/apply")
    rc, out = run([CTL, "upgrade", pkg(V2)])
    check("I3：HTTPS 还在等确认时拒绝升级", rc != 0 and "待确认" in out and version_file() == V1,
          f"{s} {s2} {b2} {out[-200:]}")
    # 待确认期间新端口 8443 在用，从那里立即恢复，再把保存的设置改回 443
    h = login_https(pw, 8443) or login_https(pw)
    s, b = h.call("POST", "/api/tls/rollback-now") if h else (0, {})
    up = wait(lambda: https_health().get("status") == "ok", 20)
    h = login_https(pw)
    s3, _ = h.call("POST", "/api/tls/save", {"mode": "local_ca", "domain": LOCAL, "port": 443,
                                             "acme": {"email": "", "token": "", "wildcard": True}}) if h else (0, {})
    check("I3：立即恢复后 HTTPS 回到 443，保存的设置也改回 443", s in (200, 204) and up is not None and s3 == 200, f"{s} {b} {s3}")

    # 被改过的安装包
    tdir = f"{WORK}/tampered"
    os.makedirs(tdir, exist_ok=True)
    t = f"{tdir}/{os.path.basename(pkg(V2))}"
    shutil.copy(pkg(V2), t)
    shutil.copy(pkg(V2) + ".sha256", t + ".sha256")
    with open(t, "ab") as f:
        f.write(b"\0")
    rc, out = run([CTL, "upgrade", t])
    check("I7：安装包被改过（sha256 对不上）时拒绝升级", rc != 0 and "摘要不匹配" in out and version_file() == V1, out[-200:])

    h = login_https(pw)
    fp0 = net_fp()
    t0 = time.time()
    rc, out = run([CTL, "upgrade", pkg(V2)])
    check("I3：升级成功", rc == 0 and "切换成功" in out, out[-400:])
    log(f"升级用时 {time.time() - t0:.0f} 秒")
    check("I3：现在运行的是新版本", version_file() == V2 and https_health().get("version") == V2, f"{version_file()} {https_health()}")
    net_ok("I3 升级后", fp0)
    s, b = h.call("GET", "/api/auth/me") if h else (0, {})
    check("I3：升级前的登录会话还有效", s == 200, f"{s} {b}")
    check("I3：密码照样能登录", login_https(pw) is not None)
    check("I3：HTTPS 证书没变", cert_fp() == st.get("fp"))
    check("I3：上一个版本保留、记下了可回滚", os.path.isdir(f"/opt/ferrite/releases/{V1}")
          and fw.read("/var/lib/ferrite/install-previous").strip() == V1)
    bk = fw.read("/var/lib/ferrite/install-backup").strip()
    check("I3：升级前的数据有备份（0600）", bool(bk) and os.path.exists(bk) and mode_owner(bk)[0] == "0o600", bk)
    check("I3：agent 已换成新版本并正常响应", run(["/opt/ferrite/current/bin/ferrite-agent", "ping"])[0] == 0
          and V2 in os.readlink(f"/proc/{main_pid('ferrite-agent')}/exe"), os.readlink(f"/proc/{main_pid('ferrite-agent')}/exe"))


def make_bad_pkg() -> str:
    """坏包：版本号 e2e.bad，面板程序换成一启动就退出的脚本"""
    d = extract(pkg(V2), f"{WORK}/badsrc")
    bad = f"{WORK}/badsrc/ferrite-{VBAD}-{fw.read(f'{d}/ARCH').strip()}"
    os.rename(d, bad)
    v6m.write(f"{bad}/VERSION", VBAD + "\n")
    v6m.write(f"{bad}/bin/ferrite-panel", "#!/bin/sh\necho 坏包：面板起不来 >&2\nexit 1\n")
    os.chmod(f"{bad}/bin/ferrite-panel", 0o755)
    sh(f"cd {bad} && find . -type f ! -name SHA256SUMS | sed 's#^./##' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS")
    out = f"{WORK}/bad"
    os.makedirs(out, exist_ok=True)
    name = os.path.basename(bad)
    sh(f"tar -C {WORK}/badsrc -czf {out}/{name}.tar.gz {name} && cd {out} && sha256sum {name}.tar.gz > {name}.tar.gz.sha256")
    return f"{out}/{name}.tar.gz"


def section_i4(pw: str) -> None:
    log("──── I4 坏包升级自动回滚")
    tgz = make_bad_pkg()
    h = login_https(pw)
    fp0 = net_fp()
    t0 = time.time()
    rc, out = run([CTL, "upgrade", tgz])
    took = time.time() - t0
    check("I4：坏包升级失败并报告已自动回到原版本", rc != 0 and f"已恢复原版本 {V2}" in out, out[-400:])
    check("I4：60 秒健康检查 + 回滚在 2 分钟内完成", took < 120, f"{took:.0f} 秒")
    check("I4：现在运行的还是原版本", version_file() == V2 and https_health().get("version") == V2, f"{version_file()} {https_health()}")
    check("I4：坏包的程序目录已删除", not os.path.exists(f"/opt/ferrite/releases/{VBAD}"))
    check("I4：可回滚的上一个版本仍是 e2e.1", fw.read("/var/lib/ferrite/install-previous").strip() == V1)
    s, _ = h.call("GET", "/api/auth/me") if h else (0, {})
    check("I4：数据完好（会话有效、密码能登录）", s == 200 and login_https(pw) is not None, str(s))
    net_ok("I4 回滚后", fp0)


def section_i5(pw: str) -> None:
    log("──── I5 手动回滚")
    st = load_state()
    h = login_https(pw)
    pw3 = "Deploy-e2e-new-" + secrets.token_hex(6)
    s, _ = h.call("POST", "/api/auth/change-password", {"current_password": pw, "new_password": pw3})
    check("I5：升级后改了密码（回滚后应恢复成升级前的）", s == 200)
    rc, out = run([CTL, "rollback"], stdin="n\n")
    check("I5：不确认就不回滚", rc != 0 and version_file() == V2, out[-200:])
    fp0 = net_fp()
    rc, out = run([CTL, "rollback", "--yes"])
    check("I5：回滚成功", rc == 0 and f"切换成功，当前版本 {V1}" in out, out[-300:])
    check("I5：现在运行的是 e2e.1", version_file() == V1 and https_health().get("version") == V1, f"{version_file()} {https_health()}")
    check("I5：数据恢复到升级前（旧密码能登录、新密码不能）", login_https(pw) is not None and login_https(pw3) is None)
    check("I5：HTTPS 证书没变", cert_fp() == st.get("fp"))
    net_ok("I5 回滚后", fp0)
    rc, out = run([CTL, "rollback", "--yes"])
    check("I5：再回滚会提示没有上一个版本", rc != 0 and "没有可退回的版本" in out, out[-200:])


def section_i7_after(pw: str) -> None:
    log("──── I7 重装")
    v1dir = glob.glob(f"{WORK}/v1/ferrite-*")[0]
    fp0 = net_fp()
    rc, out = run(["bash", f"{v1dir}/install.sh"])
    check("I7：同版本再装一次成功、沿用原账号", rc == 0 and "相同版本已安装" in out and login_https(pw) is not None, out[-300:])
    check("I7：重装后用户只有一个、程序目录没有多出来", sh("getent passwd ferrite | wc -l")[1].strip() == "1"
          and set(os.listdir("/opt/ferrite/releases")) <= {V1, V2}, str(os.listdir("/opt/ferrite/releases")))
    v2dir = extract(pkg(V2), f"{WORK}/v2")
    rc, out = run(["bash", f"{v2dir}/install.sh"])
    check("I7：装了一个版本后用 install.sh 装另一个版本会被拒绝（要用 upgrade）",
          rc != 0 and "ferrite-ctl upgrade" in out and version_file() == V1, out[-200:])
    rc, out = run(["/usr/local/sbin/ferrite-ctl", "status"])
    check("I7：ferrite-ctl status 正常", rc == 0 and V1 in out and "响应正常" in out, out[-300:])
    net_ok("I7 重装后", fp0)


def section_i2() -> None:
    log("──── I2 重启后")
    st = load_state()
    pw = st["pw"]
    for u in ("ferrite-agent", "ferrite-panel"):
        check(f"I2：{u} 开机自动运行", wait(lambda u=u: sh(f"systemctl is-active {u}")[1].strip() == "active", 30) is not None)
    check("I2：版本是 e2e.1", version_file() == V1 and wait(lambda: https_health().get("version") == V1, 30) is not None)
    check("I2：HTTPS（443）自动恢复、证书没变", cert_fp() == st.get("fp"))
    check("I2：密码照样能登录", login_https(pw) is not None)
    st2 = proc_status(main_pid("ferrite-panel"))
    check("I2：面板仍只有 CAP_NET_BIND_SERVICE", st2.get("CapEff") == "0000000000000400", st2.get("CapEff", ""))
    net_ok("I2 重启后")


def section_i6() -> None:
    log("──── I6 卸载")
    st = load_state()
    pw = st["pw"]
    present = [f for f in NET_FILES if os.path.exists(f)]
    log(f"现有的网络配置文件：{present}")
    fp0 = net_fp()
    rc, out = run([CTL, "uninstall", "--yes", "--remove-network"], stdin="no\n")
    check("I6：默认卸载成功", rc == 0, out[-400:])
    check("I6：服务、程序、ferrite-ctl 已删除", not os.path.exists("/etc/systemd/system/ferrite-panel.service")
          and not os.path.exists("/etc/systemd/system/ferrite-agent.service") and not os.path.exists("/opt/ferrite")
          and not os.path.exists("/usr/local/sbin/ferrite-ctl") and not port_listening(8080) and not port_listening(443))
    check("I6：数据、设置、ferrite 用户保留", os.path.exists(f"{DATA}/ferrite.db") and os.path.exists("/etc/ferrite/panel.env")
          and sh("id ferrite")[0] == 0)
    check("I6：--remove-network 回答 no 时网络配置一个不少", "已取消，网络配置保留" in out
          and all(os.path.exists(f) for f in present), out[-200:])
    check("I6：网络服务照常运行", all(sh(f"systemctl is-active {u}")[1].strip() == "active"
                                       for u in ("ferrite-pppoe", "ferrite-dnsmasq", "ferrite-firewall")))
    net_ok("I6 默认卸载后", fp0)

    v1dir = glob.glob(f"{WORK}/v1/ferrite-*")[0]
    rc, out = run(["bash", f"{v1dir}/install.sh"])
    check("I6：重新安装后接着用原来的数据（账号、HTTPS 证书）", rc == 0 and "相同版本已安装" in out
          and wait(lambda: login_https(pw) is not None, 20) is not None and cert_fp() == st.get("fp"), out[-300:])

    fp0 = net_fp()
    rc, out = run([CTL, "uninstall", "--yes", "--purge"])
    check("I6：--purge 卸载成功", rc == 0, out[-400:])
    left = [p for p in ("/opt/ferrite", "/var/lib/ferrite", "/etc/ferrite/panel.env", "/etc/ferrite/agent.env",
                        "/usr/local/sbin/ferrite-ctl", "/etc/systemd/system/ferrite-panel.service",
                        "/etc/systemd/system/ferrite-agent.service") if os.path.exists(p)]
    check("I6：--purge 后没有残留文件", not left, str(left))
    check("I6：--purge 后 ferrite 用户和组已删除", sh("id ferrite")[0] != 0 and sh("getent group ferrite")[0] != 0)
    check("I6：--purge 不删网络配置", all(os.path.exists(f) for f in present))
    check("I6：--purge 后没有残留的服务", "ferrite-panel" not in sh("systemctl list-units --all --no-legend 'ferrite-panel*' 'ferrite-agent*'")[1])
    net_ok("I6 --purge 后", fp0)


# ───────────── 阶段 ─────────────


def main_phase() -> None:
    for p in (fw.DETAIL, fw.RESULT):
        open(p, "w").close()
    for v in (V1, V2):
        if not glob.glob(f"{PKGS}/ferrite-{v}-*.tar.gz"):
            raise SystemExit(f"缺少安装包 {v}，先用 scripts/package.sh 生成到 {PKGS}")
    if os.path.exists("/opt/ferrite") or sh("id ferrite")[0] == 0:
        raise SystemExit("已经装过正式版（/opt/ferrite 或 ferrite 用户存在），先运行 cleanup")
    ok, d = v6m.v4_ok()
    if not ok:
        raise SystemExit(f"实验网络不正常，先恢复：{d}")
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK, mode=0o700)
    sh(f"tar -C /var/lib/ferrite -czf {VAR_BACKUP} . 2>/dev/null")
    stop_dev()
    fp0 = net_fp()
    try:
        section_i7_before()
        pw = section_i1(fp0)
        section_i8()
        section_i3(pw)
        section_i4(pw)
        section_i5(pw)
        section_i7_after(pw)
        log("──── 留着 e2e.1（HTTPS 443）等重启")
        check("I2 准备：现场已保存", os.path.exists(STATE) and version_file() == V1)
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
        cleanup_all()


def after_reboot_phase() -> None:
    open(fw.DETAIL, "a").close()
    log("重建实验环境：运营商、局域网电脑、假外网")
    sh(f"{LAB}/isp-up.sh", 60)
    sh(f"{LAB}/lan-up.sh", 30)
    sh(f"{LAB}/fw-lab.sh up", 30)
    sh(f"{LAB}/lan-client.sh dhcp", 40)
    # 假运营商刚搭好，PPPoE 要过几秒才重新拨上：等它拿到地址再检查（最多 60 秒）
    up = wait(v6m.wan4, 60)
    log(f"PPPoE {'已拨上：' + up if up else '60 秒内没有拨上'}")
    try:
        section_i2()
        section_i6()
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
    cleanup_all()


def cleanup_all() -> None:
    log("──── 收尾")
    if os.path.exists(CTL):
        rc, out = run([CTL, "uninstall", "--yes", "--purge"])
        check("收尾：卸载正式版", rc == 0, out[-300:])
    sh("rm -f /usr/local/sbin/ferrite-ctl")
    restore_dev()
    check("收尾：开发用的 agent 正常", run([f"{fw.REPO}/target/debug/ferrite-agent", "ping"])[0] == 0)
    check("收尾：你的面板（8080）在运行", wait(lambda: health(8080).get("status") == "ok", 20) is not None)
    check("收尾：80 / 443 不再监听", not port_listening(80) and not port_listening(443))
    net_ok("收尾")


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
            open(fw.DETAIL, "a").close()
            cleanup_all()
        else:
            sys.exit("用法：deploy-e2e.py main | after-reboot | cleanup")
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
    fw.write_results({"main": "I1、I3～I5、I7、I8", "after-reboot": "I2、I6", "cleanup": "收尾"}.get(phase, phase))
    log("全部完成")
