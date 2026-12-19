#!/usr/bin/env python3
"""ferrite-cutover：把现有的 Debian 路由（ifupdown + 自己写的拨号 / DHCP / IPv6 / 防火墙 / DDNS 服务）一次性切到 Ferrite。

这是一次性的管理员工具（和安装器同类）：root 运行、你自己在路由器上执行。它不是 Ferrite agent 的白名单操作，
agent 的架构不变——Ferrite 各模块仍然通过面板接口走自己的“预检 → 应用 → 健康检查 → 确认”。

用法（`--profile` 是描述“旧东西有哪些”的 JSON，见 profile-example.json）：
  sudo ferrite-cutover.py precheck --profile P     只读预检，列出将要做的改动，什么都不改
  sudo ferrite-cutover.py run --profile P          备份 → 设自动退回 → 停旧的 → 应用 Ferrite → 自检
  sudo ferrite-cutover.py confirm                  用了没问题：取消自动退回
  sudo ferrite-cutover.py revert                   退回切换前的样子（恢复文件和服务开关，然后重启）
  sudo ferrite-cutover.py status                   看当前处在哪一步

安全设计：
- 改动前完整备份到 /root/ferrite-cutover/<时间>/，并记下每个碰过的文件和服务原来的状态（manifest.json）；
- run 一开始就用 systemd 定一个自动退回任务（默认 15 分钟），时限内不 confirm 就自动退回并重启；
- Ferrite 任何一个模块应用失败，立即退回；
- 退回只恢复切换动过的东西，最后重启，开机就是切换前的样子。
"""

from __future__ import annotations

import argparse
import getpass
import http.cookiejar
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

STATE_ROOT = os.environ.get("FERRITE_CUTOVER_DIR", "/root/ferrite-cutover")
STATE_FILE = os.path.join(STATE_ROOT, "state.json")
DEADMAN_UNIT = "ferrite-cutover-deadman"
DROPIN_NAME = "50-ferrite-cutover.conf"
WAIT_ONLINE = "/usr/lib/systemd/systemd-networkd-wait-online"
PENDING_FILE = "/var/lib/ferrite/agent-pending.json"

# Ferrite 接管网络后由 agent 管的服务（退回时停用；unit 文件保留，以后再切换时 agent 会照常使用）
FERRITE_UNITS = ["ferrite-pppoe.service", "ferrite-dnsmasq.service", "ferrite-radvd.service", "ferrite-firewall.service"]
# Ferrite 写的系统文件（退回时移到备份目录，networkd 和各服务就不再按它们配置）
FERRITE_FILES = [
    "/etc/systemd/network/05-ferrite-wan-ipv6.network",
    "/etc/systemd/network/10-ferrite-wan.network",
    "/etc/systemd/network/10-ferrite-wan.network.d",
    "/etc/systemd/network/20-ferrite-lan.netdev",
    "/etc/systemd/network/21-ferrite-lan-bridge.network",
    "/etc/systemd/network/21-ferrite-lan-bridge.network.d",
    "/etc/systemd/network/22-ferrite-lan-ports.network",
    "/etc/ppp/peers/ferrite-wan",
    "/etc/ferrite/firewall.nft",
    "/etc/ferrite/dnsmasq-lan.conf",
    "/etc/ferrite/dnsmasq-dns.conf",
    "/etc/ferrite/dns-fallback.conf",
    "/etc/ferrite/radvd.conf",
    "/etc/sysctl.d/90-ferrite-forward.conf",
    "/var/lib/ferrite/agent-ipv6-spec.json",
    "/var/lib/ferrite/agent-ipv6-run.json",
]
NETWORKD_UNITS = ["systemd-networkd.service", "systemd-networkd.socket", "systemd-networkd-wait-online.service"]
# 备份时整体打包留底的目录（只用来人工查看，退回不靠它）
SNAPSHOT_PATHS = ["/etc/network", "/etc/ppp", "/etc/dnsmasq.d", "/etc/dnsmasq.conf", "/etc/dhcpcd.conf", "/etc/nftables.conf",
                  "/etc/nftables.d", "/etc/systemd/system", "/etc/systemd/network", "/etc/sysctl.d", "/etc/ferrite"]


# ───────────── 小工具 ─────────────


def say(msg: str = "") -> None:
    print(msg, flush=True)


def sh(args: list[str], timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, f"找不到命令 {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, "超时"


def load_json(path: str):
    with open(path) as f:
        return json.load(f)


def write_json(path: str, data, mode: int = 0o600) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def unit_exists(unit: str) -> bool:
    rc, out = sh(["systemctl", "show", "-p", "LoadState", "--value", unit])
    return rc == 0 and out.strip() not in ("not-found", "")


def unit_state(unit: str) -> dict:
    active = sh(["systemctl", "is-active", unit])[1].strip() or "unknown"
    enabled = sh(["systemctl", "is-enabled", unit])[1].strip() or "unknown"
    return {"active": active, "enabled": enabled}


# ───────────── 纯函数（有单元测试） ─────────────


def nft_removal_script(tables: list[list[str]], chains: list[list[str]], existing_tables: set[str], existing_chains: set[str]) -> str:
    """生成删除旧规则的 nft 脚本（一个事务）。只删存在的；链要先 flush 再 delete（非空的链不能直接删）。
    `existing_tables` 形如 {"inet filter"}，`existing_chains` 形如 {"ip nat prerouting"}。"""
    lines = []
    for fam, table, chain in chains:
        if f"{fam} {table} {chain}" in existing_chains and f"{fam} {table}" not in {" ".join(t) for t in tables}:
            lines += [f"flush chain {fam} {table} {chain}", f"delete chain {fam} {table} {chain}"]
    for fam, table in tables:
        if f"{fam} {table}" in existing_tables:
            lines.append(f"delete table {fam} {table}")
    return "".join(l + "\n" for l in lines)


def parse_nft_ruleset(text: str) -> tuple[set[str], set[str]]:
    """从 `nft list ruleset` 里取出 (表集合, 链集合)。"""
    tables, chains, cur = set(), set(), None
    for line in text.splitlines():
        m = re.match(r"^table (\S+) (\S+) \{", line)
        if m:
            cur = f"{m.group(1)} {m.group(2)}"
            tables.add(cur)
            continue
        m = re.match(r"^\s+chain (\S+) \{", line)
        if m and cur:
            chains.add(f"{cur} {m.group(1)}")
    return tables, chains


def old_container_dns(ruleset: str, keep_tables: set[str] | None = None) -> list[str]:
    """旧规则里放行“容器网口访问本机 53”的行（如 `iifname { "docker0", "br-*" } udp dport 53 accept`）。
    只看 inet ferrite 以外的表；有这样的行，说明容器在用路由器的 DNS，切换后 Ferrite 也得放行。"""
    out, table = [], ""
    for line in ruleset.splitlines():
        m = re.match(r"^table (\S+ \S+) \{", line)
        if m:
            table = m.group(1)
            continue
        l = line.strip()
        if table != "inet ferrite" and "dport 53" in l and l.endswith("accept") and any(n != "br-lan" for n in re.findall(r'"(docker0|br-[^"]*|veth[^"]*)"', l)):
            out.append(l)
    return out


def after_online_dropin() -> str:
    return ("# 由 ferrite-cutover 添加：networkd 异步配置地址，等网络就绪（br-lan 有地址）再启动，否则开机时可能绑不上地址\n"
            "[Unit]\nWants=network-online.target\nAfter=network-online.target\n")


def wait_online_dropin(ifaces: list[str]) -> str:
    # :routable = 要等到有可路由的地址（只到 degraded 时 IPv4 地址可能还没配上，AdGuard、Samba 就会绑不上）
    args = " ".join(f"--interface={i}:routable" for i in ifaces)
    return ("# 由 ferrite-cutover 添加：开机只等这些网口就绪（不等全部，否则 PPPoE 底层网卡等会让开机卡 2 分钟）\n"
            f"[Service]\nExecStart=\nExecStart={WAIT_ONLINE} {args} --timeout=60\n")


def interfaces_lo_only(old: str, keep: list[str] | tuple = ()) -> str:
    """把 /etc/network/interfaces 改成只剩回环口；保留 source 行和 keep 里网口的整段配置
    （keep 用于还有别的网口归 ifupdown 管的机器，比如虚拟机的管理网卡）"""
    head, kept, cur = [], [], False
    for l in old.splitlines():
        m = re.match(r"^\s*(auto|allow-\S+|iface|mapping|source(?:-directory)?)\s+(.+)$", l)
        if not m:
            if cur and l.strip() and l[:1].isspace():
                kept.append(l)
            continue
        kind, rest = m.group(1), m.group(2).split()
        cur = False
        if kind.startswith("source"):
            head.append(l.strip())
        elif kind in ("iface", "mapping"):
            if rest[0] in keep:
                kept.append(l)
                cur = True
        else:
            names = [n for n in rest if n in keep]
            if names:
                kept.append(f"{kind} {' '.join(names)}")
    return ("# 由 ferrite-cutover 改写：网口已交给 systemd-networkd（Ferrite）管理，原文件在切换备份目录里\n"
            + "".join(l + "\n" for l in head)
            + "\nauto lo\niface lo inet loopback\n"
            + ("\n" + "".join(l + "\n" for l in kept) if kept else ""))


def iface_stanzas(text: str) -> list[str]:
    """找出 ifupdown 配置里除 lo 以外的网口段（auto / allow-* / iface）"""
    out = []
    for l in text.splitlines():
        m = re.match(r"^\s*(auto|allow-\S+|iface)\s+(.+)$", l)
        if m:
            names = m.group(2).split()[:1] if m.group(1) == "iface" else m.group(2).split()
            out += [n for n in names if n != "lo" and n not in out]
    return out


REWRITERS = {"lo-only": interfaces_lo_only}


def validate_profile(p: dict) -> list[str]:
    """profile 的结构检查：只接受认识的键，路径必须是绝对路径，unit 名字要像 unit。"""
    known = {"panel", "username", "stop_units", "disable_units", "mask_units", "ifdown", "move_files", "rewrite_files",
             "nft_remove_tables", "nft_remove_chains", "wait_online_interfaces", "after_network_online", "restart_after",
             "modules", "ddns", "checks", "comment", "ifupdown_keep"}
    errs = [f"不认识的键 {k}" for k in p if k not in known]
    unit_re = re.compile(r"^[A-Za-z0-9@._:-]+\.(service|timer|socket|path|target)$")
    for k in ("stop_units", "disable_units", "mask_units", "after_network_online", "restart_after"):
        errs += [f"{k}：{u} 不是合法的 unit 名" for u in p.get(k, []) if not unit_re.match(u)]
    for f in p.get("move_files", []) + list(p.get("rewrite_files", {})):
        if not f.startswith("/") or ".." in f.split("/"):
            errs.append(f"路径必须是绝对路径：{f}")
    errs += [f"rewrite_files：{f} 的改写方式 {m} 不认识" for f, m in p.get("rewrite_files", {}).items() if m not in REWRITERS]
    if not set(p.get("modules", [])) <= {"wan", "lan", "firewall", "ipv6"}:
        errs.append("modules 只能是 wan / lan / firewall / ipv6")
    order = [m for m in ["wan", "lan", "firewall", "ipv6"] if m in p.get("modules", [])]
    if p.get("modules", []) != order:
        errs.append("modules 的顺序必须是 wan → lan → firewall → ipv6")
    for t in p.get("nft_remove_tables", []):
        if len(t) != 2 or t == ["inet", "ferrite"]:
            errs.append(f"nft_remove_tables 项不合法：{t}")
    for c in p.get("nft_remove_chains", []):
        if len(c) != 3 or c[0:2] == ["inet", "ferrite"]:
            errs.append(f"nft_remove_chains 项不合法：{c}")
    return errs


# ───────────── 面板接口 ─────────────


class Panel:
    """通过面板接口操作 Ferrite。面板开了 HTTPS 后 HTTP 会跳转：改用 https://127.0.0.1:<端口>（本机回环，不校验证书）。"""

    def __init__(self, base: str, jar_path: str | None = None) -> None:
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.LWPCookieJar(jar_path) if jar_path else http.cookiejar.LWPCookieJar()
        if jar_path and os.path.exists(jar_path):
            self.jar.load(ignore_discard=True)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar),
                                                  urllib.request.HTTPSHandler(context=ctx), NoRedirect)

    def call(self, method: str, path: str, body=None, timeout: int = 180) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("content-type", "application/json")
        try:
            with self.opener.open(req, timeout=timeout) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 307, 308) and e.headers.get("location"):
                u = urllib.parse.urlparse(e.headers["location"])
                if u.scheme == "https":
                    self.base = f"https://127.0.0.1:{u.port or 443}"
                    return self.call(method, path, body, timeout)
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}

    def login(self, username: str, password: str) -> None:
        s, b = self.call("POST", "/api/auth/login", {"username": username, "password": password})
        if s != 200:
            raise RuntimeError(f"面板登录失败（{s}）：{b.get('message', '')}")
        me = self.call("GET", "/api/auth/me")[1]
        if me.get("must_change_password"):
            raise RuntimeError("面板还在用初始密码，请先在面板里改密码")

    def save_jar(self, path: str) -> None:
        self.jar.filename = path
        self.jar.save(ignore_discard=True)
        os.chmod(path, 0o600)

    def status(self, module: str) -> dict:
        return self.call("GET", f"/api/{module}/status")[1]

    def apply_confirm(self, module: str) -> tuple[bool, str]:
        _, c = self.call("GET", f"/api/{module}/config")
        s, b = self.call("POST", f"/api/{module}/apply", {"acknowledge_risk": True, "revision": c.get("revision")})
        checks = b.get("checks") or []
        failed = [f"{x.get('name')}：{x.get('detail')}" for x in checks if x.get("outcome") == "fail"]
        if b.get("result") != "applied":
            return False, f"{s} {b.get('message') or b.get('stage') or ''} {'；'.join(failed)}".strip()
        s2, _ = self.call("POST", f"/api/{module}/confirm", {"change_id": b["change_id"]})
        if s2 != 200:
            return False, f"确认失败（{s2}）"
        return True, f"{len(checks)} 项检查通过"

    def rollback_pending(self) -> list[str]:
        done = []
        for m in ("ipv6", "firewall", "lan", "wan", "dns"):
            pend = (self.status(m) or {}).get("pending")
            if pend:
                self.call("POST", f"/api/{m}/rollback-now", {"change_id": pend.get("change_id")})
                done.append(m)
        return done

    def set_ddns(self, enabled: bool, names: list[str] | None = None) -> list[str]:
        """把 DDNS 条目启用 / 停用（密钥留空 = 沿用已保存的），返回改动了的条目名"""
        c = (self.call("GET", "/api/ddns/config")[1] or {}).get("config")
        if not c:
            return []
        changed = []
        for e in c.get("entries", []):
            if (names is None or e.get("name") in names) and e.get("enabled") != enabled:
                e["enabled"] = enabled
                changed.append(e.get("name"))
        if changed:
            s, b = self.call("POST", "/api/ddns/save", c)
            if s != 200:
                raise RuntimeError(f"DDNS 保存失败（{s}）：{b.get('message', '')}")
        return changed


def read_password(args) -> str:
    if args.password_file:
        with open(args.password_file) as f:
            return f.read().strip()
    return getpass.getpass("Ferrite 面板密码（只在本机使用，不保存）：")


# ───────────── 预检 ─────────────


def precheck(profile: dict, panel: Panel | None) -> tuple[bool, list[str], list[str]]:
    """返回 (是否通过, 问题列表, 将要做的改动列表)。只读。"""
    problems, plan = [], []
    problems += validate_profile(profile)
    if os.geteuid() != 0:
        problems.append("请用 root 运行")
    for tool in ("nft", "ip", "ss", "systemctl", "networkctl", "ifdown"):
        if not shutil.which(tool):
            problems.append(f"缺少命令 {tool}")
    if sh(["systemctl", "is-active", "--quiet", "NetworkManager"])[0] == 0:
        problems.append("NetworkManager 在运行，Ferrite 不和它抢网卡")
    st = read_state()
    if st and st.get("stage") in ("running", "waiting-confirm"):
        problems.append(f"上一次切换还没结束（{st.get('stage')}，备份 {st.get('backup')}），请先 confirm 或 revert")
    if os.path.isdir("/etc/network/interfaces.d"):
        for n in sorted(os.listdir("/etc/network/interfaces.d")):
            f = os.path.join("/etc/network/interfaces.d", n)
            try:
                left = iface_stanzas(open(f).read())
            except OSError:
                continue
            left = [i for i in left if i not in profile.get("ifupdown_keep", [])]
            if left and f not in profile.get("move_files", []):
                problems.append(f"{f} 里还配置了网口 {'、'.join(left)}：请把它加进 profile 的 move_files，否则 ifupdown 还会去动这些网口")
    if not os.path.exists(WAIT_ONLINE):
        problems.append(f"找不到 {WAIT_ONLINE}")

    if panel is not None:
        for m in profile.get("modules", []):
            s = panel.status(m)
            if not s.get("agent_available", False):
                problems.append(f"{m}：agent 不在线")
            if not s.get("has_saved"):
                problems.append(f"{m}：面板里还没有保存配置")
            if s.get("pending"):
                problems.append(f"{m}：有待确认的变更")
        d = (panel.call("GET", "/api/dns/config")[1] or {}).get("config")
        if d and d.get("enabled"):
            problems.append("面板里 DNS 模块是开启的：会占 53 端口，和 AdGuard Home 冲突，请先关闭（保存）")
        fwc = (panel.call("GET", "/api/firewall/config")[1] or {}).get("config") or {}
        olddns = old_container_dns(sh(["nft", "list", "ruleset"])[1])
        if olddns and not (fwc.get("forward_ifaces_dns") and fwc.get("forward_ifaces")):
            problems.append("旧防火墙放行了容器网口访问路由器的 DNS（" + "；".join(olddns[:2]) + "），"
                            "但 Ferrite 防火墙没勾“这些网口里的设备可以使用路由器的 DNS”：切换后容器会解析不了域名，请先勾上并保存")
        if profile.get("ddns"):
            c = (panel.call("GET", "/api/ddns/config")[1] or {}).get("config") or {}
            if not c.get("entries"):
                problems.append("DDNS：面板里还没有保存 DDNS 条目")
            elif any(e.get("enabled") for e in c["entries"]):
                problems.append("DDNS：面板里的条目已经启用了，切换前应保持停用（切换时由本工具启用，避免和旧的 DDNS 抢着更新）")

    for u in profile.get("stop_units", []):
        if unit_exists(u):
            s = unit_state(u)
            plan.append(f"停止并停用 {u}（现在 {s['active']} / {s['enabled']}）")
        else:
            plan.append(f"跳过 {u}（不存在）")
    for u in profile.get("disable_units", []):
        if unit_exists(u):
            plan.append(f"只停用、不停止 {u}（停止它会拆掉现有网卡配置）")
    for u in profile.get("mask_units", []):
        if unit_exists(u):
            plan.append(f"停用并锁死 {u}（不停止：nftables.service 停止时会清空全部规则）")
    for i in profile.get("ifdown", []):
        plan.append(f"ifdown --force {i}（释放 DHCP 地址）")
    rc, ruleset = sh(["nft", "list", "ruleset"])
    tables, chains = parse_nft_ruleset(ruleset)
    script = nft_removal_script(profile.get("nft_remove_tables", []), profile.get("nft_remove_chains", []), tables, chains)
    plan += [f"nft：{l}" for l in script.splitlines()] or ["nft：没有要删的旧规则"]
    for fam, table, chain in profile.get("nft_remove_chains", []):
        upper = [c for c in chains if c.startswith(f"{fam} {table} ") and c.split()[-1] != chain and c.split()[-1].lower() == chain.lower()]
        if upper:
            plan.append(f"（{fam} {table} 里同名大写链 {', '.join(upper)} 属于 Docker / iptables-nft，保留）")
    for f in profile.get("move_files", []):
        plan.append(f"移到备份目录：{f}" if os.path.exists(f) else f"跳过（不存在）：{f}")
    for f, how in profile.get("rewrite_files", {}).items():
        try:
            gone = [i for i in iface_stanzas(open(f).read()) if i not in profile.get("ifupdown_keep", [])]
        except OSError:
            gone = []
        plan.append(f"改写：{f}（{how}，去掉网口 {'、'.join(gone) or '无'}）")
    plan.append("启用 systemd-networkd；wait-online 只等 " + "、".join(profile.get("wait_online_interfaces", [])))
    plan.append("按顺序应用 Ferrite：" + " → ".join(profile.get("modules", [])) + (" → 启用 DDNS" if profile.get("ddns") else ""))
    for u in profile.get("after_network_online", []):
        plan.append(f"给 {u} 加“等网络就绪再启动”")
    if profile.get("restart_after"):
        plan.append("重启：" + "、".join(profile["restart_after"]))
    fwd = []
    for d in ("/etc/sysctl.d", "/usr/lib/sysctl.d", "/run/sysctl.d"):
        if os.path.isdir(d):
            for n in sorted(os.listdir(d)):
                try:
                    if "forwarding" in open(os.path.join(d, n)).read() or "ip_forward" in open(os.path.join(d, n)).read():
                        fwd.append(os.path.join(d, n))
                except OSError:
                    pass
    if fwd:
        plan.append("（提示）这些 sysctl 文件也设置了转发，保留不动：" + "、".join(fwd))
    return not problems, problems, plan


# ───────────── 状态与备份 ─────────────


def read_state() -> dict | None:
    try:
        return load_json(STATE_FILE)
    except (OSError, ValueError):
        return None


def save_state(st: dict) -> None:
    os.makedirs(STATE_ROOT, mode=0o700, exist_ok=True)
    write_json(STATE_FILE, st)


def backup(profile: dict, bdir: str) -> dict:
    """备份并记下“碰过的东西原来的样子”（manifest），退回只按 manifest 恢复。"""
    os.makedirs(os.path.join(bdir, "files"), mode=0o700, exist_ok=True)
    with tarfile.open(os.path.join(bdir, "snapshot.tar.gz"), "w:gz") as t:
        for p in SNAPSHOT_PATHS:
            if os.path.exists(p):
                t.add(p)
    for name, args in (("nft-ruleset.txt", ["nft", "list", "ruleset"]), ("ip-addr.txt", ["ip", "addr"]),
                       ("ip-route.txt", ["ip", "route", "show", "table", "all"]), ("ip6-route.txt", ["ip", "-6", "route", "show", "table", "all"])):
        with open(os.path.join(bdir, name), "w") as f:
            f.write(sh(args)[1])
    units = {}
    for u in profile.get("stop_units", []) + profile.get("disable_units", []) + profile.get("mask_units", []) + NETWORKD_UNITS + FERRITE_UNITS:
        if unit_exists(u):
            units[u] = unit_state(u)
    files = {}
    for f in profile.get("move_files", []) + list(profile.get("rewrite_files", {})):
        files[f] = save_copy(f, bdir)
    manifest = {"units": units, "files": files, "created": [], "ferrite_moved": []}
    write_json(os.path.join(bdir, "manifest.json"), manifest)
    return manifest


def save_copy(path: str, bdir: str) -> str | None:
    """把 path 复制进备份目录，返回备份里的路径；不存在返回 None"""
    if not os.path.lexists(path):
        return None
    dst = os.path.join(bdir, "files", path.lstrip("/"))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.copytree(path, dst, symlinks=True, dirs_exist_ok=True)
    else:
        shutil.copy2(path, dst, follow_symlinks=False)
    return dst


def remove_path(path: str) -> None:
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.remove(path)


def restore_copy(path: str, saved: str | None) -> None:
    remove_path(path)
    if saved is None:
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.isdir(saved) and not os.path.islink(saved):
        shutil.copytree(saved, path, symlinks=True)
    else:
        shutil.copy2(saved, path, follow_symlinks=False)


def write_file(path: str, text: str, mode: int = 0o644) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".ferrite-cutover.tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


# ───────────── 切换 ─────────────


def arm_deadman(bdir: str, minutes: int) -> None:
    """自动退回：把本工具和 profile 复制进备份目录，从那里运行（不依赖你把脚本放在哪）"""
    me = os.path.join(bdir, "ferrite-cutover.py")
    shutil.copy2(os.path.abspath(__file__), me)
    sh(["systemctl", "stop", f"{DEADMAN_UNIT}.timer"])
    sh(["systemctl", "reset-failed", f"{DEADMAN_UNIT}.service", f"{DEADMAN_UNIT}.timer"])
    rc, out = sh(["systemd-run", f"--unit={DEADMAN_UNIT}", f"--on-active={minutes}min", "--timer-property=AccuracySec=1s",
                  f"--setenv=FERRITE_CUTOVER_DIR={STATE_ROOT}", "/usr/bin/python3", me, "revert", "--auto"])
    if rc != 0:
        raise RuntimeError(f"设置自动退回失败：{out}")


def stop_old(profile: dict, manifest: dict, bdir: str, log) -> None:
    for u in profile.get("stop_units", []):
        if u in manifest["units"]:
            rc, out = sh(["systemctl", "disable", "--now", u], 90)
            log(f"停止并停用 {u}" + ("" if rc == 0 else f"（{out}）"))
    for i in profile.get("ifdown", []):
        rc, out = sh(["ifdown", "--force", i], 60)
        log(f"ifdown {i}" + ("" if rc == 0 else f"（{out[-200:]}）"))
    rc, ruleset = sh(["nft", "list", "ruleset"])
    tables, chains = parse_nft_ruleset(ruleset)
    script = nft_removal_script(profile.get("nft_remove_tables", []), profile.get("nft_remove_chains", []), tables, chains)
    if script:
        path = os.path.join(bdir, "nft-remove.nft")
        write_file(path, script, 0o600)
        rc, out = sh(["nft", "-f", path])
        if rc != 0:
            raise RuntimeError(f"删除旧规则失败：{out}")
        log("删除旧防火墙规则：" + "；".join(script.splitlines()))
    for f in profile.get("move_files", []):
        if manifest["files"].get(f):
            remove_path(f)
            log(f"移走 {f}")
    for f, how in profile.get("rewrite_files", {}).items():
        old = open(f).read() if os.path.exists(f) else ""
        write_file(f, REWRITERS[how](old, profile.get("ifupdown_keep", [])))
        log(f"改写 {f}（{how}）")
    for u in profile.get("disable_units", []):
        if u in manifest["units"]:
            sh(["systemctl", "disable", u])
            log(f"停用（不停止）{u}")
    for u in profile.get("mask_units", []):
        if u in manifest["units"]:
            sh(["systemctl", "disable", u])
            sh(["systemctl", "mask", u])
            log(f"停用并锁死（不停止）{u}")


def add_dropins(profile: dict, manifest: dict, bdir: str, log) -> None:
    created = manifest["created"]
    ifaces = profile.get("wait_online_interfaces", [])
    if ifaces:
        p = f"/etc/systemd/system/systemd-networkd-wait-online.service.d/{DROPIN_NAME}"
        write_file(p, wait_online_dropin(ifaces))
        created.append(p)
    for u in profile.get("after_network_online", []):
        if unit_exists(u):
            p = f"/etc/systemd/system/{u}.d/{DROPIN_NAME}"
            write_file(p, after_online_dropin())
            created.append(p)
    write_json(os.path.join(bdir, "manifest.json"), manifest)
    sh(["systemctl", "daemon-reload"])
    log("已添加 drop-in：" + "、".join(created))


def fill(text: str, values: dict) -> str:
    """把检查项里的 {lan} / {lan_cidr} 换成面板里 LAN 的地址（仓库里的 profile 不写真实地址）"""
    for k, v in values.items():
        text = text.replace("{" + k + "}", v)
    return text


def fill_checks(checks: dict, values: dict) -> dict:
    return json.loads(fill(json.dumps(checks, ensure_ascii=False), values))


def lan_values(panel: Panel) -> dict:
    cidr = ((panel.call("GET", "/api/lan/config")[1] or {}).get("config") or {}).get("address", "")
    return {"lan_cidr": cidr, "lan": cidr.split("/")[0]} if cidr else {}


def self_check(profile: dict, values: dict | None = None) -> list[tuple[bool, str, str]]:
    """切换后的自检：返回 [(通过, 项目, 说明)]"""
    c = fill_checks(profile.get("checks", {}), values or {})
    out = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        out.append((ok, name, detail))

    addr = sh(["ip", "-4", "-o", "addr", "show", "dev", "pppoe-wan"])[1]
    add("inet " in addr, "PPPoE 拨通（pppoe-wan 有 IPv4 地址）", addr[:120])
    route = sh(["ip", "-4", "route", "show", "default"])[1]
    add("pppoe-wan" in route, "默认路由走 pppoe-wan", route.replace("\n", " / ")[:200])
    for t in c.get("ping", []):
        add(sh(["ping", "-c", "2", "-W", "2", t])[0] == 0, f"路由器能 ping 通 {t}")
    for dev, want in c.get("addrs", {}).items():
        have = sh(["ip", "-o", "addr", "show", "dev", dev])[1]
        for a in want:
            add(f" {a} " in have + " ", f"{dev} 有地址 {a}")
    listen = sh(["ss", "-Hlntu"])[1]
    for l in c.get("listen", []):
        add(any(w == l for line in listen.splitlines() for w in line.split()), f"有服务在监听 {l}")
    for u in ["systemd-networkd.service", "ferrite-pppoe.service", "ferrite-dnsmasq.service"] + c.get("active", []):
        add(sh(["systemctl", "is-active", "--quiet", u])[0] == 0, f"{u} 在运行")
    # ferrite-firewall 是开机加载规则用的一次性服务：应用时 agent 直接加载规则，不启动它，所以看“开机启用”
    add(sh(["systemctl", "is-enabled", "ferrite-firewall.service"])[1].strip() == "enabled", "ferrite-firewall.service 开机启用")
    if "ipv6" in profile.get("modules", []):
        add(sh(["systemctl", "is-active", "--quiet", "ferrite-radvd.service"])[0] == 0, "ferrite-radvd.service 在运行")
    for u in profile.get("stop_units", []):
        if unit_exists(u):
            add(sh(["systemctl", "is-active", "--quiet", u])[0] != 0, f"旧服务 {u} 已停")
    for link in c.get("links", []):
        add(sh(["ip", "link", "show", link])[0] == 0, f"网卡 {link} 存在")
    rc, ruleset = sh(["nft", "list", "ruleset"])
    tables, chains = parse_nft_ruleset(ruleset)
    add("inet ferrite" in tables, "Ferrite 的防火墙表 inet ferrite 已加载")
    for fam, table in profile.get("nft_remove_tables", []):
        add(f"{fam} {table}" not in tables, f"旧规则表 {fam} {table} 已删除")
    for fam, table, chain in profile.get("nft_remove_chains", []):
        add(f"{fam} {table} {chain}" not in chains, f"旧规则链 {fam} {table} {chain} 已删除")
    for fam, table in c.get("nft_keep", []):
        add(f"{fam} {table}" in tables, f"别的程序的规则表 {fam} {table} 还在")
    return out


def run(args, profile: dict) -> int:
    panel = Panel(args.panel or profile.get("panel", "http://127.0.0.1:8080"))
    panel.login(profile.get("username", "admin"), read_password(args))
    ok, problems, plan = precheck(profile, panel)
    say("将要做的改动：")
    for p in plan:
        say(f"  - {p}")
    if not ok:
        say("\n预检没有通过，什么都没改：")
        for p in problems:
            say(f"  ✗ {p}")
        return 2
    if not args.yes:
        say(f"\n开始后 WAN 会断 1～2 分钟；{args.deadman_min} 分钟内不执行 confirm 会自动退回并重启。")
        if input("确认开始请输入 YES：").strip() != "YES":
            say("已取消，什么都没改")
            return 1

    os.makedirs(STATE_ROOT, mode=0o700, exist_ok=True)
    os.chmod(STATE_ROOT, 0o700)
    bdir = os.path.join(STATE_ROOT, time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(bdir, mode=0o700)
    logf = open(os.path.join(bdir, "run.log"), "a")

    def log(msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        say(line)
        logf.write(line + "\n")
        logf.flush()

    st = {"stage": "running", "backup": bdir, "started": int(time.time()), "profile": profile, "ddns_enabled": []}
    save_state(st)
    manifest = backup(profile, bdir)
    log(f"已备份到 {bdir}")
    panel.save_jar(os.path.join(bdir, "session.cookies"))  # 自动退回时用来回滚待确认的变更、停用 DDNS
    st["panel"] = panel.base
    save_state(st)
    arm_deadman(bdir, args.deadman_min)
    log(f"已设自动退回：{args.deadman_min} 分钟后（ferrite-cutover.py confirm 取消）")

    try:
        stop_old(profile, manifest, bdir, log)
        sh(["systemctl", "enable", "--now", "systemd-networkd.service"], 60)
        log("已启用 systemd-networkd")
        add_dropins(profile, manifest, bdir, log)
        for m in profile.get("modules", []):
            t0 = time.time()
            ok, detail = panel.apply_confirm(m)
            log(f"应用 {m}：{'成功' if ok else '失败'}（{time.time() - t0:.0f} 秒）{detail}")
            if not ok:
                raise RuntimeError(f"{m} 应用失败：{detail}")
        if profile.get("ddns"):
            st["ddns_enabled"] = panel.set_ddns(True)
            save_state(st)
            log("已启用 Ferrite 的 DDNS：" + ("、".join(st["ddns_enabled"]) or "（没有需要启用的）"))
        for u in profile.get("restart_after", []):
            if unit_exists(u):
                rc, out = sh(["systemctl", "restart", u], 90)
                log(f"重启 {u}" + ("" if rc == 0 else f"（失败：{out[-200:]}）"))
    except Exception as e:  # noqa: BLE001 — 任何一步出错都要退回
        log(f"出错，立即退回：{e}")
        st["stage"] = "failed"
        st["error"] = str(e)
        save_state(st)
        return revert_now(st, panel, reboot=not args.no_reboot, log=log)

    time.sleep(3)
    results = self_check(profile, lan_values(panel))
    bad = [r for r in results if not r[0]]
    log(f"自检：{len(results)} 项，通过 {len(results) - len(bad)}，失败 {len(bad)}")
    for ok, name, detail in results:
        log(f"  {'✓' if ok else '✗'} {name}" + (f"  {detail}" if detail and not ok else ""))
    write_json(os.path.join(bdir, "selfcheck.json"), [{"ok": a, "name": b, "detail": c} for a, b, c in results])
    st["stage"] = "waiting-confirm"
    st["selfcheck_failed"] = len(bad)
    save_state(st)
    say("")
    say("切换完成。请在局域网里实际用一下（上网、光猫页、Tailscale 回家、文件共享），没问题就执行：")
    say(f"  sudo {os.path.abspath(__file__)} confirm")
    say(f"有问题就执行 revert；{args.deadman_min} 分钟内不 confirm 会自动退回并重启。")
    return 0 if not bad else 3


def confirm(_args) -> int:
    st = read_state()
    if not st or st.get("stage") != "waiting-confirm":
        say(f"没有等待确认的切换（状态：{(st or {}).get('stage')}）")
        return 1
    sh(["systemctl", "stop", f"{DEADMAN_UNIT}.timer"])
    st["stage"] = "confirmed"
    st["confirmed"] = int(time.time())
    save_state(st)
    say(f"已确认，自动退回已取消。备份保留在 {st['backup']}，以后仍可 revert。")
    return 0


# ───────────── 退回 ─────────────


def revert_now(st: dict, panel: Panel | None, reboot: bool, log) -> int:
    bdir = st["backup"]
    manifest = load_json(os.path.join(bdir, "manifest.json"))
    sh(["systemctl", "stop", f"{DEADMAN_UNIT}.timer"])
    if panel is not None:
        try:
            rolled = panel.rollback_pending()
            if rolled:
                log("已回滚面板里待确认的变更：" + "、".join(rolled))
            if st.get("ddns_enabled"):
                panel.set_ddns(False, st["ddns_enabled"])
                log("已停用 Ferrite 的 DDNS：" + "、".join(st["ddns_enabled"]))
        except Exception as e:  # noqa: BLE001 — 面板不可用也要继续退回系统
            log(f"（面板操作失败，继续退回：{e}）")
    for _ in range(90):  # agent 的 30 秒回滚还没做完就等它
        if not os.path.exists(PENDING_FILE):
            break
        time.sleep(1)
    for u in FERRITE_UNITS:
        if unit_exists(u):
            sh(["systemctl", "disable", "--now", u] if u != "ferrite-firewall.service" else ["systemctl", "disable", u], 90)
    sh(["nft", "delete", "table", "inet", "ferrite"])
    moved_dir = os.path.join(bdir, "ferrite-moved")
    for f in FERRITE_FILES:
        if os.path.lexists(f):
            dst = os.path.join(moved_dir, f.lstrip("/"))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            remove_path(dst)
            shutil.move(f, dst)
            manifest["ferrite_moved"].append(f)
    log("已停用 Ferrite 接管网络的服务，并把它写的网络配置移到 " + moved_dir)
    for p in manifest.get("created", []):
        remove_path(p)
        d = os.path.dirname(p)
        if os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)
    for f, saved in manifest["files"].items():
        restore_copy(f, saved)
    log("已恢复备份的文件：" + "、".join(manifest["files"]))
    sh(["systemctl", "daemon-reload"])
    for u, s in manifest["units"].items():
        if u in FERRITE_UNITS:
            continue
        if s["enabled"] == "masked":
            sh(["systemctl", "mask", u])
            continue
        sh(["systemctl", "unmask", u])
        if s["enabled"] in ("enabled", "enabled-runtime"):
            sh(["systemctl", "enable", u])
        elif s["enabled"] == "disabled":
            sh(["systemctl", "disable", u])
    log("已恢复各服务原来的开机状态")
    write_json(os.path.join(bdir, "manifest.json"), manifest)
    st["stage"] = "reverted"
    st["reverted"] = int(time.time())
    save_state(st)
    if reboot:
        log("重启，开机后就是切换前的样子")
        sh(["sync"])
        sh(["systemctl", "reboot"])
    return 0 if st.get("error") is None else 4


def revert(args) -> int:
    st = read_state()
    if not st or st.get("stage") not in ("running", "waiting-confirm", "confirmed", "failed"):
        say(f"没有可以退回的切换（状态：{(st or {}).get('stage')}）")
        return 1
    bdir = st["backup"]
    logf = open(os.path.join(bdir, "run.log"), "a")

    def log(msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {'（自动）' if args.auto else ''}{msg}"
        say(line)
        logf.write(line + "\n")
        logf.flush()

    panel = None
    jar = os.path.join(bdir, "session.cookies")
    if st.get("panel") and os.path.exists(jar):
        panel = Panel(st["panel"], jar)
        # 登录记录 12 小时后过期：手动退回时请你再输一次面板密码（自动退回不会超过时限，用不到）
        try:
            if panel.call("GET", "/api/auth/me", timeout=10)[0] != 200 and not args.auto and sys.stdin.isatty():
                panel.login(st.get("profile", {}).get("username", "admin"), getpass.getpass("面板登录已过期，请输入面板密码（用于停用 DDNS，直接回车跳过）："))
        except Exception as e:  # noqa: BLE001 — 面板不可用也要继续退回系统
            say(f"（面板登录失败，继续退回：{e}）")
    log("开始退回")
    return revert_now(st, panel, reboot=not args.no_reboot, log=log)


def status(_args) -> int:
    st = read_state()
    if not st:
        say("还没有做过切换")
        return 0
    say(json.dumps({k: v for k, v in st.items() if k != "profile"}, ensure_ascii=False, indent=2))
    say(sh(["systemctl", "list-timers", f"{DEADMAN_UNIT}.timer", "--no-pager"])[1])
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="把现有 Debian 路由切换到 Ferrite（一次性工具）")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("precheck", "run"):
        p = sub.add_parser(name)
        p.add_argument("--profile", required=True)
        p.add_argument("--panel", help="面板地址，默认取 profile 里的 panel")
        p.add_argument("--password-file", help="从文件读面板密码（演练用）；不给就交互输入")
        if name == "run":
            p.add_argument("--deadman-min", type=int, default=15)
            p.add_argument("--yes", action="store_true", help="不再问 YES（演练用）")
            p.add_argument("--no-reboot", action="store_true", help="失败退回后不重启（只用于调试）")
    sub.add_parser("confirm")
    r = sub.add_parser("revert")
    r.add_argument("--auto", action="store_true", help="由自动退回任务调用")
    r.add_argument("--no-reboot", action="store_true", help="退回后不重启（只用于调试）")
    sub.add_parser("status")
    args = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("请用 root 运行")
    if args.cmd in ("precheck", "run"):
        profile = load_json(args.profile)
        errs = validate_profile(profile)
        if errs:
            sys.exit("profile 不合法：\n" + "\n".join(errs))
        if args.cmd == "precheck":
            panel = Panel(args.panel or profile.get("panel", "http://127.0.0.1:8080"))
            panel.login(profile.get("username", "admin"), read_password(args))
            ok, problems, plan = precheck(profile, panel)
            say("将要做的改动（现在什么都没改）：")
            for p in plan:
                say(f"  - {p}")
            for p in problems:
                say(f"  ✗ {p}")
            say("预检通过" if ok else "预检没有通过")
            return 0 if ok else 2
        return run(args, profile)
    return {"confirm": confirm, "revert": revert, "status": status}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
