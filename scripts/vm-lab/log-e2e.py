#!/usr/bin/env python3
"""日志虚拟机实测 L1～L8 的自动化脚本（只在实验虚拟机里以 root 运行）。

做法同 DNS 实测：另起一个测试专用面板（127.0.0.1:8081，一次性账号），这次用 systemd-run 把
agent 和测试面板跑成临时服务 ferrite-agent / ferrite-panel，这样“Ferrite agent / 面板”两个日志来源才有内容。
你的面板（8080）不受影响。会动网络的只有：DNS / 日志上限的应用与回滚（重启 dnsmasq / journald），
以及 L2 故意用错误的 PPPoE 密码应用 WAN（拨号失败 → 自动回滚 → 用原密码重拨）。

用法：
  sudo python3 log-e2e.py main           # L1～L7
  sudo python3 log-e2e.py after-reboot   # L8：虚拟机重启后运行
结果摘要写到 /home/lab/log-e2e-result.txt，详细过程写到 /home/lab/log-e2e.log。
"""

import hashlib
import importlib.util
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("fw_e2e", os.path.join(HERE, "fw-e2e.py"))
fw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fw)
_spec2 = importlib.util.spec_from_file_location("dns_e2e", os.path.join(HERE, "dns-e2e.py"))
dnsx = importlib.util.module_from_spec(_spec2)
_spec2.loader.exec_module(dnsx)
# 复用防火墙脚本的面板客户端和结果记录，只把输出文件换成日志的
fw.DETAIL = f"{fw.HOME}/log-e2e.log"
fw.RESULT = f"{fw.HOME}/log-e2e-result.txt"


def sh(cmd: str, timeout: int = 60) -> tuple[int, str]:
    """同 fw.sh，但输出里有非 UTF-8 字节时替换掉而不是报错（journal 原始日志里会有，比如 pppd 的乱码）。"""
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired:
        return 124, "超时"


# 两个被复用的脚本里的函数也改用这个
fw.sh = dnsx.sh = sh
log, check = fw.log, fw.check


def read(path: str) -> str:
    try:
        return open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return "<无>"


fw.read = dnsx.read = read

REPO = fw.REPO
LAB = fw.LAB
TEST_DATA = f"{fw.HOME}/ferrite-logtest-data"
DB = f"{TEST_DATA}/ferrite.db"
STATE = "/root/log-e2e-state.json"  # 只存重启前的指纹和行数，不存密码
DROPIN = "/etc/systemd/journald.conf.d/90-ferrite.conf"
MB = 1024 * 1024
# 要在各处搜索、一处都不能出现的敏感串
SECRETS: dict[str, str] = {}


# ───────────── 服务：agent 与测试面板跑成临时 systemd 服务 ─────────────


def agent_ok() -> bool:
    try:
        return dnsx.agent_raw({"op": "ping"}).get("status") != "error"
    except OSError:
        return False


def start_agent_unit() -> None:
    """把 agent 换成临时服务 ferrite-agent.service（日志进 journald，来源“Ferrite agent”才有内容）。"""
    sh("pkill -f 'target/debug/ferrite-agent$'")
    sh("systemctl stop ferrite-agent.service; systemctl reset-failed ferrite-agent.service", 30)
    for _ in range(20):
        if sh("pgrep -f 'target/debug/ferrite-agent$'")[0] != 0:
            break
        time.sleep(0.5)
    rc, out = sh(
        f"systemd-run --unit=ferrite-agent --collect --working-directory={REPO} "
        f"--setenv=FERRITE_AGENT_ALLOWED_UID={fw.LAB_UID} {REPO}/target/debug/ferrite-agent", 30)
    if rc != 0:
        raise RuntimeError(f"agent 启动失败：{out}")
    for _ in range(40):
        time.sleep(0.5)
        if agent_ok():
            log("agent 已作为临时服务 ferrite-agent.service 运行")
            return
    raise RuntimeError("agent 没有响应")


def stop_test_panel() -> None:
    sh("systemctl stop ferrite-panel.service; systemctl reset-failed ferrite-panel.service", 30)


def start_test_panel(fresh: bool) -> int:
    """启动测试面板（临时服务 ferrite-panel.service，用户 lab）。返回启动时刻（秒）。"""
    stop_test_panel()
    if fresh:
        sh(f"rm -rf {TEST_DATA}")
    t = int(time.time())
    rc, out = sh(
        f"systemd-run --unit=ferrite-panel --collect --uid=lab --gid=lab --working-directory={REPO} "
        f"--setenv=FERRITE_DATA_DIR={TEST_DATA} --setenv=FERRITE_LISTEN=127.0.0.1:8081 {REPO}/target/debug/ferrite-panel", 30)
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


def initial_password(since: int) -> str:
    _, out = sh(f"journalctl -u ferrite-panel.service --since=@{since} -o cat --no-pager")
    m = re.search(r"密\s*码: (\S+)", out)
    if not m:
        raise RuntimeError("测试面板的启动日志里没有初始密码")
    return m.group(1)


def login(pw: str) -> fw.Panel:
    p = fw.Panel()
    s, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    if s != 200:
        raise RuntimeError(f"测试面板登录失败 {s}")
    return p


def cookies(p: fw.Panel) -> list[str]:
    for h in p.opener.handlers:
        if hasattr(h, "cookiejar"):
            return [c.value for c in h.cookiejar]
    return []


def raw_get(p: fw.Panel, path: str, timeout: int = 60) -> tuple[int, bytes, dict]:
    req = urllib.request.Request(fw.PANEL + path)
    try:
        with p.opener.open(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def get(p: fw.Panel, path: str, **params) -> tuple[int, dict]:
    q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
    return p.call("GET", f"{path}?{q}" if q else path)


def db_rows(sql: str, args=()) -> list[tuple]:
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    try:
        return con.execute(sql, args).fetchall()
    finally:
        con.close()


def ensure_no_pending(p: fw.Panel) -> None:
    for m in ("logs/journald", "dns", "firewall", "lan", "wan"):
        pend = p.status(m).get("pending")
        if pend:
            log(f"清理：{m} 还有待确认变更，立即回滚")
            p.decide(m, "rollback-now", pend["change_id"])


def apply_only(p: fw.Panel, module: str, cfg: dict, label: str):
    s, b = p.save(module, cfg)
    if not check(f"{label}：保存", s == 200, f"{s} {b}"):
        return None
    s, b = p.apply(module)
    if not check(f"{label}：应用", b.get("result") == "applied", f"{s} {json.dumps(b, ensure_ascii=False)[:500]}"):
        return None
    return b


def fp(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:12] if os.path.exists(path) else "无"


def audit_since(t0: int) -> dict[str, list[tuple]]:
    out: dict[str, list[tuple]] = {}
    for r in db_rows("SELECT action, actor, ip, category, result, module, detail FROM audit_log WHERE ts >= ?", (t0,)):
        out.setdefault(r[0], []).append(r)
    return out


def expect_audit(t0: int, label: str, want: list[tuple]) -> None:
    """want: (action, 需要有人名, 分类, 结果, 模块)。有人名的还要求 IP 是 127.0.0.1。"""
    got = audit_since(t0)
    for action, by_user, cat, res, mod in want:
        rows = got.get(action, [])
        ok = bool(rows) and all(r[3] == cat and r[4] == res and r[5] == mod for r in rows)
        if by_user:
            ok = ok and all(r[1] and r[2] == "127.0.0.1" for r in rows)
        check(f"{label}：审计有「{action}」，分类/结果/模块/人/IP 正确", ok, str(rows[:2]))


# ───────────── L1 审计覆盖 ─────────────


def section_l1(p: fw.Panel, t0: int, pw: str) -> tuple[fw.Panel, str]:
    log("──── L1 审计覆盖")
    wrong = "Wrong-" + secrets.token_hex(6)
    SECRETS["输错的密码"] = wrong
    check("L1：输错密码登录被拒", fw.Panel().call("POST", "/api/auth/login", {"username": "admin", "password": wrong})[0] == 401)
    pw2 = secrets.token_urlsafe(15) + "-Aa1!"
    SECRETS["改后的管理员密码"] = pw2
    s, _ = p.call("POST", "/api/auth/change-password", {"current_password": pw, "new_password": pw2})
    check("L1：改密码", s == 200, str(s))
    s, b = p.call("POST", "/api/auth/recovery/regenerate", {"password": pw2})
    codes = b.get("recovery_codes") or []
    check("L1：重新生成恢复码", s == 200 and len(codes) > 0, str(s))
    for i, c in enumerate(codes):
        SECRETS[f"恢复码{i + 1}"] = c
    for i, c in enumerate(cookies(p)):
        SECRETS[f"会话令牌{i + 1}"] = c
    check("L1：退出登录", p.call("POST", "/api/auth/logout", {})[0] in (200, 204))
    p = login(pw2)
    for i, c in enumerate(cookies(p)):
        SECRETS[f"新会话令牌{i + 1}"] = c

    # LAN / 防火墙只保存（不应用），DNS 走完四种结局
    check("L1：LAN 保存", p.save("lan", dnsx.lan_cfg(True))[0] == 200)
    check("L1：防火墙保存", p.save("firewall", fw.fw_cfg())[0] == 200)
    base, changed = dnsx.dns_cfg(), dnsx.dns_cfg(records=(dnsx.NAS, dnsx.TV))
    fp0 = dnsx.files_fp()
    b = apply_only(p, "dns", changed, "L1 DNS 立即回滚")
    if b:
        check("L1：DNS 立即回滚", p.decide("dns", "rollback-now", b["change_id"]) == 200)
    s, b = p.apply("dns")
    if check("L1：DNS 再次应用（等超时）", b.get("result") == "applied", str(s)):
        last = p.wait_outcome("dns", b["change_id"], 60)
        check("L1：DNS 超时自动回滚", last.get("kind") == "rolled_back_timeout", str(last))
    s, b = p.apply("dns")
    if check("L1：DNS 第三次应用（确认）", b.get("result") == "applied", str(s)):
        check("L1：DNS 确认", p.decide("dns", "confirm", b["change_id"]) == 200)
    b = apply_only(p, "dns", base, "L1 DNS 改回原样")
    if b:
        check("L1：DNS 改回原样并确认", p.decide("dns", "confirm", b["change_id"]) == 200)
    check("L1：DNS 文件与开始前一致", dnsx.files_fp() == fp0, f"{dnsx.files_fp()} vs {fp0}")

    expect_audit(t0, "L1", [
        ("login_failed", False, "auth", "fail", None),
        ("login_ok", True, "auth", "ok", None),
        ("logout", True, "auth", "ok", None),
        ("password_changed", True, "auth", "ok", None),
        ("recovery_codes_regenerated", True, "auth", "ok", None),
        ("lan_saved", True, "config", "ok", "lan"),
        ("fw_saved", True, "config", "ok", "firewall"),
        ("dns_saved", True, "config", "ok", "dns"),
        ("dns_apply_requested", True, "apply", "ok", "dns"),
        ("dns_applied_pending", True, "apply", "ok", "dns"),
        ("dns_rollback_clicked", True, "apply", "ok", "dns"),
        ("dns_rollback_manual", False, "apply", "rollback", "dns"),
        ("dns_rollback_timeout", False, "apply", "rollback", "dns"),
        ("dns_confirm_clicked", True, "apply", "ok", "dns"),
        ("dns_apply_confirmed", False, "apply", "ok", "dns"),
    ])
    return p, pw2


# ───────────── L2 脱敏 ─────────────


def find_secrets(text: str, where: str, skip: tuple = ()) -> None:
    hit = [k for k, v in SECRETS.items() if k not in skip and v and v in text]
    check(f"L2：{where}里没有任何敏感串", not hit, f"出现了：{hit}")


def section_l2(p: fw.Panel, t0: int, initial_pw: str) -> int:
    log("──── L2 脱敏")
    marker = "LOGMARK" + secrets.token_hex(5)
    SECRETS["PPPoE 标记密码"] = marker
    SECRETS["真实 PPPoE 密码"] = dnsx.PPPOE["password"]
    t_wan = int(time.time())
    bad = {**dnsx.PPPOE, "password": marker}
    s, b = p.save("wan", bad)
    check("L2：WAN 保存标记密码", s == 200, str(s))
    s, b = p.apply("wan")
    check("L2：错误密码拨号失败并自动回滚", b.get("result") == "failed" and b.get("rolled_back") is True,
          f"{s} {b.get('result')} {b.get('stage')} rolled_back={b.get('rolled_back')}")
    wan = fw.wait_wan("pppoe", 90)
    check("L2：回滚后用原密码重拨成功", bool(wan), f"WAN={wan}")
    expect_audit(t0, "L1", [
        ("wan_saved", True, "config", "ok", "wan"),
        ("wan_apply_failed", True, "apply", "fail", "wan"),
    ])
    rows = audit_since(t0).get("wan_saved", [])
    check("L2：WAN 保存摘要只写“已修改”", any("password（" in (r[6] or "") for r in rows), str(rows[:1]))

    # 1. 审计表（只查 audit_log，不扫整个数据库：wan_applied 快照里本来就有 PPPoE 密码）
    find_secrets(json.dumps(db_rows("SELECT * FROM audit_log"), ensure_ascii=False), "审计表")
    # 2. 两种导出
    for fmt in ("csv", "json"):
        s, body, h = raw_get(p, f"/api/logs/audit/export?format={fmt}&tz=480")
        check(f"L2：审计导出 {fmt}", s == 200 and "attachment" in h.get("Content-Disposition", h.get("content-disposition", "")), str(s))
        find_secrets(body.decode("utf-8", "replace"), f"审计导出 {fmt}")
    # 3. 系统日志接口（7 个来源、列表 + 两种导出），以及用标记串当关键字试探
    since_ms = t0 * 1000
    for src in ("panel", "agent", "dnsmasq", "pppoe", "network", "firewall", "kernel"):
        s, b = get(p, "/api/logs/system", source=src, priority=7, limit=1000, since_ms=since_ms)
        text = json.dumps(b, ensure_ascii=False)
        if src == "panel":
            check("L2：面板日志里的初始密码显示为 ******", initial_pw not in text, "")
        find_secrets(text, f"系统日志接口（{src}）")
        for fmt in ("txt", "json"):
            s2, body, _ = raw_get(p, f"/api/logs/system/export?source={src}&priority=7&since_ms={since_ms}&format={fmt}&tz=480")
            find_secrets(body.decode("utf-8", "replace"), f"系统日志导出（{src} {fmt}）")
        s, b = get(p, "/api/logs/system", source=src, priority=7, q=marker[:10])
        check(f"L2：用标记串当关键字查 {src} 查不到", s == 200 and not b.get("entries"), str(s))
    # 4. journald 原始日志（面板、agent 都是临时服务，它们的输出也在这里）、旧的 agent 日志文件
    _, raw = sh(f"journalctl --since=@{t0} -o cat --no-pager", 60)
    find_secrets(raw, "journald 原始日志")
    log(f"已知例外：初始密码在 journald 原始日志里{'出现' if initial_pw in raw else '没出现'}（设计如此，只显示一次、首次登录必须改，面板查看时打码）")
    find_secrets(read("/tmp/ferrite-agent.log"), "agent 日志文件")
    return t_wan


# ───────────── L3 来源、筛选、实时跟随 ─────────────


def entries(p: fw.Panel, **kw) -> list[dict]:
    s, b = get(p, "/api/logs/system", **kw)
    return b.get("entries", []) if s == 200 else []


def wait_entries(p: fw.Panel, limit: int = 15, **kw) -> list[dict]:
    for _ in range(limit):
        e = entries(p, **kw)
        if e:
            return e
        time.sleep(1)
    return []


def follow_latency(p: fw.Panel) -> float | None:
    """打开实时跟随（内核来源），往 /dev/kmsg 写一条标记，返回多少秒后在推送里收到。"""
    mark = "ferrite-follow-" + secrets.token_hex(4)
    got: dict[str, float] = {}

    def reader() -> None:
        try:
            r = p.opener.open(urllib.request.Request(fw.PANEL + "/api/logs/system/stream?source=kernel&priority=7"), timeout=30)
            for line in r:
                if mark.encode() in line:
                    got["t"] = time.time()
                    return
        except Exception:  # noqa: BLE001 — 超时或被关掉都算没收到
            return

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    time.sleep(4)  # 等第一次轮询拿到“现在”的游标
    t = time.time()
    with open("/dev/kmsg", "w") as f:
        f.write(f"<6>{mark}\n")
    th.join(15)
    return got["t"] - t if "t" in got else None


def section_l3(p: fw.Panel, t_wan: int) -> None:
    log("──── L3 来源、筛选、实时跟随")
    for src in ("panel", "agent", "dnsmasq", "pppoe", "network", "firewall", "kernel"):
        e = entries(p, source=src, priority=7, limit=5)
        check(f"L3：来源 {src} 有内容", bool(e), e[0]["message"][:80] if e else "")
    t = int(time.time())
    fw.sh(f"{LAB}/lan-client.sh dhcp", 40)
    e = wait_entries(p, source="dnsmasq", priority=7, q="DHCPACK", since_ms=t * 1000)
    check("L3：局域网电脑续租在 dnsmasq 来源可见", bool(e), e[0]["message"][:80] if e else "")
    e = entries(p, source="pppoe", priority=7, q="IP address", since_ms=t_wan * 1000)
    check("L3：PPPoE 重拨在 pppd 来源可见", bool(e), e[0]["message"][:80] if e else "")
    e = entries(p, source="kernel", priority=3, limit=200)
    check("L3：级别筛选（错误及以上）只返回 ≤3 的", all(x["priority"] <= 3 for x in e), f"{len(e)} 条")
    e2 = entries(p, source="network", priority=7, q="Link", limit=200)
    check("L3：关键字筛选不区分大小写、只返回含关键字的", all("link" in x["message"].lower() for x in e2), f"{len(e2)} 条")
    e = entries(p, source="network", priority=7, since_ms=t_wan * 1000, limit=200)
    check("L3：时间筛选只返回之后的", all(x["ts_us"] >= t_wan * 1_000_000 for x in e), f"{len(e)} 条")
    s, b = get(p, "/api/logs/system", source="kernel", priority=7, limit=50)
    nb = b.get("next_before_us")
    if nb:
        older = entries(p, source="kernel", priority=7, limit=50, before_us=nb)
        check("L3：往前翻页只返回更早的", bool(older) and all(x["ts_us"] < nb for x in older), f"{len(older)} 条")
    lat = follow_latency(p)
    check("L3：实时跟随 3 秒内出现新日志", lat is not None and lat <= 3.0, f"用时 {lat}")


# ───────────── L4 注入 ─────────────


def jq(**kw) -> dict:
    q = {"source": "kernel", "since_us": None, "until_us": None, "max_priority": 7, "keyword": None, "limit": 10, "after_cursor": None}
    q.update(kw)
    return {"op": "read_journal", "query": q}


def section_l4(p: fw.Panel) -> None:
    log("──── L4 注入")
    for q in ("--since=1970-01-01", "-o export", "x' OR '1'='1"):
        s, b = get(p, "/api/logs/system", source="kernel", priority=7, q=q)
        ok = s == 400 or (s == 200 and all(q.lower() in e["message"].lower() for e in b.get("entries", [])))
        check(f"L4：关键字 {q!r} 只当纯文本", ok, f"{s} {len(b.get('entries', []))} 条")
    t = time.time()
    s, b = get(p, "/api/logs/system", source="kernel", priority=7, q="(a+)+$" * 5)
    check("L4：正则炸弹当纯文本、很快返回", s in (200, 400) and time.time() - t < 10, f"{s} {time.time() - t:.1f}s")
    for name, kw in [
        ("关键字带换行", {"source": "kernel", "priority": 7, "q": "a\nb"}),
        ("关键字超长", {"source": "kernel", "priority": 7, "q": "a" * 65}),
        ("来源 ssh", {"source": "ssh", "priority": 7}),
        ("来源带分号", {"source": "kernel;id", "priority": 7}),
        ("级别 9", {"source": "kernel", "priority": 9}),
        ("未知参数", {"source": "kernel", "priority": 7, "unit": "ssh.service"}),
    ]:
        check(f"L4：面板拒绝{name}", get(p, "/api/logs/system", **kw)[0] == 400)
    s, b = get(p, "/api/logs/system", source="kernel", priority=7, limit=100000)
    check("L4：超大条数被拒绝或压到上限", s == 400 or (s == 200 and len(b.get("entries", [])) <= 1000), f"{s} {len(b.get('entries', []))}")
    s, _ = get(p, "/api/logs/system/stream", source="kernel", priority=7, cursor="s=x --output=export")
    check("L4：实时跟随拒绝坏游标", s == 400, str(s))
    s, b = get(p, "/api/logs/audit", q="' OR 1=1 --")
    check("L4：审计关键字 SQL 注入查不到东西", s == 200 and not b.get("items"), f"{s} {len(b.get('items', []))}")
    s, _ = get(p, "/api/logs/audit", category="auth' OR '1'='1")
    check("L4：审计分类填非法值被拒绝", s == 400, str(s))

    # 直连 agent
    ok = dnsx.agent_raw(jq())
    check("L4：直连 agent 正常查询可用", ok.get("status") != "error", str(ok)[:200])
    for name, req in [
        ("来源 ssh", jq(source="ssh")),
        ("条数 5000", jq(limit=5000)),
        ("关键字带换行", jq(keyword="a\nb")),
        ("坏游标", jq(after_cursor="x --output=export")),
        ("级别 8", jq(max_priority=8)),
        ("多余字段 args", {"op": "read_journal", "query": {**jq()["query"], "args": ["--file=/etc/shadow"]}}),
        ("不存在的操作 vacuum_journal", {"op": "vacuum_journal"}),
    ]:
        r = dnsx.agent_raw(req)
        # 回 error，或者直接断开连接（解析不了的请求）都算拒绝
        check(f"L4：直连 agent 拒绝{name}", r.get("status") == "error" or r == {}, str(r)[:200] or "断开连接")


# ───────────── L6 journald 占用上限 ─────────────

J = "logs/journald"


def usage_bytes() -> int:
    _, out = sh("journalctl --disk-usage --no-pager")
    m = re.search(r"take up ([\d.]+)([BKMGT])", out)
    if not m:
        return -1
    return int(float(m.group(1)) * {"B": 1, "K": 1024, "M": MB, "G": 1024 * MB, "T": 1024 * 1024 * MB}[m.group(2)])


def effective_max() -> str:
    _, out = sh("systemd-analyze cat-config systemd/journald.conf")
    vals = re.findall(r"^SystemMaxUse=(\S*)", out, re.M)
    return vals[-1] if vals else ""


def journald_ok() -> bool:
    return sh("systemctl is-active systemd-journald")[1] == "active"


def section_l6(p: fw.Panel) -> int:
    log("──── L6 journald 占用上限")
    use = usage_bytes()
    st = p.status(J)
    check("L6：状态里有当前占用", st.get("usage_bytes") is not None and abs(st["usage_bytes"] - use) < 64 * MB, f"{st.get('usage_bytes')} vs {use}")
    # 上限选得比现有占用大，避免真的删掉虚拟机里的旧日志
    cap = 200 if use < 150 * MB else use // MB + 100
    for bad in (49, 5000):
        s, b = p.save(J, {"max_use_mb": bad})
        check(f"L6：上限 {bad} MB 不能保存", s != 200, str(s))
    if use > 50 * MB:
        s, b = p.call("POST", f"/api/{J}/preview", {"max_use_mb": 50})
        check("L6：新上限小于当前占用时预览提醒“恢复不了”", any("恢复不了" in i.get("message", "") for i in b.get("issues", [])), str(b.get("issues")))
    else:
        log(f"当前占用 {use / MB:.0f} MB 不到 50 MB，跳过“小于当前占用”的提醒检查")
    fp0, eff0 = fp(DROPIN), effective_max()
    b = apply_only(p, J, {"max_use_mb": cap}, "L6 立即回滚")
    if b:
        check("L6：待确认期间配置已生效", effective_max() == f"{cap}M" and journald_ok(), effective_max())
        check("L6：立即回滚", p.decide(J, "rollback-now", b["change_id"]) == 200)
        check("L6：立即回滚后恢复原样、journald 正常", fp(DROPIN) == fp0 and effective_max() == eff0 and journald_ok(), f"{fp(DROPIN)} {effective_max()}")
    s, b = p.apply(J)
    if check("L6：再次应用（等超时）", b.get("result") == "applied", str(s)):
        last = p.wait_outcome(J, b["change_id"], 60)
        check("L6：超时自动回滚、恢复原样", last.get("kind") == "rolled_back_timeout" and last.get("clean") is True
              and fp(DROPIN) == fp0 and journald_ok(), str(last))
    s, b = p.apply(J)
    if check("L6：第三次应用（确认）", b.get("result") == "applied", str(s)):
        check("L6：确认", p.decide(J, "confirm", b["change_id"]) == 200)
    check("L6：确认后上限生效、占用 ≤ 上限、服务正常", effective_max() == f"{cap}M" and 0 <= usage_bytes() <= cap * MB and journald_ok(),
          f"{effective_max()} 占用 {usage_bytes() / MB:.0f} MB")
    st = p.status(J)
    check("L6：面板显示的当前上限一致", st.get("current_mb") == cap, str(st.get("current_mb")))
    return cap


# ───────────── L7 权限 ─────────────


def section_l7(p: fw.Panel) -> None:
    log("──── L7 权限")
    anon = fw.Panel()
    for method, path in [("GET", "/api/logs/audit"), ("GET", "/api/logs/audit/export?format=csv"), ("GET", "/api/logs/system?source=kernel&priority=7"),
                         ("GET", "/api/logs/system/stream?source=kernel&priority=7"), ("GET", "/api/logs/system/export?source=kernel&priority=7&format=txt"),
                         ("GET", f"/api/{J}/status"), ("POST", f"/api/{J}/save")]:
        s, _ = anon.call(method, path, {"max_use_mb": 100} if method == "POST" else None)
        check(f"L7：未登录 {method} {path.split('?')[0]} → 401", s == 401, str(s))
    _, pid = sh("systemctl show -p MainPID --value ferrite-panel.service")
    status = read(f"/proc/{pid.strip()}/status")
    uid = re.search(r"^Uid:\s+(\d+)", status, re.M)
    groups = set(re.search(r"^Groups:\s*(.*)$", status, re.M).group(1).split()) if "Groups:" in status else set()
    _, jg = sh("getent group systemd-journal adm | cut -d: -f3")
    check("L7：面板进程是普通用户、不在 adm / systemd-journal 组", uid is not None and uid.group(1) == str(fw.LAB_UID) and not (groups & set(jg.split())),
          f"uid={uid.group(1) if uid else '?'} groups={sorted(groups)}")
    _, as_root = sh("journalctl -u ferrite-agent.service -n 20 --no-pager -o cat")
    _, as_lab = sh("runuser -u lab -- journalctl -u ferrite-agent.service -n 20 --no-pager -o cat")
    seen = {l for l in as_root.splitlines() if l.strip()} & {l for l in as_lab.splitlines() if l.strip()}
    check("L7：面板用户直接读不到 agent 的系统日志", bool(as_root.strip()) and not seen, f"重合 {len(seen)} 行；{as_lab[-120:]}")
    for method, path in [("DELETE", "/api/logs/audit"), ("POST", "/api/logs/audit/clear"), ("DELETE", "/api/logs/system"), ("POST", "/api/logs/system/vacuum")]:
        s, _ = p.call(method, path, {} if method == "POST" else None)
        check(f"L7：没有删除接口 {method} {path}", s in (404, 405), str(s))
    t = int(time.time())
    raw_get(p, "/api/logs/audit/export?format=json&tz=480")
    raw_get(p, "/api/logs/system/export?source=kernel&priority=7&format=txt&tz=480")
    got = audit_since(t)
    check("L7：两种导出都记了审计", bool(got.get("audit_exported")) and bool(got.get("syslog_exported")), str(list(got)))
    mode = os.stat(DB).st_mode & 0o777
    check("L7：审计数据库只有面板用户能读", mode & 0o077 == 0, oct(mode))


# ───────────── L5 留存与上限 ─────────────


def insert_rows(n: int, ts: int, action: str, cat: str, res: str, mod=None) -> None:
    """面板停着时直接往审计表塞假记录（模拟长期运行积累下来的量）。"""
    con = sqlite3.connect(DB, timeout=30)
    try:
        con.executemany(
            "INSERT INTO audit_log (ts, actor, action, ip, detail, category, result, module) VALUES (?,?,?,?,?,?,?,?)",
            [(ts + i // 1000, "l5-test", action, "127.0.0.1", f"L5 假记录 {i}", cat, res, mod) for i in range(n)])
        con.commit()
    finally:
        con.close()
    sh(f"chown -R lab:lab {TEST_DATA}")


def count(where: str = "1=1", args=()) -> int:
    return db_rows(f"SELECT COUNT(*) FROM audit_log WHERE {where}", args)[0][0]


def wait_pruned(cond, limit: int = 40) -> bool:
    for _ in range(limit):
        try:
            if cond():
                return True
        except sqlite3.Error:
            pass
        time.sleep(1)
    return False


def db_size() -> int:
    return sum(os.path.getsize(DB + s) for s in ("", "-wal") if os.path.exists(DB + s))


def section_l5(t0: int) -> None:
    log("──── L5 留存与上限")
    cfg_actions = "action IN ('lan_saved','fw_saved','dns_saved','wan_saved') AND ts >= ?"
    n_cfg = count(cfg_actions, (t0,))
    now = int(time.time())
    stop_test_panel()
    insert_rows(200, now - 181 * 86400, "dns_saved", "config", "ok", "dns")
    insert_rows(12000, now - 30, "login_failed", "auth", "fail")
    log(f"已塞入 200 条 181 天前的记录、1.2 万条登录失败；总数 {count()}")
    start_test_panel(fresh=False)
    ok = wait_pruned(lambda: count("action='login_failed'") <= 10000 and count("ts < ?", (now - 180 * 86400,)) == 0)
    check("L5：超过 180 天的记录被清掉", count("ts < ?", (now - 180 * 86400,)) == 0)
    check("L5：登录失败压到 1 万条以内", ok and count("action='login_failed'") <= 10000, str(count("action='login_failed'")))
    check("L5：刷登录失败后配置记录仍在", count(cfg_actions, (t0,)) == n_cfg, f"{count(cfg_actions, (t0,))} vs {n_cfg}")
    stop_test_panel()
    insert_rows(60000, int(time.time()), "audit_exported", "system", "ok")
    log(f"已塞入 6 万条记录；总数 {count()}，数据库 {db_size() / MB:.1f} MB")
    start_test_panel(fresh=False)
    ok = wait_pruned(lambda: count() <= 50000)
    check("L5：总数压到 5 万条以内", ok, str(count()))
    time.sleep(2)
    check("L5：数据库文件大小有上限（< 30 MB）", db_size() < 30 * MB, f"{db_size() / MB:.1f} MB")


# ───────────── 主流程 ─────────────


def main_phase() -> None:
    open(fw.DETAIL, "w").close()
    t0 = int(time.time()) - 1
    start_agent_unit()
    t = start_test_panel(fresh=True)
    pw = initial_password(t)
    p = login(pw)
    SECRETS["初始密码之后的会话令牌"] = (cookies(p) or [""])[0]
    log("测试面板已启动并用初始密码登录（一次性账号）")
    ensure_no_pending(p)
    try:
        p, _ = section_l1(p, t0, pw)
        t_wan = section_l2(p, t0, pw)
        section_l3(p, t_wan)
        section_l4(p)
        cap = section_l6(p)
        section_l7(p)
        section_l5(t0)
    finally:
        try:
            ensure_no_pending(login_any())
        except Exception as e:  # noqa: BLE001
            log(f"收尾检查待确认变更失败：{e!r}")
        stop_test_panel()
    # 给 L8 留一个“重启后清理还在工作”的现场：面板停着时再塞 1000 条，让总数超过上限
    insert_rows(1000, int(time.time()) + 120, "audit_exported", "system", "ok")
    state = {"count": count(), "max_id": db_rows("SELECT MAX(id) FROM audit_log")[0][0], "dropin": fp(DROPIN), "cap": cap}
    with open(STATE, "w") as f:
        json.dump(state, f)
    os.chmod(STATE, 0o600)
    log(f"重启前现场：{state}")



def login_any() -> fw.Panel:
    return login(SECRETS["改后的管理员密码"])


def after_reboot_phase() -> None:
    open(fw.DETAIL, "a").close()
    log("──── L8 重启后")
    st = json.load(open(STATE))
    check("L8：审计记录还在（行数与重启前一致）", count() == st["count"], f"{count()} vs {st['count']}")
    check("L8：日志上限配置文件与重启前一致", fp(DROPIN) == st["dropin"], f"{fp(DROPIN)} vs {st['dropin']}")
    check("L8：开机后 journald 用的就是这个上限、服务正常", effective_max() == f"{st['cap']}M" and journald_ok(), effective_max())
    check("L8：占用 ≤ 上限", 0 <= usage_bytes() <= st["cap"] * MB, f"{usage_bytes() / MB:.0f} MB")
    log("重建实验环境：运营商、局域网电脑、假上游 DNS、agent、测试面板")
    sh(f"{LAB}/isp-up.sh", 60)
    sh(f"{LAB}/lan-up.sh", 30)
    sh(f"{LAB}/dns-lab.sh up", 30)
    start_agent_unit()
    start_test_panel(fresh=False)
    ok = wait_pruned(lambda: count() <= 50000)
    check("L8：清理任务继续工作（总数回到 5 万以内）", ok, str(count()))
    check("L8：清理删的是最旧的，最新一条还在", count("id = ?", (st["max_id"],)) == 1)
    s, b = fw.Panel().call("GET", f"/api/{J}/status")
    check("L8：未登录看不到日志上限状态", s == 401, str(s))
    r = dnsx.agent_raw(jq(source="firewall", limit=5))
    check("L8：来源 firewall 有内容（开机加载防火墙的记录）", bool(r.get("entries")), str(r)[:200])
    r = dnsx.agent_raw({"op": "read_current_journald"})
    check("L8：agent 读到的当前上限与重启前一致", f"SystemMaxUse={st['cap']}M" in json.dumps(r, ensure_ascii=False), str(r)[:200])
    stop_test_panel()
    sh(
        f"cd {REPO} && runuser -u lab -- env FERRITE_DATA_DIR={fw.USER_DATA} setsid ./target/debug/ferrite-panel "
        f"> /tmp/ferrite-panel-user.log 2>&1 < /dev/null &"
    )
    wan = fw.wait_wan("pppoe", 90)
    check("L8：PPPoE 自动重拨成功", bool(wan), f"WAN={wan}")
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
        else:
            sys.exit("用法：log-e2e.py main | after-reboot")
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果
        check("脚本意外中止", False, repr(e)[:400])
    fw.write_results("L1～L7" if phase == "main" else "L8")
    log("全部完成")
