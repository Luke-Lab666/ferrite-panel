#!/usr/bin/env python3
"""DDNS 虚拟机实测 DD1～DD8 的自动化脚本（只在实验虚拟机里以 root 运行）。

做法：
- isp 命名空间里起假服务商 ddns-fake.py（198.51.100.80:443，HTTPS，测试专用自签 CA），一个进程扮演五家，
  阿里云 / 腾讯云签名在那边按官方算法独立重算。
- 另起测试面板（临时服务 ferrite-panel.service，127.0.0.1:8081，一次性账号），用
  FERRITE_DDNS_ENDPOINTS / FERRITE_DDNS_CA_FILE 指向假服务商。你的面板（8080）不受影响。
- DDNS 不改本机的 IP / 防火墙 / DNS。会动网络的只有：DD4 重启 ferrite-pppoe.service 重拨（WAN 断开几秒），
  DD2 临时建一块 dummy 网卡 ddns6t 放几个 IPv6 地址（用完删除）。

用法：
  sudo python3 ddns-e2e.py main           # DD1～DD7，并为 DD8 准备现场
  sudo python3 ddns-e2e.py after-reboot   # DD8：虚拟机重启后运行
结果摘要写到 /home/lab/ddns-e2e-result.txt，详细过程写到 /home/lab/ddns-e2e.log。
"""

from __future__ import annotations

import copy
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import secrets
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("fw_e2e", os.path.join(HERE, "fw-e2e.py"))
fw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fw)
fw.DETAIL = f"{fw.HOME}/ddns-e2e.log"
fw.RESULT = f"{fw.HOME}/ddns-e2e-result.txt"
log, check = fw.log, fw.check


def sh(cmd: str, timeout: int = 60) -> tuple[int, str]:
    """输出里有非 UTF-8 字节时替换掉而不是报错（journal 里可能有）"""
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired:
        return 124, "超时"


fw.sh = sh

REPO, LAB = fw.REPO, fw.LAB
TEST_DATA = f"{fw.HOME}/ferrite-ddnstest-data"
DB = f"{TEST_DATA}/ferrite.db"
TOML = f"{TEST_DATA}/config/ddns.toml"
FAKE_IP = "198.51.100.80"
FAKE = f"https://{FAKE_IP}"
FAKE_DIR = "/root/ddns-fake"  # 放在 /root 而不是 /run：DD8 重启后还要用
PANEL_CA = f"{fw.HOME}/ferrite-ddnstest-ca.pem"  # 面板（lab 用户）要能读
STATE = "/root/ddns-e2e-state.json"  # DD8 用：只存指纹和计数，不存密码
DUMMY = "ddns6t"
PPPOE = {"mode": "pppoe", "iface": "wan0", "username": "ferrite-test", "password": "lab-pass-123",
         "mtu": 1492, "service_name": None, "use_peer_dns": True}
EXT = "198.19.0.77"  # 假外部查询返回的地址（198.18.0.0/15 不在面板的“内网 / 文档”列表里）
PROVIDERS = ("cf", "ali", "tc", "duck", "custom")
# 测试面板收到过的所有响应正文（DD6 在里面搜密钥）
RESPONSES: list[str] = []
# 一次性密钥（每次运行随机生成）；*_id 不是密钥，不参与搜索
KEYS = {
    "cf": "cfE2E-" + secrets.token_hex(10), "ali_id": "LTAI" + secrets.token_hex(6), "ali": "aliE2E-" + secrets.token_hex(10),
    "tc_id": "AKID" + secrets.token_hex(8), "tc": "tcE2E-" + secrets.token_hex(10), "duck": "duckE2E-" + secrets.token_hex(10),
    "custom": "cusE2E-" + secrets.token_hex(10),
}
SECRET_KEYS = ["cf", "ali", "tc", "duck", "custom"]
EXTRA_SECRETS: list[str] = []  # 运行中换上的新密钥、管理员密码


def all_secrets() -> list[str]:
    return [KEYS[k] for k in SECRET_KEYS] + EXTRA_SECRETS


# ───────────── 假服务商 ─────────────


class Fake:
    """加锁读改写假服务商的 state.json（和 ddns-fake.py 用同一把锁）"""

    def __enter__(self):
        self.fd = open(f"{FAKE_DIR}/lock", "a")
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        self.st = json.load(open(f"{FAKE_DIR}/state.json"))
        return self.st

    def __exit__(self, *exc):
        tmp = f"{FAKE_DIR}/state.json.tmp"
        with open(tmp, "w") as f:
            json.dump(self.st, f, ensure_ascii=False)
        os.replace(tmp, f"{FAKE_DIR}/state.json")
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        self.fd.close()


def records() -> dict:
    with Fake() as st:
        return dict(st["records"])


def set_fail(who: str, mode: str | None, left: int = 1) -> None:
    with Fake() as st:
        if mode:
            st["fail"][who] = {"mode": mode, "left": left}
        else:
            st["fail"].pop(who, None)


def requests_since(t: float, who=None) -> list[dict]:
    out = []
    try:
        for line in open(f"{FAKE_DIR}/requests.jsonl"):
            r = json.loads(line)
            if r["t"] >= t and (who is None or r["who"] == who or (who == "provider" and r["who"] in PROVIDERS)):
                out.append(r)
    except FileNotFoundError:
        pass
    return out


def seed_state() -> dict:
    """假服务商的初始记录：每家一条要更新的 home、一条不该被碰的 www，外加 DD3～DD5 用的几条"""
    rec = {}
    for who, zone in (("cf", "example.com"), ("ali", "example.cn"), ("tc", "example.net")):
        rec[f"{who}|home.{zone}|A"] = "198.19.9.1"
        rec[f"{who}|www.{zone}|A"] = "198.19.9.99"
    rec["cf|home.example.com|AAAA"] = "2409:8a00:9::1"
    for h in ("retry", "rl", "auth"):
        rec[f"cf|{h}.example.com|A"] = "198.19.9.2"
    rec["duck|myhome.duckdns.org|A"] = "198.19.9.4"
    ext = {"/ip4": EXT, "/ip4-bad": "<html><body>error 203.0.113.9 not found</body></html>", "/ip4-private": "192.168.1.5", "/ip4-down": None}
    return {"secrets": KEYS, "records": rec, "fail": {}, "ext": ext}


def tls_setup() -> None:
    """测试专用 CA + 假服务商证书（IP 198.51.100.80），只放在 /root/ddns-fake/tls"""
    d = f"{FAKE_DIR}/tls"
    sh(f"rm -rf {d} && mkdir -p {d} && chmod 700 {FAKE_DIR}")
    with open(f"{d}/leaf.ext", "w") as f:
        f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{FAKE_IP}\n")
    for cmd in (
        f'openssl req -x509 -newkey rsa:2048 -nodes -keyout {d}/ca.key -out {d}/ca.pem -days 7 -subj "/CN=Ferrite DDNS Lab CA" '
        '-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"',
        f'openssl req -newkey rsa:2048 -nodes -keyout {d}/leaf.key -out {d}/leaf.csr -subj "/CN=ddns-fake"',
        f"openssl x509 -req -in {d}/leaf.csr -CA {d}/ca.pem -CAkey {d}/ca.key -CAcreateserial -out {d}/leaf.pem -days 7 -extfile {d}/leaf.ext",
    ):
        rc, out = sh(cmd)
        if rc != 0:
            raise RuntimeError(f"生成测试证书失败：{out[-300:]}")
    sh(f"install -m 0644 -o lab -g lab {d}/ca.pem {PANEL_CA}")


def fake_get(path: str, timeout: int = 5) -> tuple[int, str]:
    ctx = ssl.create_default_context(cafile=PANEL_CA)
    try:
        with urllib.request.urlopen(FAKE + path, context=ctx, timeout=timeout) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""
    except OSError as e:
        return 0, repr(e)


def fake_up(fresh: bool) -> None:
    fake_down(keep_addr=True)
    if fresh:
        os.makedirs(FAKE_DIR, mode=0o700, exist_ok=True)
        with open(f"{FAKE_DIR}/state.json", "w") as f:
            json.dump(seed_state(), f, ensure_ascii=False)
        open(f"{FAKE_DIR}/requests.jsonl", "w").close()
    sh(f"ip -n isp addr replace {FAKE_IP}/32 dev lo")
    d = f"{FAKE_DIR}/tls"
    sh(f"ip netns exec isp setsid python3 -I {LAB}/ddns-fake.py {FAKE_IP} 443 {d}/leaf.pem {d}/leaf.key {FAKE_DIR} "
       f"> {FAKE_DIR}/fake.out 2>&1 < /dev/null &")
    for _ in range(30):
        time.sleep(0.5)
        if fake_get("/ip4") == (200, EXT):
            log(f"假服务商已在 isp 命名空间 {FAKE}（经 PPPoE 默认路由可达）")
            return
    raise RuntimeError(f"假服务商没有响应：{fake_get('/ip4')} {fw.read(FAKE_DIR + '/fake.out')[-300:]}")


def fake_down(keep_addr: bool = False) -> None:
    sh("pkill -f 'ddns-fake.py'")
    if not keep_addr:
        sh(f"ip -n isp addr del {FAKE_IP}/32 dev lo")


# ───────────── 测试面板 ─────────────


class P(fw.Panel):
    """记下每个响应正文，DD6 在里面搜密钥"""

    def call(self, method, path, body=None, timeout=150):
        s, b = super().call(method, path, body, timeout)
        RESPONSES.append(json.dumps(b, ensure_ascii=False))
        return s, b


def stop_test_panel() -> None:
    sh("systemctl stop ferrite-panel.service; systemctl reset-failed ferrite-panel.service", 30)


def start_test_panel(fresh: bool) -> int:
    stop_test_panel()
    if fresh:
        sh(f"rm -rf {TEST_DATA}")
    endpoints = f"cloudflare={FAKE}/cf,aliyun={FAKE}/ali,dnspod={FAKE}/tc,duckdns={FAKE}/duck"
    t = int(time.time())
    rc, out = sh(
        f"systemd-run --unit=ferrite-panel --collect --uid=lab --gid=lab --working-directory={REPO} "
        f"--setenv=FERRITE_DATA_DIR={TEST_DATA} --setenv=FERRITE_LISTEN=127.0.0.1:8081 "
        f"--setenv=FERRITE_DDNS_ENDPOINTS={endpoints} --setenv=FERRITE_DDNS_CA_FILE={PANEL_CA} "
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


def panel_journal(since: int) -> str:
    return sh(f"journalctl -u ferrite-panel.service --since=@{since} -o cat --no-pager", 60)[1]


def login_fresh(since: int) -> P:
    m = re.search(r"密\s*码: (\S+)", panel_journal(since))
    if not m:
        raise RuntimeError("测试面板的启动日志里没有初始密码")
    pw, pw2 = m.group(1), "Ddns-e2e-" + secrets.token_hex(8)
    p = P()
    s, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    s2, _ = p.call("POST", "/api/auth/change-password", {"current_password": pw, "new_password": pw2})
    if (s, s2) != (200, 200):
        raise RuntimeError(f"测试面板登录 / 改密码失败 {s} {s2}")
    EXTRA_SECRETS.append(pw2)
    return p


def db_rows(sql: str, args=()) -> list[tuple]:
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    try:
        return con.execute(sql, args).fetchall()
    finally:
        con.close()


def fp(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:12] if os.path.exists(path) else "无"


# ───────────── DDNS 配置 ─────────────


def entry(name: str, zone: str, host: str, provider: dict, source: str = "wan", enabled: bool = False) -> dict:
    return {"name": name, "enabled": enabled, "zone": zone, "host": host, "ipv4": True, "ipv6": False,
            "v4_source": source, "v6_source": "wan", "provider": provider}


def five(source: str = "wan", enabled: bool = False, blank: bool = False) -> list[dict]:
    k = {n: ("" if blank else KEYS[n]) for n in SECRET_KEYS}
    return [
        entry("cf", "example.com", "home", {"kind": "cloudflare", "token": k["cf"]}, source, enabled),
        entry("ali", "example.cn", "home", {"kind": "aliyun", "key_id": KEYS["ali_id"], "secret": k["ali"]}, source, enabled),
        entry("tc", "example.net", "home", {"kind": "dnspod", "key_id": KEYS["tc_id"], "secret": k["tc"]}, source, enabled),
        entry("duck", "", "myhome", {"kind": "duckdns", "token": k["duck"]}, source, enabled),
        entry("custom", "example.org", "home", {"kind": "custom", "url": f"{FAKE}/custom/update?host={{domain}}&ip={{ip}}&key={{secret}}",
                                                "method": "GET", "body": "", "success_keyword": "good", "secret": k["custom"], "allow_http": False},
              source, enabled),
    ]


def cfg(entries: list[dict], v4_query=None) -> dict:
    return {"interval_min": 5, "v4_query": v4_query if v4_query is not None else [f"{FAKE}/ip4"], "v6_query": [], "entries": entries}


def save(p: P, c: dict) -> tuple[int, dict]:
    return p.call("POST", "/api/ddns/save", c)


def update_now(p: P, name: str) -> list[dict]:
    s, b = p.call("POST", "/api/ddns/update-now", {"name": name})
    return b if s == 200 and isinstance(b, list) else [{"result": f"HTTP {s}", "message": json.dumps(b, ensure_ascii=False)}]


def status_of(p: P, name: str, family: str = "v4") -> dict:
    _, st = p.call("GET", "/api/ddns/status")
    for e in st.get("entries", []):
        if e["name"] == name:
            return next((f for f in e["families"] if f["family"] == family), {})
    return {}


# ───────────── DD1 配置校验 ─────────────


def section_dd1(p: P) -> None:
    anon = fw.Panel()
    codes = [anon.call(m, f"/api/ddns/{path}", body)[0] for m, path, body in (
        ("GET", "config", None), ("GET", "status", None), ("GET", "history", None),
        ("POST", "preview", cfg([])), ("POST", "save", cfg([])), ("POST", "update-now", {"name": "cf"}))]
    check("DD1：未登录时 6 个 DDNS 接口全部 401", codes == [401] * 6, str(codes))

    good = cfg(five())
    s, b = save(p, good)
    check("DD1：五家服务商的完整配置保存成功", s == 200, f"{s} {b}")
    st = os.stat(TOML)
    check("DD1：ddns.toml 权限 0600、属主 lab", (st.st_mode & 0o777, st.st_uid) == (0o600, fw.LAB_UID), oct(st.st_mode))
    _, c = p.call("GET", "/api/ddns/config")
    raw = RESPONSES[-1]
    check("DD1：读取配置时不返回任何密钥，只标记「已设置」", not any(x in raw for x in all_secrets()) and c.get("secret_set") == [True] * 5,
          str(c.get("secret_set")))
    check("DD1：读取配置时密钥 ID 照常显示（不是密钥）", KEYS["ali_id"] in raw and KEYS["tc_id"] in raw)

    base = fp(TOML)

    def bad(label: str, change) -> None:
        c2 = copy.deepcopy(good)
        change(c2)
        s, b = save(p, c2)
        check(f"DD1：拒绝 {label}", s == 400 and fp(TOML) == base, f"{s} {b.get('message', '')[:120]}")

    def e(c2, name):
        return next(x for x in c2["entries"] if x["name"] == name)

    def new_entry(prov):
        return lambda c2: c2["entries"].append(entry("new", "example.com", "new", prov))

    bad("Cloudflare 令牌没填", new_entry({"kind": "cloudflare", "token": ""}))
    bad("阿里云 AccessKey ID 没填", new_entry({"kind": "aliyun", "key_id": "", "secret": "x"}))
    bad("阿里云 Secret 没填", new_entry({"kind": "aliyun", "key_id": "LTAIx", "secret": ""}))
    bad("DNSPod SecretId 没填", new_entry({"kind": "dnspod", "key_id": "", "secret": "x"}))
    bad("DuckDNS Token 没填", lambda c2: c2["entries"].append(entry("new", "", "other", {"kind": "duckdns", "token": ""})))
    bad("DuckDNS 填了根域名", lambda c2: e(c2, "duck").update(zone="example.com"))
    bad("根域名里有换行", lambda c2: e(c2, "cf").update(zone="example.com\nport=1"))
    bad("根域名里有空格", lambda c2: e(c2, "cf").update(zone="exa mple.com"))
    bad("根域名里有非法字符", lambda c2: e(c2, "cf").update(zone="exa$mple.com"))
    bad("主机记录里有空格", lambda c2: e(c2, "cf").update(host="ho me"))
    bad("主机记录里有回车换行", lambda c2: e(c2, "cf").update(host="home\r\nx"))
    bad("令牌里有空格", lambda c2: e(c2, "cf")["provider"].update(token="ab cd"))
    bad("自定义 URL 不是 https", lambda c2: e(c2, "custom")["provider"].update(url="ftp://198.51.100.80/{ip}"))
    bad("自定义 URL 用 http 但没勾选「明文传输」", lambda c2: e(c2, "custom")["provider"].update(url="http://198.51.100.80/u?ip={ip}"))
    bad("自定义 URL 里有不认识的占位符", lambda c2: e(c2, "custom")["provider"].update(url=FAKE + "/custom/update?ip={ip4}"))
    bad("自定义 URL 里有换行（请求头注入）", lambda c2: e(c2, "custom")["provider"].update(url=FAKE + "/u?ip={ip}\r\nHost: evil"))
    bad("名称重复", lambda c2: e(c2, "ali").update(name="cf"))
    bad("两条启用的条目更新同一个域名", lambda c2: (e(c2, "cf").update(enabled=True), c2["entries"].append(dict(e(c2, "cf"), name="cf2"))))
    bad("外部查询间隔 0", lambda c2: c2.update(interval_min=0))
    bad("外部查询地址是 http", lambda c2: c2.update(v4_query=["http://198.51.100.80/ip4"]))
    bad("换了密钥 ID 但没重填密钥", lambda c2: e(c2, "ali")["provider"].update(key_id="LTAIother", secret=""))

    # 留空 = 不改
    s, _ = save(p, cfg(five(blank=True)))
    saved = open(TOML).read()
    check("DD1：密钥留空保存 → 磁盘上的密钥都还在", s == 200 and all(KEYS[k] in saved for k in SECRET_KEYS), str(s))
    # 自定义 URL 换了站点：留空的密钥不沿用
    c2 = cfg(five(blank=True))
    c2["entries"][4]["provider"]["url"] = "https://198.51.100.81/custom/update?host={domain}&ip={ip}&key={secret}"
    before = fp(TOML)
    s, b = save(p, c2)
    check("DD1：自定义 URL 换了站点、密钥留空 → 旧密钥不会带到新站点（要求重新填写）",
          s == 400 and "请填写密钥" in b.get("message", "") and fp(TOML) == before, f"{s} {b}")
    c3 = copy.deepcopy(good)
    c3["entries"][4]["provider"].update(url="http://198.51.100.80/custom/update?host={domain}&ip={ip}&key={secret}", allow_http=True)
    s, b = save(p, c3)
    check("DD1：勾选「明文传输」后 http 可以保存，并给出提醒", s == 200 and any("明文" in i["message"] for i in b.get("issues", [])), f"{s} {b}")
    s, _ = save(p, good)
    check("DD1：恢复完整配置", s == 200 and all(KEYS[k] in open(TOML).read() for k in SECRET_KEYS), str(s))


# ───────────── DD2 地址来源 ─────────────


def preview_item(p: P, c: dict, name: str, family: str = "v4") -> dict:
    _, b = p.call("POST", "/api/ddns/preview", c)
    for e in b.get("entries", []):
        if e["name"] == name:
            return next((i for i in e["items"] if i["family"] == family), {})
    return {"error": b}


def dummy_down() -> None:
    sh(f"ip link del {DUMMY}")


def section_dd2(p: P) -> None:
    s, b = p.call("POST", "/api/wan/save", PPPOE)
    check("DD2：测试面板里保存 WAN = PPPoE（只保存不应用，不碰系统）", s == 200, f"{s} {b}")
    wan = fw.wan_addr()
    _, st = p.call("GET", "/api/ddns/status")
    check("DD2：WAN 是 PPPoE 时读 pppoe-wan 网卡", st.get("wan_iface") == "pppoe-wan", str(st.get("wan_iface")))
    it = preview_item(p, cfg(five()), "cf")
    check("DD2：「WAN 接口」来源读到 pppoe-wan 上的 IPv4", bool(wan) and it.get("addr") == wan, f"{it} WAN={wan}")
    check("DD2：地址是内网地址（10.64.x）时有提示", "内网地址" in (it.get("addr_note") or ""), str(it.get("addr_note")))
    check("DD2：预览只读，没有改服务商的记录", records()["cf|home.example.com|A"] == "198.19.9.1")

    t = time.time()
    order = [f"{FAKE}/ip4-down", f"{FAKE}/ip4-bad", f"{FAKE}/ip4-private", f"{FAKE}/ip4"]
    it = preview_item(p, cfg(five(source="external"), v4_query=order), "cf")
    got = [r["path"] for r in requests_since(t) if r["who"].startswith("ip4")][:4]
    check("DD2：外部查询前几个失败（500 / 网页报错 / 内网地址）会依次换下一个", got == ["/ip4-down", "/ip4-bad", "/ip4-private", "/ip4"], str(got))
    check("DD2：最终采用合法的外网地址", it.get("addr") == EXT and not it.get("addr_note"), str(it))
    it = preview_item(p, cfg(five(source="external"), v4_query=order[:3]), "cf")
    check("DD2：查回来的都不是合法外网地址时不采用", it.get("addr") is None and it.get("action") == "no_addr", str(it))
    check("DD2：提示里说明了每个查询地址的问题", "HTTP 500" in it.get("message", "") or "不是外网地址" in json.dumps(it, ensure_ascii=False), str(it))

    # IPv6：临时 dummy 网卡上放 ULA、文档地址、已弃用地址和一个真正的全局地址
    dummy_down()
    sh(f"ip link add {DUMMY} type dummy && ip link set {DUMMY} up && sysctl -qw net.ipv6.conf.{DUMMY}.disable_ipv6=0")
    for a in ("fd00:1::5/64", "2001:db8:1::9/64", "2409:8a00:1:2::dead/64 preferred_lft 0", "2409:8a00:1:2::1/64"):
        sh(f"ip -6 addr add {a.split()[0]} dev {DUMMY} nodad {' '.join(a.split()[1:])}")
    try:
        s, b = p.call("POST", "/api/wan/save", {"mode": "dhcp", "iface": DUMMY, "use_dns": True, "send_hostname": False})
        check(f"DD2：测试面板里临时把 WAN 存成 {DUMMY}（只保存不应用）", s == 200, f"{s} {b}")
        c6 = cfg(five())
        c6["entries"][0].update(ipv4=False, ipv6=True)
        save(p, c6)
        it = preview_item(p, c6, "cf", "v6")
        check("DD2：IPv6 只取全局地址（跳过 fe80::、fd00::/7、文档地址、已弃用地址）", it.get("addr") == "2409:8a00:1:2::1", str(it))
        check("DD2：预览显示 AAAA 记录现在的值和要做的改动", it.get("record") == "2409:8a00:9::1" and it.get("action") == "update", str(it))
        r = update_now(p, "cf")
        check("DD2：立即更新 AAAA 记录成功", [x["result"] for x in r] == ["updated"] and records()["cf|home.example.com|AAAA"] == "2409:8a00:1:2::1",
              str(r))
        sh(f"ip -6 addr del 2409:8a00:1:2::1/64 dev {DUMMY}")
        it = preview_item(p, c6, "cf", "v6")
        check("DD2：只剩非全局地址时报“没有全局 IPv6 地址”，不会拿别的凑数", it.get("addr") is None and "全局 IPv6" in (it.get("addr_note") or ""), str(it))
    finally:
        dummy_down()
        s, _ = p.call("POST", "/api/wan/save", PPPOE)
        check(f"DD2：删掉 {DUMMY}，测试面板的 WAN 改回 PPPoE", s == 200 and sh(f"ip link show {DUMMY}")[0] != 0, str(s))
        save(p, cfg(five()))


# ───────────── DD3 五家服务商 ─────────────


def actions(reqs: list[dict], who: str) -> list:
    return [r.get("action") for r in reqs if r["who"] == who]


def section_dd3(p: P) -> None:
    s, _ = save(p, cfg(five(source="external")))
    before = records()
    t = time.time()
    res = {n: update_now(p, n) for n in PROVIDERS}
    check("DD3：五家「立即更新一次」都成功", all([x["result"] for x in r] == ["updated"] for r in res.values()),
          json.dumps(res, ensure_ascii=False)[:600])
    rec = records()
    want = {"cf|home.example.com|A", "ali|home.example.cn|A", "tc|home.example.net|A", "duck|myhome.duckdns.org|A", "custom|home.example.org|A"}
    check("DD3：五家的目标记录都改成了检测到的地址", all(rec.get(k) == EXT for k in want), str({k: rec.get(k) for k in want}))
    untouched = {k: v for k, v in before.items() if k not in want}
    check("DD3：其他记录一条都没碰（www、AAAA 等）", all(rec[k] == v for k, v in untouched.items()),
          str({k: (v, rec[k]) for k, v in untouched.items() if rec[k] != v}))
    reqs = [r for r in requests_since(t) if r["who"] in PROVIDERS]
    check("DD3：假服务商收到的每个请求都通过了验签 / 令牌校验", reqs and all(r.get("sig") for r in reqs),
          str([(r["who"], r.get("action"), r.get("sig")) for r in reqs if not r.get("sig")]))
    cf_upd = [r for r in reqs if r["who"] == "cf" and r.get("action") == "update"]
    check("DD3：Cloudflare 先查区域、再查记录、最后只 PATCH 这一条的 content",
          actions(reqs, "cf") == ["zones", "list", "update"] and cf_upd[0].get("fields") == ["content"] and "json" in (cf_upd[0].get("ctype") or ""),
          str(actions(reqs, "cf")))
    check("DD3：阿里云先 DescribeSubDomainRecords、再 UpdateDomainRecord（HMAC-SHA1 签名、时间戳、随机数都对）",
          actions(reqs, "ali") == ["DescribeSubDomainRecords", "UpdateDomainRecord"], str(actions(reqs, "ali")))
    tc_mod = [r for r in reqs if r["who"] == "tc" and r.get("action") == "ModifyRecord"]
    check("DD3：DNSPod 先 DescribeRecordList、再 ModifyRecord（TC3-HMAC-SHA256 签名对，保留原线路「默认」）",
          actions(reqs, "tc") == ["DescribeRecordList", "ModifyRecord"] and tc_mod[0].get("line") == "默认" and tc_mod[0].get("line_id") == "0",
          str(actions(reqs, "tc")))
    duck = [r for r in reqs if r["who"] == "duck"]
    check("DD3：DuckDNS 一次请求，明确带上 ip 和 verbose", len(duck) == 1 and duck[0].get("ip") == EXT and duck[0].get("verbose") == "true", str(duck))
    cu = [r for r in reqs if r["who"] == "custom"]
    check("DD3：自定义 URL 一次请求，占位符替换正确，用关键字 good 判定成功", len(cu) == 1 and cu[0].get("name") == "home.example.org" and cu[0].get("ip") == EXT,
          str(cu))

    # 再更新一次：记录已经对了，不改
    t = time.time()
    r = update_now(p, "cf")
    check("DD3：记录已经是这个地址时只查询、不修改", [x["result"] for x in r] == ["unchanged"] and "update" not in actions(requests_since(t), "cf"), str(r))

    # 记录不存在：报错，不创建
    c = cfg(five(source="external"))
    for e in c["entries"][:3]:
        e["host"] = "nope"
    save(p, c)
    t = time.time()
    res = {n: update_now(p, n) for n in ("cf", "ali", "tc")}
    reqs = requests_since(t)
    check("DD3：服务商那边没有这条记录时报错并提示先去建好", all(r[0]["result"] == "failed" and "不会自动创建" in r[0]["message"] for r in res.values()),
          json.dumps(res, ensure_ascii=False)[:500])
    check("DD3：记录不存在时没有发出任何修改 / 创建请求", not [r for r in reqs if r.get("action") in ("update", "UpdateDomainRecord", "ModifyRecord")]
          and not any("nope" in k for k in records()), str([r.get("action") for r in reqs]))
    save(p, cfg(five(source="external")))


# ───────────── DD4 变化才更新 ─────────────

A_KEYS = {"cf": "cf|home.example.com|A", "ali": "ali|home.example.cn|A", "tc": "tc|home.example.net|A",
          "duck": "duck|myhome.duckdns.org|A", "custom": "custom|home.example.org|A"}


def wait_records(value: str, limit: int, keys=None) -> float | None:
    """等到这些记录都变成 value，返回用了多少秒"""
    t0 = time.time()
    keys = keys or list(A_KEYS.values())
    while time.time() - t0 < limit:
        rec = records()
        if all(rec.get(k) == value for k in keys):
            return time.time() - t0
        time.sleep(1)
    return None


def redial(old: str | None) -> str | None:
    """重启 ferrite-pppoe.service 重拨，直到拿到和原来不同的地址（最多 3 次）"""
    for i in range(3):
        sh("systemctl restart ferrite-pppoe.service", 60)
        for _ in range(15):  # 先等旧连接断开
            if fw.wan_addr() is None:
                break
            time.sleep(1)
        a = None
        for _ in range(60):
            time.sleep(1)
            a = fw.wan_addr()
            if a and a.startswith("10.64."):
                break
        if a and a != old:
            return a
        log(f"第 {i + 1} 次重拨后地址是 {a}，和原来一样，再拨一次")
    return None


def section_dd4(p: P) -> None:
    wan = fw.wan_addr()
    s, _ = save(p, cfg(five(source="wan", enabled=True)))
    took = wait_records(wan, 60)
    check("DD4：启用后台更新后，五条记录都改成 WAN 地址", s == 200 and took is not None, f"WAN={wan} 用时 {took}")
    t = time.time()
    log("DD4：地址不变，观察 75 秒（两个多检查周期）")
    time.sleep(75)
    reqs = requests_since(t, "provider")
    check("DD4：地址不变时 75 秒内没有调用任何服务商接口", not reqs, str([(r["who"], r.get("action")) for r in reqs][:10]))

    new = redial(wan)
    t_new = time.time()
    check("DD4：PPPoE 重拨后拿到新地址", bool(new), f"{wan} → {new}")
    if not new:
        return
    took = wait_records(new, 60)
    check("DD4：地址变化后 60 秒内五条记录都更新", took is not None, f"用时 {took if took is None else round(took, 1)} 秒")
    upd = [r for r in requests_since(t_new, "provider") if r.get("action") in ("update", "UpdateDomainRecord", "ModifyRecord")]
    check("DD4：每家只改了一次", sorted(r["who"] for r in upd) == sorted(PROVIDERS), str([r["who"] for r in upd]))
    _, h = p.call("GET", "/api/ddns/history?name=cf&limit=1")
    check("DD4：更新历史记下了新地址", bool(h) and h[0]["address"] == new and h[0]["result"] == "updated", str(h[:1]))


# ───────────── DD5 失败重试 ─────────────


def cf_host_cfg(host: str, token: str | None = None) -> dict:
    """只把 Cloudflare 那条改成另一个主机记录（目标变了 → 这条重新开始），其余照旧"""
    c = cfg(five(source="wan", enabled=True))
    c["entries"][0]["host"] = host
    if token:
        c["entries"][0]["provider"]["token"] = token
    return c


def wait_cf_attempts(t: float, n: int, limit: int) -> list[dict]:
    """等 Cloudflare 收到第 n 轮请求（每轮第一个请求是查区域）"""
    t0 = time.time()
    while time.time() - t0 < limit:
        zs = [r for r in requests_since(t, "cf") if r.get("action") == "zones" or r.get("injected")]
        if len(zs) >= n:
            return zs
        time.sleep(1)
    return [r for r in requests_since(t, "cf") if r.get("action") == "zones" or r.get("injected")]


def section_dd5(p: P) -> None:
    wan = fw.wan_addr()
    # 第 1 次 500，第 2 次超时，之后恢复
    set_fail("cf", "500", 1)
    t = time.time()
    save(p, cf_host_cfg("retry"))
    a = wait_cf_attempts(t, 1, 40)
    time.sleep(1)
    st = status_of(p, "cf")
    gap = (st.get("next_ms", 0) - st.get("last", {}).get("at_ms", 0)) / 1000
    check("DD5：服务商返回 500 → 记为失败，1 分钟后重试", len(a) == 1 and st.get("failures") == 1 and 55 <= gap <= 65, f"{len(a)} 次 {st.get('failures')} 间隔 {gap}")
    check("DD5：失败原因写清楚了", "HTTP 500" in st.get("last", {}).get("message", "") and "第 1 次失败" in st["last"]["message"], st.get("last", {}).get("message"))
    set_fail("cf", "timeout", 1)
    a = wait_cf_attempts(t, 2, 120)
    time.sleep(16)  # 等这次超时（客户端 15 秒）
    st = status_of(p, "cf")
    d1 = a[1]["t"] - a[0]["t"] if len(a) >= 2 else 0
    gap = (st.get("next_ms", 0) - st.get("last", {}).get("at_ms", 0)) / 1000
    check("DD5：第 2 次在约 1 分钟后（不早于 60 秒，不晚于 1 个检查周期）", 59 <= d1 <= 100, f"{d1:.0f} 秒")
    check("DD5：超时也记为失败，下次在 2 分钟后", st.get("failures") == 2 and 115 <= gap <= 125 and "超时" in st["last"]["message"],
          f"{st.get('failures')} {gap} {st.get('last', {}).get('message')}")
    took = wait_records(wan, 170, ["cf|retry.example.com|A"])
    a = wait_cf_attempts(t, 3, 5)
    d2 = a[2]["t"] - a[1]["t"] if len(a) >= 3 else 0
    st = status_of(p, "cf")
    check("DD5：服务商恢复后，按退避时间自动重试并更新成功", took is not None and st.get("failures") == 0 and st["last"]["result"] == "updated",
          f"第 3 次距第 2 次 {d2:.0f} 秒 {st.get('last')}")
    check("DD5：第 3 次在约 2 分钟后", 119 <= d2 <= 160, f"{d2:.0f} 秒")

    # 429：按 Retry-After 等
    set_fail("cf", "429", 1)
    t = time.time()
    save(p, cf_host_cfg("rl"))
    wait_cf_attempts(t, 1, 40)
    time.sleep(1)
    st = status_of(p, "cf")
    gap = (st.get("next_ms", 0) - st.get("last", {}).get("at_ms", 0)) / 1000
    check("DD5：服务商限流（429）时按它给的 Retry-After（90 秒）等待", 88 <= gap <= 92, f"{gap} {st.get('last', {}).get('message')}")
    took = wait_records(wan, 140, ["cf|rl.example.com|A"])
    check("DD5：限流结束后自动更新成功", took is not None, str(took))

    # 401/403：停下，不再重试；改密钥并保存后恢复
    set_fail("cf", "auth_leak", -1)
    t = time.time()
    save(p, cf_host_cfg("auth"))
    wait_cf_attempts(t, 1, 40)
    time.sleep(1)
    st = status_of(p, "cf")
    check("DD5：密钥无效（403）→ 停止自动重试并提示", st.get("stopped") is True and "已停止自动重试" in st.get("last", {}).get("message", ""),
          str(st.get("last")))
    log("DD5：观察 100 秒，确认不再重试")
    time.sleep(100)
    n = len(requests_since(t, "cf"))
    check("DD5：停下后 100 秒内没有再调用", n == 1, f"{n} 次")
    new_token = "cfE2E-new-" + secrets.token_hex(10)
    EXTRA_SECRETS.append(new_token)
    with Fake() as fs:
        fs["secrets"]["cf"] = new_token
        fs["fail"].pop("cf", None)
    save(p, cf_host_cfg("auth", token=new_token))
    took = wait_records(wan, 40, ["cf|auth.example.com|A"])
    st = status_of(p, "cf")
    check("DD5：改了密钥并保存后立即恢复更新", took is not None and st.get("stopped") is False, f"{took} {st.get('last')}")
    EXTRA_SECRETS.append(KEYS["cf"])  # 旧令牌也要继续搜
    KEYS["cf"] = new_token  # 之后的配置都用新令牌
    save(p, cfg(five(source="wan", enabled=True)))
    r = update_now(p, "cf")  # 换回 home 这条，核对一次（让状态和历史的“最近一次”是同一条）
    check("DD5：换回原来的记录后核对一次，记录本来就对", [x["result"] for x in r] == ["unchanged"], str(r))


# ───────────── DD6 脱敏 ─────────────


def raw_get(p: P, path: str) -> str:
    req = urllib.request.Request(fw.PANEL + path)
    try:
        with p.opener.open(req, timeout=60) as r:
            return r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.read().decode("utf-8", "replace")


def leaks(text: str) -> list[str]:
    return [s[:8] + "…" for s in all_secrets() if s and s in text]


def section_dd6(p: P, t_start: int) -> None:
    # 让自定义 URL 那家把收到的密钥原样写进报错里
    with Fake() as fs:
        fs["secrets"]["custom"] = "something-else"
    r = update_now(p, "custom")
    with Fake() as fs:
        fs["secrets"]["custom"] = KEYS["custom"]
    msg = r[0].get("message", "")
    check("DD6：服务商在报错里原样带回密钥 → 面板显示的原因里已打码", r[0].get("result") == "failed" and "badauth" in msg and not leaks(msg), msg)
    st = status_of(p, "custom")
    check("DD6：（顺带）401 让这条停止自动重试", st.get("stopped") is True, str(st.get("last")))
    r = update_now(p, "custom")
    st = status_of(p, "custom")
    check("DD6：（顺带）服务商恢复后点「立即更新」即恢复正常", [x["result"] for x in r] == ["updated"] and not st.get("stopped") and st.get("failures") == 0,
          str(r))
    _, h = p.call("GET", "/api/ddns/history?name=cf")
    auth = [x for x in h if "Authentication error" in x["message"]]
    check("DD6：Cloudflare 403 报错里带回的令牌在历史里已打码", bool(auth) and not leaks(json.dumps(h, ensure_ascii=False)), str(auth[:1]))

    places = {
        "接口响应（本次运行收到的全部）": "\n".join(RESPONSES),
        "审计导出 CSV": raw_get(p, "/api/logs/audit/export?format=csv&tz=480"),
        "审计导出 JSON": raw_get(p, "/api/logs/audit/export?format=json&tz=480"),
        "系统日志导出（Ferrite 面板来源）": raw_get(p, f"/api/logs/system/export?source=panel&priority=7&since_ms={t_start * 1000}&format=txt&tz=480"),
        "系统日志导出 JSON": raw_get(p, f"/api/logs/system/export?source=panel&priority=7&since_ms={t_start * 1000}&format=json&tz=480"),
        "systemd 日志（journalctl -u ferrite-panel）": panel_journal(t_start),
        "更新历史接口": raw_get(p, "/api/ddns/history?limit=100"),
        "状态接口": raw_get(p, "/api/ddns/status"),
    }
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    places["SQLite 数据库全部内容"] = "\n".join(con.iterdump())
    con.close()
    for root, _, files in os.walk(TEST_DATA):
        for f in files:
            path = os.path.join(root, f)
            if path != TOML and not f.endswith(".toml"):
                places[f"数据目录文件 {path[len(TEST_DATA) + 1:]}"] = open(path, "rb").read().decode("latin-1")
    for where, text in places.items():
        check(f"DD6：{where}里没有任何密钥", not leaks(text), str(leaks(text)))
    j = places["systemd 日志（journalctl -u ferrite-panel）"]
    raw = re.findall(r"Signature=|token=[^*\s]|Bearer [^*\s]|key=[^*\s]|Authorization:|/ali/\?|/custom/update\?", j)
    check("DD6：系统日志里没有完整请求地址和签名（Signature=、token=、Bearer 令牌、查询串）", not raw, str(raw[:5]))
    check("DD6：系统日志里有 DDNS 的更新记录（证明确实搜到了内容）", "DDNS「cf」" in j, "")
    s, b = p.call("GET", "/api/logs/audit?module=ddns&limit=50")
    acts = {i["action"] for i in b.get("items", [])}
    check("DD6：审计里有 DDNS 保存 / 立即更新 / 立即更新失败", {"ddns_saved", "ddns_update_now", "ddns_update_failed"} <= acts, str(acts))
    det = " ".join(i.get("detail") or "" for i in b.get("items", []) if i["action"] == "ddns_saved")
    check("DD6：审计里密钥改动只写“已修改”之类，没有原文", not leaks(det), det[:200])


# ───────────── DD7 状态 ─────────────


def section_dd7(p: P) -> None:
    wan = fw.wan_addr()
    _, st = p.call("GET", "/api/ddns/status")
    rec = records()
    reqs = requests_since(0, "provider")
    for e in st.get("entries", []):
        f = e["families"][0]
        hist = db_rows("SELECT at_ms, result FROM ddns_history WHERE entry = ? AND family = 'v4' ORDER BY id DESC LIMIT 1", (e["name"],))
        times = [r["t"] for r in reqs if r["who"] == e["name"]]
        ok = (f["addr"] == wan and f["record"] == rec[A_KEYS[e["name"]]] and f["failures"] == 0 and not f["stopped"] and f["next_ms"] == 0
              and f["last"] and f["last"]["result"] in ("updated", "unchanged") and (f["last"]["at_ms"], f["last"]["result"]) == hist[0]
              and any(abs(f["last"]["at_ms"] / 1000 - t) < 5 for t in times))
        check(f"DD7：「{e['name']}」状态里的地址、服务商记录、上次结果和时间与实际一致", ok,
              f"{f} 实际记录={rec[A_KEYS[e['name']]]} 历史={hist[:1]}")
    rows = db_rows("SELECT result, address FROM ddns_history WHERE entry = 'cf' ORDER BY id DESC")
    _, h = p.call("GET", "/api/ddns/history?name=cf&limit=100")
    check("DD7：历史列表与数据库一致（新的在前）", [(x["result"], x["address"]) for x in h] == rows[:100], f"{len(h)} vs {len(rows)}")
    check("DD7：历史里能看到失败和恢复", {"failed", "updated"} <= {x["result"] for x in h}, "")
    c = cfg(five(source="wan", enabled=True))
    save(p, cfg(c["entries"][:4]))
    _, h = p.call("GET", "/api/ddns/history?name=custom")
    check("DD7：删掉一条后，它的历史也清掉", h == [], str(h[:1]))
    save(p, c)


# ───────────── DD8 重启 ─────────────


def provider_lines() -> int:
    return len(requests_since(0, "provider"))


def prepare_dd8(p: P) -> None:
    """重启前：全部改成外部查询（地址固定，重启前后不变），等稳定后记下现场"""
    save(p, cfg(five(source="external", enabled=True)))
    took = wait_records(EXT, 60)
    check("DD8 准备：五条都改成外部查询并更新到固定地址", took is not None, str(took))
    time.sleep(35)
    state = {"toml": fp(TOML), "records": records(), "history": db_rows("SELECT COUNT(*) FROM ddns_history")[0][0],
             "state_rows": db_rows("SELECT COUNT(*) FROM ddns_state")[0][0], "provider_lines": provider_lines()}
    with open(STATE, "w") as f:
        json.dump(state, f)
    os.chmod(STATE, 0o600)
    log(f"重启前现场：{json.dumps({k: v for k, v in state.items() if k != 'records'})}")


def main_phase() -> None:
    open(fw.DETAIL, "w").close()
    if sh("ip netns list")[1].find("isp") < 0 or not (fw.wan_addr() or "").startswith("10.64."):
        raise RuntimeError("实验环境没就绪：需要 isp 命名空间和已拨通的 PPPoE（pppoe-wan 10.64.x）")
    t0 = int(time.time()) - 1
    tls_setup()
    fake_up(fresh=True)
    t = start_test_panel(fresh=True)
    p = login_fresh(t)
    log("测试面板已启动（一次性账号，密码只在内存里）")
    try:
        section_dd1(p)
        section_dd2(p)
        section_dd3(p)
        section_dd4(p)
        section_dd5(p)
        section_dd6(p, t0)
        section_dd7(p)
        prepare_dd8(p)
    finally:
        for who in PROVIDERS:
            set_fail(who, None)
        dummy_down()
        stop_test_panel()


def after_reboot_phase() -> None:
    open(fw.DETAIL, "a").close()
    log("──── DD8 重启后")
    st = json.load(open(STATE))
    with open(f"{FAKE_DIR}/state.json") as f:
        KEYS.update(json.load(f)["secrets"])  # 重启前那次运行的密钥
    check("DD8：ddns.toml 与重启前一致", fp(TOML) == st["toml"], f"{fp(TOML)} vs {st['toml']}")
    check("DD8：ddns.toml 权限仍是 0600", os.stat(TOML).st_mode & 0o777 == 0o600)
    check("DD8：更新历史和状态还在（数据库行数一致）",
          (db_rows("SELECT COUNT(*) FROM ddns_history")[0][0], db_rows("SELECT COUNT(*) FROM ddns_state")[0][0]) == (st["history"], st["state_rows"]))
    log("重建实验环境：运营商、局域网电脑、假上游 DNS、agent")
    sh(f"{LAB}/isp-up.sh", 60)
    sh(f"{LAB}/lan-up.sh", 30)
    sh(f"{LAB}/dns-lab.sh up", 30)
    wan = fw.wait_wan("pppoe", 90)
    check("DD8：PPPoE 自动重拨成功", bool(wan), f"WAN={wan}")
    fake_up(fresh=False)
    t = start_test_panel(fresh=False)
    log("测试面板已重启，观察 75 秒")
    time.sleep(75)
    reqs = requests_since(t)
    check("DD8：后台任务自动恢复（重启后在做外部查询）", any(r["who"] == "ip4" for r in reqs), str(len(reqs)))
    prov = [r for r in reqs if r["who"] in PROVIDERS]
    check("DD8：地址没变，重启后没有重复更新（没有调用服务商）", not prov, str([(r["who"], r.get("action")) for r in prov][:10]))
    check("DD8：服务商那边的记录与重启前一致", records() == st["records"])
    check("DD8：重启后没有新增历史（没有重复更新）", db_rows("SELECT COUNT(*) FROM ddns_history")[0][0] == st["history"])
    check("DD8：未登录看不到 DDNS 状态", fw.Panel().call("GET", "/api/ddns/status")[0] == 401)
    j = panel_journal(t)
    check("DD8：重启后的系统日志里没有失败、没有密钥", "更新失败" not in j and not leaks(j), str(leaks(j)))
    stop_test_panel()
    fake_down()
    sh(f"rm -rf {FAKE_DIR} {PANEL_CA}")
    os.remove(STATE)
    log("恢复：启动 agent 和你的面板（8080）")
    spec = importlib.util.spec_from_file_location("log_e2e", os.path.join(HERE, "log-e2e.py"))
    lg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lg)
    fw.DETAIL, fw.RESULT = f"{fw.HOME}/ddns-e2e.log", f"{fw.HOME}/ddns-e2e-result.txt"
    lg.start_agent_unit()
    sh(f"cd {REPO} && runuser -u lab -- env FERRITE_DATA_DIR={fw.USER_DATA} setsid ./target/debug/ferrite-panel "
       f"> /tmp/ferrite-panel-user.log 2>&1 < /dev/null &")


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
            sys.exit("用法：ddns-e2e.py main | after-reboot")
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果
        check("脚本意外中止", False, repr(e)[:400])
    fw.write_results("DD1～DD7" if phase == "main" else "DD8")
    log("全部完成")
