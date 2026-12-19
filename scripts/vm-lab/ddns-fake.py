#!/usr/bin/env python3
"""DDNS 实测用的假服务商（只在实验虚拟机的 isp 命名空间里运行，HTTPS，测试专用自签证书）。

一个进程扮演五家：路径前缀 /cf（Cloudflare v4）、/ali（阿里云云解析 RPC）、/tc（腾讯云 API 3.0 DNSPod）、
/duck（DuckDNS）、/custom（自定义 URL），另有外部查询 /ip4 /ip4-bad /ip4-private /ip4-down。
阿里云和腾讯云的签名按官方文档的算法在这里独立重算（不调用 Ferrite 的代码），对不上就按官方的错误码拒绝。

状态放在 <目录>/state.json，测试脚本和本进程都用 <目录>/lock 加锁后读改写：
  secrets  测试脚本生成的一次性密钥（cf / ali_id / ali / tc_id / tc / duck / custom）
  records  "服务商|完整域名|类型" → 值；不在里面 = 记录不存在
  fail     服务商 → {"mode": "500" | "timeout" | "auth_leak" | "429", "left": 次数（-1 = 一直）}
  ext      外部查询路径 → 返回内容（null = 返回 500）
收到的每个请求追加到 <目录>/requests.jsonl（不写密钥原文，只写验签结果）。

用法：ddns-fake.py <监听地址> <端口> <证书> <私钥> <状态目录>
"""

from __future__ import annotations

import base64
import calendar
import fcntl
import hashlib
import hmac
import json
import os
import ssl
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ADDR, PORT, CERT, KEY, DIR = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
STATE, LOCK, LOG = f"{DIR}/state.json", f"{DIR}/lock", f"{DIR}/requests.jsonl"
SEEN_NONCES: set[str] = set()


class Locked:
    """加锁读写 state.json"""

    def __enter__(self):
        self.fd = open(LOCK, "a")
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        self.st = json.load(open(STATE))
        return self.st

    def __exit__(self, *exc):
        tmp = STATE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.st, f, ensure_ascii=False)
        os.replace(tmp, STATE)
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        self.fd.close()


def log_req(entry: dict) -> None:
    entry["t"] = round(time.time(), 3)
    with open(LOG, "a") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def rid(key: str) -> str:
    """记录 ID：由键算出，固定不变"""
    return hashlib.sha1(key.encode()).hexdigest()[:8]


# ───────────── 官方签名算法（独立实现） ─────────────


def pe(s: str) -> str:
    """阿里云的百分号编码：RFC 3986，只保留 A-Z a-z 0-9 - _ . ~"""
    return urllib.parse.quote(s, safe="-_.~")


def aliyun_sig(params: dict[str, str], secret: str) -> str:
    canon = "&".join(f"{pe(k)}={pe(v)}" for k, v in sorted(params.items()))
    to_sign = f"GET&{pe('/')}&{pe(canon)}"
    return base64.b64encode(hmac.new((secret + "&").encode(), to_sign.encode(), hashlib.sha1).digest()).decode()


def tc3_auth(sid: str, skey: str, host: str, ts: int, payload: str, ctype: str) -> str:
    date = time.strftime("%Y-%m-%d", time.gmtime(ts))
    canon = f"POST\n/\n\ncontent-type:{ctype}\nhost:{host}\n\ncontent-type;host\n{hashlib.sha256(payload.encode()).hexdigest()}"
    scope = f"{date}/dnspod/tc3_request"
    to_sign = f"TC3-HMAC-SHA256\n{ts}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    k = hmac.new(f"TC3{skey}".encode(), date.encode(), hashlib.sha256).digest()
    k = hmac.new(k, b"dnspod", hashlib.sha256).digest()
    k = hmac.new(k, b"tc3_request", hashlib.sha256).digest()
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"TC3-HMAC-SHA256 Credential={sid}/{scope}, SignedHeaders=content-type;host, Signature={sig}"


def find(st: dict, who: str, name: str, typ: str) -> tuple[str, str | None]:
    key = f"{who}|{name}|{typ}"
    return key, st["records"].get(key)


def by_id(st: dict, who: str, record_id: str) -> str | None:
    for k in st["records"]:
        if k.startswith(who + "|") and rid(k) == record_id:
            return k
    return None


def js(status: int, obj) -> tuple[int, str, str]:
    return status, "application/json", json.dumps(obj, ensure_ascii=False)


def cloudflare(st, method, path, q, h, body, rec):
    if h.get("authorization") != f"Bearer {st['secrets']['cf']}":
        rec["sig"] = False
        return js(403, {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]})
    rec["sig"] = True
    parts = path.split("/")  # ['', 'cf', 'zones', ...]
    if method == "GET" and parts[2:] == ["zones"]:
        rec["action"] = "zones"
        zones = {k.split("|")[1].split(".", 1)[-1] for k in st["records"] if k.startswith("cf|")}
        return js(200, {"success": True, "result": [{"id": "z-" + q["name"]}] if q.get("name") in zones else []})
    if method == "GET" and len(parts) == 5 and parts[4] == "dns_records":
        rec.update(action="list", type=q.get("type"), name=q.get("name"))
        key, v = find(st, "cf", q.get("name", ""), q.get("type", ""))
        ok = parts[3] == "z-" + q.get("name", "").split(".", 1)[-1]
        return js(200, {"success": True, "result": [{"id": rid(key), "type": q["type"], "name": q["name"], "content": v}] if v and ok else []})
    if method == "PATCH" and len(parts) == 6 and parts[4] == "dns_records":
        key = by_id(st, "cf", parts[5])
        data = json.loads(body or "{}")
        rec.update(action="update", key=key, value=data.get("content"), fields=sorted(data), ctype=h.get("content-type"))
        if not key:
            return js(404, {"success": False, "errors": [{"code": 81044, "message": "Record does not exist."}]})
        st["records"][key] = data.get("content")
        return js(200, {"success": True, "result": {"id": parts[5], "content": data.get("content")}})
    return js(404, {"success": False, "errors": [{"code": 7003, "message": "No route"}]})


def aliyun(st, method, path, q, h, body, rec):
    params = {k: v for k, v in q.items() if k != "Signature"}
    sig_ok = q.get("Signature") == aliyun_sig(params, st["secrets"]["ali"]) and q.get("AccessKeyId") == st["secrets"]["ali_id"]
    ts = calendar.timegm(time.strptime(q.get("Timestamp", "1970-01-01T00:00:00Z"), "%Y-%m-%dT%H:%M:%SZ"))
    fresh = abs(time.time() - ts) < 900 and q.get("SignatureNonce") not in SEEN_NONCES
    SEEN_NONCES.add(q.get("SignatureNonce", ""))
    rec.update(sig=sig_ok and fresh, action=q.get("Action"), type=q.get("Type"))
    if not sig_ok:
        return js(400, {"Code": "SignatureDoesNotMatch", "Message": "Specified signature is not matched with our calculation."})
    if not fresh:
        return js(400, {"Code": "SignatureNonceUsed", "Message": "nonce used or timestamp expired"})
    if q.get("Action") == "DescribeSubDomainRecords":
        rec["name"] = q.get("SubDomain")
        key, v = find(st, "ali", q.get("SubDomain", ""), q.get("Type", ""))
        recs = [{"RecordId": rid(key), "RR": q["SubDomain"].split(".")[0], "Type": q["Type"], "Value": v, "Line": "default"}] if v else []
        return js(200, {"TotalCount": len(recs), "DomainRecords": {"Record": recs}})
    if q.get("Action") == "UpdateDomainRecord":
        key = by_id(st, "ali", q.get("RecordId", ""))
        rec.update(key=key, value=q.get("Value"))
        if not key or key.split("|")[1].split(".")[0] != q.get("RR") or key.split("|")[2] != q.get("Type"):
            return js(400, {"Code": "DomainRecordNotBelongToUser", "Message": "The DNS record does not belong to the user."})
        if st["records"][key] == q.get("Value"):
            return js(400, {"Code": "DomainRecordDuplicate", "Message": "The DNS record already exists."})
        st["records"][key] = q.get("Value")
        return js(200, {"RecordId": q["RecordId"]})
    return js(400, {"Code": "InvalidParameter", "Message": "bad action"})


def tc_err(code: str, msg: str):
    return js(200, {"Response": {"Error": {"Code": code, "Message": msg}, "RequestId": "fake"}})


def dnspod(st, method, path, q, h, body, rec):
    try:
        ts = int(h.get("x-tc-timestamp", "0"))
    except ValueError:
        ts = 0
    want = tc3_auth(st["secrets"]["tc_id"], st["secrets"]["tc"], h.get("host", ""), ts, body, h.get("content-type", ""))
    data = json.loads(body or "{}")
    action = h.get("x-tc-action")
    sig_ok = method == "POST" and h.get("authorization") == want and abs(time.time() - ts) < 300 and h.get("x-tc-version") == "2021-03-23"
    rec.update(sig=sig_ok, action=action, type=data.get("RecordType"), host=h.get("host"), ctype=h.get("content-type"))
    if not sig_ok:
        return tc_err("AuthFailure.SignatureFailure", "The provided credentials could not be validated.")
    if action == "DescribeRecordList":
        name = f"{data.get('Subdomain')}.{data.get('Domain')}"
        rec["name"] = name
        key, v = find(st, "tc", name, data.get("RecordType", ""))
        if not v:
            return tc_err("ResourceNotFound.NoDataOfRecord", "记录列表为空。")
        r = {"RecordId": int(rid(key), 16), "Name": data["Subdomain"], "Type": data["RecordType"], "Value": v, "Line": "默认", "LineId": "0"}
        return js(200, {"Response": {"RecordCountInfo": {"TotalCount": 1}, "RecordList": [r], "RequestId": "fake"}})
    if action == "ModifyRecord":
        key = next((k for k in st["records"] if k.startswith("tc|") and int(rid(k), 16) == data.get("RecordId")), None)
        rec.update(key=key, value=data.get("Value"), line=data.get("RecordLine"), line_id=data.get("RecordLineId"))
        if not key or key != f"tc|{data.get('SubDomain')}.{data.get('Domain')}|{data.get('RecordType')}" or data.get("RecordLine") != "默认":
            return tc_err("InvalidParameter.RecordIdInvalid", "记录编号错误。")
        st["records"][key] = data.get("Value")
        return js(200, {"Response": {"RecordId": data["RecordId"], "RequestId": "fake"}})
    return tc_err("InvalidAction", "bad action")


def duckdns(st, method, path, q, h, body, rec):
    ok = q.get("token") == st["secrets"]["duck"]
    rec.update(sig=ok, action="update", name=q.get("domains"), ip=q.get("ip"), ipv6=q.get("ipv6"), verbose=q.get("verbose"))
    key4, v4 = find(st, "duck", f"{q.get('domains')}.duckdns.org", "A")
    if not ok or v4 is None or path != "/duck/update":
        return 200, "text/plain", "KO"
    if q.get("ip"):
        st["records"][key4] = q["ip"]
    if q.get("ipv6"):
        st["records"][f"duck|{q.get('domains')}.duckdns.org|AAAA"] = q["ipv6"]
    return 200, "text/plain", f"OK\n{q.get('ip', '')}\n{q.get('ipv6', '')}\nUPDATED"


def custom(st, method, path, q, h, body, rec):
    data = json.loads(body) if method == "POST" and body.strip().startswith("{") else q
    ok = data.get("key") == st["secrets"]["custom"]
    rec.update(sig=ok, action="update", name=data.get("host"), ip=data.get("ip"), ctype=h.get("content-type"))
    if not ok:
        # 故意把收到的密钥原样带回来，检查面板会不会打码
        return 401, "text/plain", f"badauth: key {data.get('key')} rejected"
    st["records"][f"custom|{data.get('host')}|{'AAAA' if ':' in data.get('ip', '') else 'A'}"] = data.get("ip")
    return 200, "text/plain", f"good {data.get('ip')}"


HANDLERS = {"cf": cloudflare, "ali": aliyun, "tc": dnspod, "duck": duckdns, "custom": custom}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # 访问日志写到 requests.jsonl，这里不重复
        pass

    def reply(self, status: int, ctype: str, text: str, extra: dict | None = None) -> None:
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self) -> None:
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        h = {k.lower(): v for k, v in self.headers.items()}
        body = self.rfile.read(int(h.get("content-length", "0") or 0)).decode("utf-8", "replace")
        who = u.path.strip("/").split("/")[0]
        rec = {"who": who, "method": self.command, "path": u.path}
        extra, delay = {}, 0
        with Locked() as st:
            if who.startswith("ip"):
                v = st["ext"].get(u.path)
                status, ctype, text = (500, "text/plain", "oops") if v is None else (200, "text/plain", v)
            elif who in HANDLERS:
                fail = st["fail"].get(who)
                if fail and fail.get("left", 0) != 0:
                    fail["left"] -= 1 if fail["left"] > 0 else 0
                    rec["injected"] = fail["mode"]
                    if fail["mode"] == "timeout":
                        delay, (status, ctype, text) = 25, (500, "text/plain", "late")
                    elif fail["mode"] == "429":
                        status, ctype, text = js(429, {"success": False, "errors": [{"code": 971, "message": "Please wait and consider throttling your request speed"}]})
                        extra["Retry-After"] = "90"
                    elif fail["mode"] == "auth_leak" and who == "cf":
                        got = h.get("authorization", "")
                        status, ctype, text = js(403, {"success": False, "errors": [{"code": 10000, "message": f"Authentication error: {got} is not valid"}]})
                    else:
                        status, ctype, text = 500, "text/html", "<html>500 Internal Server Error</html>"
                else:
                    status, ctype, text = HANDLERS[who](st, self.command, u.path, q, h, body, rec)
            else:
                status, ctype, text = 404, "text/plain", "not found"
        rec["status"] = status
        log_req(rec)
        if delay:
            time.sleep(delay)
        try:
            self.reply(status, ctype, text, extra)
        except OSError:
            pass  # 对方已超时断开

    do_GET = do_POST = do_PATCH = do_PUT = handle_any


if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv = ThreadingHTTPServer((ADDR, PORT), H)
    srv.daemon_threads = True
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
