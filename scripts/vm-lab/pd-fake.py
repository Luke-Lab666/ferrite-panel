#!/usr/bin/env python3
"""假的运营商 DHCPv6 服务器（只发前缀委派 IA_PD），只在实验虚拟机的 isp 命名空间里以 root 运行。

- 监听 UDP 547，自动加入所有 ppp* 网卡上的 ff02::1:2 组播（重拨后网卡重建也会重新加入）。
- 发什么前缀由状态文件决定，每收到一个请求都重新读：
    {"pd": "2001:db8:10:10::/60"}   发这个前缀（/56、/60、/64 都行）
    {"pd": null}                    不发前缀（IA_PD 里回 NoPrefixAvail），模拟运营商不给 PD
- 不分配单个地址：IA_NA 一律回 NoAddrsAvail（很多运营商只给前缀）。
- 给出前缀后像真实 BNG 一样加回程路由：ip -6 route replace <前缀> via <客户端链路本地地址> dev pppX。
- 前缀换了的话，续租时把客户端带来的旧前缀以寿命 0 一起回给它（RFC 8415 18.3.4）。
- 每个请求记一行 JSON 到日志文件。

用法：pd-fake.py <状态文件> <日志文件> [端口]   （端口默认 547，本地自测时可换）
"""

from __future__ import annotations

import ipaddress
import json
import os
import select
import socket
import struct
import subprocess
import sys
import time

SOLICIT, ADVERTISE, REQUEST, CONFIRM, RENEW, REBIND, REPLY, RELEASE, DECLINE, INFO_REQ = 1, 2, 3, 4, 5, 6, 7, 8, 9, 11
NAMES = {1: "solicit", 3: "request", 4: "confirm", 5: "renew", 6: "rebind", 8: "release", 9: "decline", 11: "info-request"}
OPT_CLIENTID, OPT_SERVERID, OPT_IA_NA, OPT_STATUS, OPT_PREF, OPT_DNS, OPT_IA_PD, OPT_IAPREFIX = 1, 2, 3, 13, 7, 23, 25, 26
ST_NOADDRS, ST_NOPREFIX, ST_NOBINDING = 2, 6, 3
SERVER_DUID = struct.pack("!HH", 3, 1) + bytes.fromhex("020000000547")  # DUID-LL，固定
DNS = [ipaddress.IPv6Address("2001:db8:ffff::53")]
PREFERRED, VALID, T1, T2 = 3600, 7200, 1800, 2880
GROUP = socket.inet_pton(socket.AF_INET6, "ff02::1:2")


def opt(code: int, data: bytes) -> bytes:
    return struct.pack("!HH", code, len(data)) + data


def parse_opts(b: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 4 <= len(b):
        code, n = struct.unpack("!HH", b[i:i + 4])
        out.append((code, b[i + 4:i + 4 + n]))
        i += 4 + n
    return out


def status(code: int, msg: str) -> bytes:
    return opt(OPT_STATUS, struct.pack("!H", code) + msg.encode())


def iaprefix(net: ipaddress.IPv6Network, pref: int, valid: int) -> bytes:
    return opt(OPT_IAPREFIX, struct.pack("!IIB", pref, valid, net.prefixlen) + net.network_address.packed)


def client_prefixes(ia_body: bytes) -> list[ipaddress.IPv6Network]:
    """客户端在 IA_PD 里带来的前缀（续租时会带上它手里的）"""
    nets = []
    for code, d in parse_opts(ia_body[12:]):
        if code == OPT_IAPREFIX and len(d) >= 25:
            nets.append(ipaddress.IPv6Network((ipaddress.IPv6Address(d[9:25]), d[8]), strict=False))
    return nets


def read_state(path: str) -> ipaddress.IPv6Network | None:
    try:
        with open(path) as f:
            pd = json.load(f).get("pd")
        return ipaddress.IPv6Network(pd) if pd else None
    except (OSError, ValueError):
        return None


def build_reply(msg: bytes, pd: ipaddress.IPv6Network | None) -> tuple[bytes | None, str | None]:
    """返回 (回包, 实际给出的前缀)。不认识或不该回的返回 (None, None)"""
    mtype, xid = msg[0], msg[1:4]
    opts = parse_opts(msg[4:])
    cid = next((d for c, d in opts if c == OPT_CLIENTID), None)
    if cid is None:
        return None, None
    sid = next((d for c, d in opts if c == OPT_SERVERID), None)
    if mtype in (REQUEST, RENEW, RELEASE, DECLINE) and sid != SERVER_DUID:
        return None, None  # 发给别的服务器的
    out_type = ADVERTISE if mtype == SOLICIT else REPLY
    body = opt(OPT_CLIENTID, cid) + opt(OPT_SERVERID, SERVER_DUID)
    if mtype == SOLICIT:
        body += opt(OPT_PREF, b"\xff")
    given = None
    if mtype == RELEASE:
        return bytes([out_type]) + xid + body + status(0, "released"), None
    if mtype == INFO_REQ:
        return bytes([out_type]) + xid + body + opt(OPT_DNS, b"".join(a.packed for a in DNS)), None
    if mtype == CONFIRM:
        # 只确认地址（我们不发地址），按 RFC 回 NotOnLink 之外的“无绑定”
        return bytes([out_type]) + xid + body + status(ST_NOBINDING, "no addresses"), None
    for code, d in opts:
        if code == OPT_IA_NA and len(d) >= 12:
            body += opt(OPT_IA_NA, d[:4] + struct.pack("!II", 0, 0) + status(ST_NOADDRS, "no addresses, prefix only"))
        if code == OPT_IA_PD and len(d) >= 12:
            iaid = d[:4]
            if pd is None:
                inner = status(ST_NOPREFIX, "no prefix available")
                body += opt(OPT_IA_PD, iaid + struct.pack("!II", 0, 0) + inner)
            else:
                inner = iaprefix(pd, PREFERRED, VALID)
                for old in client_prefixes(d):
                    if old != pd:
                        inner += iaprefix(old, 0, 0)  # 旧前缀作废
                body += opt(OPT_IA_PD, iaid + struct.pack("!II", T1, T2) + inner)
                given = str(pd)
    body += opt(OPT_DNS, b"".join(a.packed for a in DNS))
    return bytes([out_type]) + xid + body, given


def join_ppp(sock: socket.socket, joined: dict[str, int]) -> None:
    now = {n: i for i, n in socket.if_nameindex() if n.startswith("ppp")}
    for name, idx in now.items():
        if joined.get(name) != idx:
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, GROUP + struct.pack("@I", idx))
                joined[name] = idx
            except OSError:
                pass  # 网卡还没有链路本地地址，下一轮再试
    for name in [n for n in joined if n not in now]:
        del joined[name]


def main() -> None:
    state, logf = sys.argv[1], sys.argv[2]
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 547
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("::", port))
    joined: dict[str, int] = {}
    while True:
        if port == 547:
            join_ppp(sock, joined)
        r, _, _ = select.select([sock], [], [], 1.0)
        if not r:
            continue
        msg, src = sock.recvfrom(4096)
        if len(msg) < 4 or msg[0] not in NAMES:
            continue
        pd = read_state(state)
        reply, given = build_reply(msg, pd)
        ifname = ""
        if len(src) >= 4 and src[3]:
            try:
                ifname = socket.if_indextoname(src[3])
            except OSError:
                pass
        if reply is not None:
            sock.sendto(reply, (src[0], src[1], 0, src[3] if len(src) >= 4 else 0))
        if given and ifname.startswith("ppp") and msg[0] in (REQUEST, RENEW, REBIND):
            ll = src[0].split("%")[0]
            subprocess.run(["ip", "-6", "route", "replace", given, "via", ll, "dev", ifname], check=False)
        with open(logf, "a") as f:
            f.write(json.dumps({"t": round(time.time(), 3), "type": NAMES[msg[0]], "if": ifname, "src": src[0],
                                "pd": given, "replied": reply is not None}) + "\n")


if __name__ == "__main__":
    if os.environ.get("PD_FAKE_SELFTEST") != "1" and os.geteuid() != 0:
        sys.exit("请用 root 运行（在 isp 命名空间里）")
    main()
