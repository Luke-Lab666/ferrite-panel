"""只由 traffic-panel.py 在已验证隔离的实验空间内调用。"""
import json
import socket
import subprocess
from pathlib import Path


def verify(api, client, wan, wait_for, ipc):
    def sample():
        return api("firewall/rule-stats")

    def find(report, chain, tag):
        return next(row for row in report["rows"] if row["chain"] == chain and row["tag"] == tag)

    def peer(pid, *args):
        return ["nsenter", "-t", pid, "-n", *args]

    def rejected(chain):
        rules = json.loads(subprocess.check_output(["nft", "-j", "-t", "list", "table", "inet", "ferrite"]))
        for row in rules["nftables"]:
            r = row.get("rule", {})
            if r.get("chain") == chain and r.get("comment") == "fr1:default":
                return r["expr"][0]["counter"]
        raise AssertionError("缺少默认拒绝计数器")

    def net(pid):
        return Path(f"/proc/{pid}/ns/net").readlink()

    assert len({net(client), net(wan), net("self")}) == 3
    for pid in [client, wan]:
        assert subprocess.check_output(peer(pid, "ip", "-o", "link", "show"), text=True).count("peer0@") == 1
    before = sample()
    assert before["enabled"] and not before["simulated"]
    assert find(before, "forward", "lan")["packets"] >= 2
    assert find(before, "input", "open udp 41002")["packets"] == 0
    receiver = subprocess.Popen(peer(client, "python3", "-u", "-c", """
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('192.0.2.2',42001))
s.settimeout(5)
print('ready')
for i in range(2):
    assert s.recv(32)==b'ferrite'
"""), stdout=subprocess.PIPE)
    try:
        assert receiver.stdout.readline() == b"ready\n"
        # 临时接口启动后可能还有 IPv6 控制报文。逐个发包，分别核实内核增量。
        def blocked(chain, host, size):
            old = rejected(chain)
            subprocess.run(peer(wan, "python3", "-c", """
import socket,sys
host=sys.argv[1]
s=socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET,socket.SOCK_DGRAM)
s.sendto(b'ferrite',(host,41999))
""", host), check=True, timeout=6)
            now = rejected(chain)
            assert now["packets"] == old["packets"]+1 and now["bytes"] == old["bytes"]+size, (chain, old, now)

        blocked("input", "198.51.100.1", 35)
        blocked("input", "2001:db8:2::1", 55)
        blocked("forward", "192.0.2.2", 35)
        blocked("forward", "2001:db8:1::2", 55)
        subprocess.run(peer(wan, "python3", "-c", """
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for port in [41001,42000,42000]:
    s.sendto(b'ferrite', ('198.51.100.1',port))
"""), check=True, timeout=6)
        assert receiver.wait(timeout=6) == 0
    finally:
        if receiver.poll() is None:
            receiver.kill()
            receiver.wait()
    dnat = "dnat udp 42000 192.0.2.2:42001"
    wait_for(lambda: sample()["at"] > before["at"])
    after = sample()
    for chain, tag, packets, size in [
        ("input", "open udp 41001", 1, 35), ("input", "open udp 41002", 0, 0),
        ("prerouting", dnat, 1, 35), ("forward", "target udp 192.0.2.2:42001", 2, 70),
    ]:
        row = find(after, chain, tag)
        assert row["today"] == {"packets": packets, "bytes": size}, (chain, tag, row["today"])
    totals = after["days"][-1]
    for chain in ("input", "forward"):
        row = find(after, chain, "default")
        old = find(before, chain, "default")
        assert row["today"]["packets"] >= 2 and row["today"]["bytes"] >= 90
        for field in ("packets", "bytes"):
            assert row["today"][field] == row[field] - old[field]
            assert totals[chain][field] == row["today"][field] + find(after, chain, "invalid")["today"][field]
    assert totals["dnat"]["packets"] == 1
    print("通过双栈入站与转发拒绝、独立端口、同一连接两包仅一次 DNAT 首包命中", flush=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(ipc))
        s.sendall(b'{"op":"read_current_firewall"}\n')
        s.shutdown(socket.SHUT_WR)
        snapshot = json.loads(s.makefile("rb").readline())
    live = snapshot["live"]
    assert live.startswith("table inet ferrite {")
    assert live.count('comment "fr1:') == len(before["rows"])
    assert live.count('counter packets ') == len(before["rows"])
    restore = "table inet ferrite\ndelete table inet ferrite\n" + live
    subprocess.run(["nft", "-c", "-f", "-"], input=restore, text=True, check=True)
    subprocess.run(["nft", "-f", "/etc/ferrite/firewall.nft"], check=True)
    wait_for(lambda: sample()["at"] > after["at"])
    fresh = sample()
    reloaded = find(fresh, "prerouting", dnat)
    assert reloaded["packets"] == 0 and reloaded["today"]["packets"] == 1
    subprocess.run(["nft", "-f", "-"], input=restore, text=True, check=True)
    wait_for(lambda: sample()["at"] > fresh["at"])
    restored = find(sample(), "prerouting", dnat)
    assert restored["packets"] == 1 and restored["today"]["packets"] == 1
    print("通过重载和内核快照恢复，累计值未重复", flush=True)
    return 1
