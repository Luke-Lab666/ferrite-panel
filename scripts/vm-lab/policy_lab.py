"""仅由 traffic-panel.py 在封闭的实验网络调用。只向命名空间内的固定测试对端发包。"""
from pathlib import Path
import json
import os
import subprocess
import sys
import time


def verify(api, client, mac, password, wait_for):
    assert os.readlink('/proc/self/ns/net') != os.environ["ORIGINAL_NET"]
    assert {p.name for p in Path("/sys/class/net").iterdir()} == {"lo", "lan0", "wan0", "br-lan"}

    def run(*cmd):
        return subprocess.check_output(cmd, timeout=8, text=True)

    def probe(dst, allowed):
        r = subprocess.run(["nsenter", "-t", client, "-n", "ping", "-q", "-W", "1", "-c", "1", dst],
                           stdout=subprocess.DEVNULL, timeout=5)
        assert r.returncode == (0 if allowed else 1), "转发行为不符合预期"

    def state():
        return api("policy/status")

    def plan(rules, cake=0):
        cfg = {"wan": "wan0" if rules or cake else "", "cake_mbps": cake, "rules": rules}
        saved = api("policy/save", {"revision": state()["draft"]["revision"], "config": cfg})
        return api("policy/preview", {"revision": saved["revision"]})

    def apply(p, keep=True):
        assert p["id"], p["checks"]
        result = api("policy/apply", {"acknowledge": True, "password": password, "preview_id": p["id"]})
        if result["status"] != "applied":
            print("执行异常", result["status"], result.get("rolled_back"), result.get("message"))
            print("队列类型", [(r.get("kind"),r.get("handle"),r.get("options",{}).get("bandwidth"))
                              for r in json.loads(run("tc","-j","qdisc","show","dev","wan0")) if r.get("root")])
            raise RuntimeError("策略未生效")
        assert state()["pending"]["change_id"] == result["change_id"]
        if keep:
            api("policy/confirm", {"change_id": result["change_id"]})
            assert state()["last"]["kind"] == "confirmed"

    def packets():
        data = json.loads(run("nft", "-j", "list", "table", "inet", "ferrite_qos"))["nftables"]
        return {r["rule"]["chain"]: expr["counter"]["packets"] for r in data if "rule" in r
                for expr in r["rule"]["expr"] if "counter" in expr}

    def burst(dest):
        script = """import socket,sys
target=sys.argv[1]
s=socket.socket(socket.AF_INET6 if ':' in target else socket.AF_INET,socket.SOCK_DGRAM)
for _ in range(1800): s.sendto(bytes(1200),(target,39457))
"""
        run("nsenter", "-t", client, "-n", sys.executable, "-c", script, dest)

    def counted():
        return next(r for r in api()["rows"] if r["mac"] == mac)["today"]["up"]

    base = {"mac": mac, "up": 1, "down": 2, "quota": None, "window": None}
    assert not state()["live"]["active"]
    p = plan([base])
    assert "ferrite_qos" not in run("nft", "list", "tables")
    apply(p)
    burst("198.51.100.2")
    assert packets()["u0"] > 0
    time.sleep(0.8)
    burst("2001:db8:2::2")
    assert packets()["u0"] > 0
    time.sleep(0.8)
    probe("192.0.2.1", True)
    print("通过双栈上行限速、下行链及管理入口保护", flush=True)
    # 覆盖当前本地分钟的跨夜禁用时段，保留另一端一分钟的非禁用区。
    minute = int((time.time() + 28800) % 86400 // 60)
    start, end = (720, 719) if minute not in range(715, 725) else (1200, 1199)
    restricted = dict(base, window={"days": 127, "start": start, "end": end})
    apply(plan([restricted]), keep=False)
    probe("198.51.100.2", False)
    probe("2001:db8:2::2", False)
    probe("192.0.2.1", True)
    wait_for(lambda: state()["pending"] is None, 40)
    status = state()
    assert status["last"]["kind"] == "rolled_back_timeout" and status["last"]["clean"]
    probe("198.51.100.2", True)
    probe("2001:db8:2::2", True)
    print("通过跨夜禁网、30 秒超时退回、IPv4 和 IPv6 转发恢复", flush=True)
    wait_for(lambda: api()["fresh"], 25)
    quota = dict(base, up=0, down=0, quota={"monthly": False, "mib": 1, "action": "block"})
    apply(plan([quota]))
    burst("198.51.100.2")
    wait_for(lambda: counted() >= 1048576, 28)
    wait_for(lambda: state()["exceeded"] == [mac])
    wait_for(lambda: 'limit rate' not in run("nft", "list", "table", "inet", "ferrite_qos")
             and 'counter packets' in run("nft", "list", "table", "inet", "ferrite_qos"))
    probe("198.51.100.2", False)
    probe("2001:db8:2::2", False)
    probe("192.0.2.1", True)
    print("通过累计配额自动拦截与双栈断网", flush=True)
    apply(plan([]))
    assert "ferrite_qos" not in run("nft", "list", "tables")
    probe("198.51.100.2", True)
    probe("2001:db8:2::2", True)
    print("通过停用策略并保留原有转发", flush=True)
    # 外部队列由测试夹具创建，程序必须拒绝覆盖，夹具只删除自己创建的句柄。
    run("tc", "qdisc", "add", "dev", "wan0", "root", "handle", "44:", "fq_codel")
    assert not plan([], 20)["id"]
    assert "fq_codel 44:" in run("tc", "qdisc", "show", "dev", "wan0")
    run("tc", "qdisc", "del", "dev", "wan0", "root", "handle", "44:")
    print("通过外部队列冲突保护", flush=True)
    apply(plan([], 20))
    assert "cake f384:" in run("tc", "qdisc", "show", "dev", "wan0")
    assert state()["live"]["active"]
    apply(plan([]))
    assert "cake f384:" not in run("tc", "qdisc", "show", "dev", "wan0")
    assert "noqueue" in run("tc", "qdisc", "show", "dev", "wan0")
    print("通过 CAKE 出口挂载及清理", flush=True)
