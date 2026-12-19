"""仅由临时 Debian 子机中的 guest-boot-check.py 调用。"""
import json
from pathlib import Path
import subprocess as sp
import time

EMPTY = {"routes": []}
STATIC = dict(target="10.77.0.0/16", gateway="192.0.2.2", source=None, priority=None)
ROUTES = {"routes": [
    STATIC,
    dict(target="10.77.0.0/24", gateway="192.0.2.3", source="192.0.2.64/26", priority=20),
    dict(target="10.77.0.9/32", gateway="192.0.2.2", source="192.0.2.81", priority=10),
]}
CHANGED = {"routes": [dict(STATIC, gateway="192.0.2.3")]}
RECORD = Path("/var/lib/ferrite/agent-routing.json")
FILES = [Path(p) for p in ("/etc/ferrite/routing.nft",
                           "/etc/systemd/network/21-ferrite-lan-bridge.network.d/40-ferrite-routing.conf",
                           "/etc/systemd/system/ferrite-firewall.service.d/40-ferrite-routing.conf")]
# 两端都拥有同一个测试目的地址。应答中携带实际接收网关和所见的源 IP。
SERVER = """
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('10.77.0.9',3388))
print('ready',flush=True)
while True:
    data,peer=s.recvfrom(100)
    s.sendto((sys.argv[1]+' '+peer[0]).encode(),peer)
"""
CLIENT = """
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(5)
s.bind((sys.argv[1],0))
s.sendto(b'route',('10.77.0.9',3388))
print(s.recvfrom(100)[0].decode())
"""


def test(stage, api, run, probe, require, main_status, baseline):
    require(Path("/opt/ferrite-boot-lab").is_file() and "ferritelab.routing=1" in Path("/proc/cmdline").read_text(),
            "禁止在路由实验子机外执行")
    sources = ["192.0.2.81", "192.0.2.82", "192.0.2.161"]
    for src in sources:
        run("ip", "-n", "home", "addr", "add", src + "/24", "dev", "pc0")
    service = run("systemctl", "show", "-p", "InvocationID", "ferrite-guest.service")

    def state():
        s = api("read_routing", "routing")["state"]
        require(s["lan"] == "192.0.2.1/24" and not s["simulated"], "主网或执行端状态异常")
        return s

    def change(before, after, request, mode="confirm"):
        p = dict(writes=[], reload=dict(kind="routing", plan=dict(lan="192.0.2.1/24", before=before, after=after)))
        checks = api("preflight", "preflight", **p)["checks"]
        failed = any(c["outcome"] == "fail" for c in checks)
        if mode == "conflict":
            require(failed, "外部冲突未被拒绝")
            return
        require(checks and not failed, f"路由预检失败 {checks}")
        result = api("apply", "applied", request_id=request, **p)
        if mode == "timeout":
            require(28000 <= result["deadline_ms"] - int(time.time()*1000) <= 31000, "超时窗口异常")
            for _ in range(55):
                time.sleep(1)
                status = api("status", "status")
                if status["pending"] is None and not status["busy"]:
                    break
            last = status["last"]
            require(last["request_id"] == request and last["kind"] == "rolled_back_timeout" and last["clean"],
                    "确认超时未正确恢复")
        else:
            api(mode, "confirmed" if mode == "confirm" else "rolled_back", change_id=result["change_id"])
        require(api("status", "status")["pending"] is None, "路由待确认状态残留")

    def check():
        s = state()
        require(s["active"] and s["config"] == ROUTES, "路由配置或执行状态不匹配")
        for source, gateway in zip(sources, ["branch2", "branch3", "branch2"]):
            received = run("ip", "netns", "exec", "home", "python3", "-c", CLIENT, source)
            require(received == gateway + " " + source, f"来源、优先级或下一跳不符 {received}")
        path = run("ip", "-4", "route", "get", "1.1.1.1", "from", sources[0], "iif", "br-lan")
        require("dev wan0" in path, "未命中时默认出口变化")
        require("dev wan0" in run("ip", "-4", "route", "get", "10.77.0.9"), "路由器自身被分流")
        probe("visitor", "10.77.0.9", False)
        probe("visitor", "1.1.1.1", True)
        require(main_status() == baseline, "主网服务或队列变化")
        require(run("systemctl", "show", "-p", "InvocationID", "ferrite-guest.service") == service, "访客服务重启")
        print("LAB: 静态路由、源网段、单 IP 优先级、源地址保留、未命中与访客隔离通过", flush=True)

    servers = []
    try:
        for name in ["branch2", "branch3"]:
            proc = sp.Popen(["ip", "netns", "exec", name, "python3", "-u", "-c", SERVER, name],
                            text=True, stdout=sp.PIPE)
            servers.append(proc)
            require(proc.stdout.readline().strip() == "ready", "模拟下游网关启动失败")
        if stage == 1:
            require(state()["config"] == EMPTY and not RECORD.exists(), "存在旧路由状态")
            run("ip", "-4", "rule", "add", "priority", "20010", "from", "192.0.2.199", "lookup", "main")
            try:
                change(EMPTY, ROUTES, 4400, "conflict")
            finally:
                run("ip", "-4", "rule", "del", "priority", "20010", "from", "192.0.2.199", "lookup", "main")
            change(EMPTY, ROUTES, 4401)
            check()
            change(ROUTES, CHANGED, 4402, "rollback_now")
            check()
            print("LAB: 优先级冲突拒绝、手动退回通过", flush=True)
            change(ROUTES, CHANGED, 4403, "timeout")
            check()
            print("LAB: 30 秒超时退回通过", flush=True)
        else:
            check()
            change(ROUTES, EMPTY, 4404)
            require(state()["config"] == EMPTY and not RECORD.exists() and all(not p.exists() for p in FILES),
                    "停用未清理路由文件")
            require("fr_routes" not in run("nft", "list", "table", "inet", "ferrite"), "路由链仍在")
            require("dev wan0" in run("ip", "-4", "route", "get", "10.77.0.9", "from", sources[1], "iif", "br-lan"),
                    "停用后仍命中分流")
            require(main_status() == baseline, "路由停用影响主网")
            print("LAB: 路由冷启动恢复与停用通过", flush=True)
    finally:
        for proc in servers:
            proc.terminate()
            proc.wait(timeout=5)
