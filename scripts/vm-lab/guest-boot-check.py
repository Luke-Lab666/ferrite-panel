"""只在无外部网卡的临时 Debian 子机中运行。通过真实 agent 验证应用与冷启动。"""
import json
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time
import traceback

GUEST = dict(port="lan0", wan="wan0", vlan=33, gateway="192.168.77.1", prefix=24,
             start="192.168.77.20", end="192.168.77.50", dns="1.1.1.1")
STATE = Path("/var/lib/ferrite/agent-guest.json")
RECORD = Path("/var/lib/ferrite/lab-first.json")
DHCP = "ferrite-guest.service"
LINK = "ferrite-guest-link.service"
MAIN = ["systemd-networkd.service", "ferrite-firewall.service", "ferrite-agent.service", "ferrite-dnsmasq.service"]


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def run(*args):
    return sp.check_output(args, text=True, timeout=30).strip()


def api(op, expected, **kw):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(90)
        sock.connect("/run/ferrite/agent.sock")
        sock.sendall((json.dumps(dict(op=op, **kw)) + "\n").encode())
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile() as response:
            data = json.loads(response.readline())
    require(data["status"] == expected, f"{op} 请求失败 {data}")
    return data


def change(enable, request):
    before, after = (None, GUEST) if enable else (GUEST, None)
    payload = dict(writes=[], reload=dict(kind="guest", plan=dict(before=before, after=after)))
    checks = api("preflight", "preflight", **payload)["checks"]
    require(checks and not any(c["outcome"] == "fail" for c in checks), f"预检 {checks}")
    result = api("apply", "applied", request_id=request, **payload)
    api("confirm", "confirmed", change_id=result["change_id"])
    require(api("status", "status")["pending"] is None, "存在未确认变更")


def active(name):
    return sp.run(["systemctl", "is-active", "--quiet", name], timeout=10).returncode == 0


def lease(ns, dev, first, last, router, dns):
    path = Path("/run/lab-lease")
    path.unlink(missing_ok=True)
    run("ip", "netns", "exec", ns, "busybox", "udhcpc", "-q", "-n", "-t", "5", "-T", "2",
        "-i", dev, "-s", "/opt/lease.sh")
    addr, gw, resolver = path.read_text().split()
    require(addr.rsplit(".", 1)[0] == router.rsplit(".", 1)[0] and first <= int(addr.split(".")[-1]) <= last
            and gw == router and resolver == dns, "DHCP 地址、网关或 DNS 错误")
    run("ip", "-n", ns, "addr", "replace", addr + "/24", "dev", dev)
    run("ip", "-n", ns, "route", "replace", "default", "via", gw, "dev", dev)
    return addr


def probe(ns, target, allow):
    result = sp.run(["ip", "netns", "exec", ns, "ping", "-q", "-W", "2", "-c", "1", target],
                    stdout=sp.DEVNULL, timeout=8)
    require(result.returncode == (0 if allow else 1), f"{ns} 回显检查失败 {target} 返回 {result.returncode}")


def main_status():
    for service in MAIN:
        require(active(service), service + " 未正常运行")
    probe("home", "192.0.2.1", True)
    probe("home", "1.1.1.1", True)
    return (run("systemctl", "show", "-p", "InvocationID", *MAIN), run("tc", "qdisc", "show", "dev", "wan0"))


def main(stage):
    require(not Path("/sys/class/net/enp0s1").exists(), "管理接口不应出现")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(api("status", "status")["pending"] is None, "待确认变更未清理")
    home = lease("home", "pc0", 20, 50, "192.0.2.1", "1.1.1.1")
    baseline = main_status()
    if stage == 1:
        require(not RECORD.exists() and not STATE.exists(), "首轮已有状态")
        require(api("read_guest", "guest")["state"]["config"] is None, "初始访客网络已启用")
        change(True, 3301)
        RECORD.write_text(json.dumps(dict(boot=boot, saved=STATE.read_text())))
        print("LAB: 真实 agent 预检、应用、确认通过", flush=True)
    else:
        previous = json.loads(RECORD.read_text())
        require(boot != previous["boot"] and STATE.read_text() == previous["saved"], "启动或持久化异常")
        print("LAB: 已核实新的内核启动标识与原配置", flush=True)
    for _ in range(20):
        if active(DHCP) and active(LINK):
            break
        time.sleep(.5)
    live = api("read_guest", "guest")["state"]
    require(not live["simulated"] and live["config"] == GUEST and live["active"], "执行端未核实完整访客状态")
    require(run("systemctl", "is-enabled", DHCP) == "enabled", "未设置开机启动")
    require(run("systemctl", "show", "-p", "NRestarts", "--value", DHCP) == "0", "访客 DHCP 异常重启")
    require("09-ferrite-guest.network" in run("networkctl", "--no-pager", "status", "fg-guest"), "networkd 配置未匹配")
    require(Path("/sys/class/net/fg-guest/ifalias").read_text().strip() == "ferrite-guest-v1", "归属标记不匹配")
    addr = lease("visitor", "tag33", 20, 50, "192.168.77.1", "1.1.1.1")
    probe("visitor", "1.1.1.1", True)
    probe("visitor", "192.168.77.1", False)
    probe("visitor", home, False)
    probe("home", addr, False)
    require(main_status() == baseline, "主网服务或队列变更")
    print("LAB: networkd 自动配置、双 DHCP、模拟上网、双向隔离与主网稳定性通过", flush=True)
    if "ferritelab.routing=1" in Path("/proc/cmdline").read_text():
        import lab_routing
        lab_routing.test(stage, api, run, probe, require, main_status, baseline)
    if stage == 2:
        change(False, 3302)
        require(not STATE.exists() and not Path("/sys/class/net/fg-guest").exists(), "访客状态或接口残留")
        require(not active(DHCP) and not active(LINK), "停用后服务仍在运行")
        require("ferrite_guest" not in run("nft", "list", "tables"), "访客表残留")
        require("ferrite-guest-v1" not in run("nft", "list", "table", "inet", "ferrite"), "主表仍有访客规则")
        require(main_status() == baseline, "停用影响主网服务或队列")
        print("LAB: 停用确认、服务与规则清理通过", flush=True)
    run("sync")
    print(f"LAB: PASS {stage}", flush=True)


if __name__ == "__main__":
    stage_arg = re.search(r"\bferritelab\.stage=([12])\b", Path("/proc/cmdline").read_text())
    if not stage_arg or not Path("/opt/ferrite-boot-lab").is_file() or sys.flags.optimize:
        sys.exit("拒绝在实验子机之外执行")
    try:
        main(int(stage_arg[1]))
    except Exception:
        traceback.print_exc()
        print("LAB: FAIL", flush=True)
        if "ferritelab.routing=1" in Path("/proc/cmdline").read_text():
            for args in [["ip","-4","-N","rule","show"], ["ip","-4","-N","route","show","table","all"]]:
                sp.run(args)
        sp.run(["journalctl", "--no-pager", "-b", "-n", "50", "-u", DHCP, "-u", LINK,
                "-u", "ferrite-agent", "-u", "systemd-networkd", "-u", "ferrite-firewall", "-u", "ferrite-dnsmasq"])
        sys.exit(1)
