"""无网卡子机：用真实 nft、agent 和 Docker Engine 核对防火墙新规则、容器直达、加固运行和外部容器采样。
只在子机内部的网络命名空间之间收发，不接入宿主网络。结果以 `APPS:` 开头输出到控制台。"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import tarfile
import time

if not __debug__ or os.getuid() != 0 or not Path("/opt/ferrite-boot-lab").exists() or \
        "ferrite.apps=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("仅限应用实验子机")
assert {p.name for p in Path("/sys/class/net").iterdir()} <= {"lo", "br-lan"}


def say(*a):
    print("APPS:", *a, flush=True)


def api(op, **values):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(110)
        sock.connect("/run/ferrite/agent.sock")
        sock.sendall((json.dumps(dict(op=op, **values)) + "\n").encode())
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile() as f:
            return json.loads(f.readline())


def run(*args, ns=None, check=True):
    cmd = (["ip", "netns", "exec", ns] if ns else []) + list(args)
    return sp.run(cmd, check=check, capture_output=True, text=True, timeout=60).stdout.strip()


def docker(*args):
    return sp.check_output(["docker", *args], text=True, timeout=60).strip()


def apply(reload, decision="confirm"):
    r = api("apply", request_id=secrets.randbelow(2**50), writes=[], reload=reload)
    assert r["status"] == "applied", r
    assert api(decision, change_id=r["change_id"])["status"] in ("confirmed", "rolled_back")


def change(services):
    s = api("read_docker")["state"]
    plan = dict(before=s["config"], after=dict(services=services), lan=s["lan"], epoch=s["epoch"])
    reload = dict(kind="docker", plan=plan)
    r = api("preflight", writes=[], reload=reload)
    failed = [v["detail"] for v in r["checks"] if v["outcome"] == "fail"]
    assert not failed, failed
    apply(reload)


def serve(ns, port, tag):
    code = ("import socket\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
            f"s.bind(('0.0.0.0',{port}));s.listen()\nwhile True:\n c,_=s.accept();c.recv(64);c.sendall(b'{tag}');c.close()")
    sp.Popen(["ip", "netns", "exec", ns, "python3", "-c", code])


def reach(ns, host, port):
    """能连上就返回对端回的前几个字节（HTTP 服务回状态行），否则 None"""
    code = (f"import socket;s=socket.create_connection(('{host}',{port}),timeout=3);s.settimeout(3);"
            "s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n');print(s.recv(24).decode(errors='replace').split('\\r')[0] or 'open')")
    r = sp.run(["ip", "netns", "exec", ns, "python3", "-c", code], capture_output=True, text=True, timeout=15)
    return r.stdout.strip() if r.returncode == 0 else None


def netns(ns, host_if, host_ip, peer_ip, bridge=None):
    run("ip", "netns", "add", ns)
    run("ip", "link", "add", host_if, "type", "veth", "peer", "name", "p0", "netns", ns)
    if bridge:
        run("ip", "link", "set", host_if, "master", bridge)
    else:
        run("ip", "addr", "add", host_ip + "/24", "dev", host_if)
    run("ip", "link", "set", host_if, "up")
    for args in (["ip", "addr", "add", peer_ip + "/24", "dev", "p0"], ["ip", "link", "set", "p0", "up"],
                 ["ip", "link", "set", "lo", "up"], ["ip", "route", "add", "default", "via", host_ip]):
        run(*args, ns=ns)


# ───────── 防火墙：真实 nft 加载与新规则行为 ─────────
for _ in range(60):
    if Path("/run/ferrite/agent.sock").exists() and api("ping")["status"] == "pong":
        break
    time.sleep(1)
netns("pc", "lan0", "192.168.50.1", "192.168.50.10", bridge="br-lan")
netns("pc2", "lan1", "192.168.50.1", "192.168.50.11", bridge="br-lan")
netns("ext", "wan0", "198.51.100.1", "198.51.100.2")
netns("trust", "trust0", "10.99.0.1", "10.99.0.2")
netns("fwd", "fwd0", "10.98.0.1", "10.98.0.2")
serve("pc", 80, "pc")
serve("ext", 8081, "ext")
serve("trust", 7000, "trusted")
serve("fwd", 7001, "fwd")
serve("pc2", 80, "pc2")


def bridged():
    """同一 br-lan 下两台设备互访；Docker 会全局打开 bridge-nf-call-iptables，二层转发也要过 forward 链"""
    knob = Path("/proc/sys/net/bridge/bridge-nf-call-iptables")
    return reach("pc", "192.168.50.11", 80), knob.read_text().strip() if knob.exists() else "无 br_netfilter"
# 转发口按设计可去任何地方（含信任口）；`br-*` 通配同时命中 br-lan，核对它不会放开局域网到信任口
spec = dict(trusted_ifaces=["trust0"], allow_wan_ping=False, forward_ifaces=["fwd0", "br-*"],
            forwards=[dict(proto="tcp", external_port=8081, internal_ip="192.168.50.10", internal_port=80)])
r = api("preflight", writes=[], reload=dict(kind="firewall", spec=spec))
assert not [c for c in r["checks"] if c["outcome"] == "fail"], r
apply(dict(kind="firewall", spec=spec))
table = run("nft", "list", "table", "inet", "ferrite")
assert "fib daddr type local" in table and 'iifname "br-*" iifname != @trusted_ifs' in table and \
    'iifname "br-lan" oifname "br-lan" accept' in table, table
say("nft 加载通过", run("nft", "--version"), "ip_forward", Path("/proc/sys/net/ipv4/ip_forward").read_text().strip())
time.sleep(1)
results = {
    "外网→本机 8081 改送局域网": reach("ext", "198.51.100.1", 8081),
    "局域网→外网主机 8081 不被改送": reach("pc", "198.51.100.2", 8081),
    "转发口→信任口": reach("fwd", "10.99.0.2", 7000),
    "转发口→外网": reach("fwd", "198.51.100.2", 8081),
    "外网→转发口": reach("ext", "10.98.0.2", 7001),
    "局域网→信任口（br-* 通配命中 br-lan）": reach("pc", "10.99.0.2", 7000),
}
say("防火墙行为", json.dumps(results, ensure_ascii=False), "局域网互访", bridged())
assert results == {"外网→本机 8081 改送局域网": "pc", "局域网→外网主机 8081 不被改送": "ext", "转发口→信任口": "trusted",
                   "转发口→外网": "ext", "外网→转发口": None, "局域网→信任口（br-* 通配命中 br-lan）": None}, results
assert bridged()[0] == "pc2"

# ───────── Docker 26：按默认参数启动，核对局域网能否直达容器 ─────────
Path("/var/lib/docker").mkdir(exist_ok=True)
with open("/tmp/engine", "w") as log:
    proc = sp.Popen(["dockerd", "--storage-driver=vfs", "--group=root"], stdout=log, stderr=log)
for _ in range(80):
    if proc.poll() is not None:
        print(Path("/tmp/engine").read_text()[-2000:])
        raise RuntimeError("Docker 启动失败")
    if Path("/run/docker.sock").exists() and api("read_docker").get("state", {}).get("version"):
        break
    time.sleep(1)
say("Engine", docker("version", "-f", "{{.Server.Version}}"), "FORWARD", run("iptables", "-S", "FORWARD").splitlines()[0])
after = bridged()
say("Docker 启动后局域网互访", after)
assert after == ("pc2", "1"), after
with tarfile.open("/tmp/image.tar", "w") as f:
    for app in ("bin/busybox", "bin/sh", "bin/httpd", "usr/bin/id", "bin/touch", "bin/cat"):
        f.add("/opt/static", arcname=app)
cmd = 'CMD ["/bin/sh","-c","/bin/httpd -p 9090; exec /bin/httpd -f -p 8080"]'
digest = docker("import", "--change", cmd, "/tmp/image.tar", "labapp:1").split(":")[-1]
outside = docker("create", "--name", "ferrite-outside", "labapp:1")
a = dict(image="labapp:1", digest=digest, running=True, revision=1, network="lab", port=18090, target=8080,
         volume="", mount="", memory=128, cpu=30, restart=False, environment={"TZ": "UTC"})
change({"demo": a})
ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "ferrite-demo")
time.sleep(1)
direct = {
    "局域网→主网发布端口": reach("pc", "192.168.50.1", 18090),
    "局域网→容器 IP 发布目标端口": reach("pc", ip, 8080),
    "局域网→容器 IP 未发布端口": reach("pc", ip, 9090),
    "外网→容器 IP 发布目标端口": reach("ext", ip, 8080),
    "外网→容器 IP 未发布端口": reach("ext", ip, 9090),
}
say("容器直达", ip, json.dumps(direct, ensure_ascii=False))
assert direct["局域网→主网发布端口"] and not direct["外网→容器 IP 发布目标端口"] and \
    not direct["外网→容器 IP 未发布端口"], direct

# ───────── 加固运行与外部容器采样 ─────────
change({"demo": a, "hard": dict(a, port=0, target=0, hardened=True)})
assert docker("inspect", "-f", "{{.HostConfig.ReadonlyRootfs}} {{.Config.User}}", "ferrite-hard") == "true 65534:65534"
assert docker("exec", "ferrite-hard", "/usr/bin/id", "-u") == "65534"
assert sp.run(["docker", "exec", "ferrite-hard", "/bin/touch", "/root-write"], capture_output=True).returncode != 0
docker("exec", "ferrite-hard", "/bin/touch", "/tmp/ok")
assert "nosuid" in docker("inspect", "-f", "{{json .HostConfig.Tmpfs}}", "ferrite-hard")
hip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "ferrite-hard")
say("加固运行通过", "只读根目录、/tmp 可写、UID 65534", "httpd", reach("pc", hip, 8080))
r = api("docker_sample", container=outside)
assert r["status"] == "error", r
cid = next(c["id"] for c in api("read_docker")["state"]["containers"] if c["managed"])
assert api("docker_sample", container=cid)["status"] == "docker_sample"
say("外部容器采样被拒，受管容器正常")
change({})
assert docker("inspect", "-f", "{{.Id}}", "ferrite-outside") == outside
say("PASS 防火墙、局域网互访、容器直达记录、加固运行和采样范围")
