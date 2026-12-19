"""在无网卡子机用静态 BusyBox 创建离线测试镜像，验证真实 Engine 和 agent。"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess as sp
import time
import tarfile

if not __debug__ or os.getuid()!=0 or not Path("/opt/ferrite-boot-lab").exists() or "ferrite.apps=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("仅限应用实验子机")
assert {p.name for p in Path("/sys/class/net").iterdir()} <= {"lo","br-lan"}


def api(op, **values):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(110)
        sock.connect("/run/ferrite/agent.sock")
        sock.sendall((json.dumps(dict(op=op,**values))+"\n").encode())
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile() as f:
            return json.loads(f.readline())


def status():
    r=api("read_docker")
    assert r["status"]=="docker",r.get("message")
    return r["state"]


def docker(*args):
    return sp.check_output(["docker",*args],text=True,timeout=60).strip()


def change(services,decision="confirm"):
    s=status()
    plan=dict(before=s["config"],after=dict(services=services),lan=s["lan"],epoch=s["epoch"])
    args=dict(writes=[],reload=dict(kind="docker",plan=plan))
    r=api("preflight",**args)
    assert r["status"]=="preflight",r.get("message")
    failed=[v["detail"] for v in r["checks"] if v["outcome"]=="fail"]
    if decision=="reject":
        assert failed
        return
    assert not failed,failed
    r=api("apply",request_id=secrets.randbelow(2**50),**args)
    assert r["status"]=="applied",r
    if decision=="timeout":
        for _ in range(80):
            time.sleep(1)
            if not api("status")["pending"]:
                break
        assert api("status")["last"]["clean"]
    else:
        assert api(decision,change_id=r["change_id"])["status"] in ("confirmed","rolled_back")


Path("/var/lib/docker").mkdir(exist_ok=True)
with open("/tmp/engine","w") as log:
    proc=sp.Popen(["dockerd","--storage-driver=vfs","--group=root","--ip-forward=false"],stdout=log,stderr=log)
for _ in range(80):
    if proc.poll() is not None:
        print(Path("/tmp/engine").read_text()[-2000:])
        raise RuntimeError("Docker 启动失败")
    if Path("/run/docker.sock").exists() and status()["version"]:
        break
    time.sleep(1)
print("APPS: Engine",status()["version"],docker("compose","version","--short"))
with tarfile.open("/tmp/image.tar","w") as f:
    for app in ("bin/busybox","bin/sh","bin/sleep","bin/httpd","usr/bin/id","bin/df","bin/cat"):
        f.add("/opt/static",arcname=app)
digest=docker("import","--change",'CMD ["/bin/sh","-c","echo ready private-test; exec /bin/httpd -f -p 8080"]',"/tmp/image.tar","labapp:1").split(":")[-1]
outside=docker("create","--name","ferrite-outside","labapp:1")
a=dict(image="labapp:1",digest=digest,running=True,revision=1,network="lab",port=18090,target=8080,
       volume="demo",mount="/data",memory=128,cpu=30,restart=False,environment={"TZ":"UTC"})
change({"outside":a},"reject")
with socket.socket() as sock:
    sock.bind(("0.0.0.0",18090))
    change({"demo":a},"reject")
print("APPS: 外部容器保护和端口冲突通过")
change({"demo":a})
s=status()
cid=next(c["id"] for c in s["containers"] if c["managed"])
v=api("docker_action",task=dict(action="restart",container=cid))
assert v["status"]=="docker_result",v
assert docker("inspect","-f","{{.Id}}","ferrite-demo")==cid
v=api("docker_sample",container=cid)
assert "private-test" not in str(v) and "ready" in str(v),v
print("APPS: 日志脱敏和统计通过")
v=api("docker_action",task=dict(action="terminal",container=cid,command="identity"))
assert v.get("summary")=="UID 65534",v
docker("exec",cid,"/bin/sh","-c","echo data > /data/marker")
change({"demo":dict(a,running=False)})
v=api("docker_action",task=dict(action="copy_volume",source="demo",destination="backup"))
assert v["status"]=="docker_result",v
change({"demo":dict(a,volume="backup")})
assert docker("exec","ferrite-demo","/bin/cat","/data/marker")=="data"
print("APPS: 受限诊断、停机复制和换卷恢复通过")
change({},"timeout")
assert docker("exec","ferrite-demo","/bin/cat","/data/marker")=="data"
change({})
assert Path("/var/lib/docker/volumes/ferrite-demo/_data/marker").exists()
assert api("docker_action",task=dict(action="remove_network",name="lab"))["status"]=="docker_result"
assert not any(n["managed"] for n in status()["networks"])
assert docker("inspect","-f","{{.Id}}","ferrite-outside")==outside
print("APPS: PASS 超时退回、卸载保留数据和外部容器不变")
