"""Debian 13 arm64 实验机在独立网络空间运行实际 amd64 包，复核旧库、会话与新装。"""
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time

base = Path.cwd()
if (not __debug__ or os.getuid()!=0 or len(sys.argv)!=3 or base.parent!=Path.home() or
        not re.fullmatch(r"ferrite-release\.[a-zA-Z0-9]{8}",base.name) or base.stat().st_mode&0o077 or
        os.uname().machine!="aarch64" or not Path("/etc/debian_version").read_text().startswith("13.") or
        os.environ.get("FERRITE_LAB_PARENT_NET") in (None,os.readlink("/proc/self/ns/net")) or
        any(not re.fullmatch(r"0\.1\.0\+[0-9a-f]{7,12}",v) for v in sys.argv[1:])):
    raise SystemExit("仅限普通实验用户创建的独立网络与用户命名空间")
interfaces = sp.check_output(["ip","-j","link"],text=True)
assert [d["ifname"] for d in json.loads(interfaces)]==["lo"]
assert int(Path("/proc/self/uid_map").read_text().split()[1])!=0
sp.run(["ip","link","set","lo","up"],check=True)
os.umask(0o077)
runner=[base/"usertools/usr/bin/qemu-x86_64","-cpu","qemu64","-L",base/"usertools/usr/x86_64-linux-gnu"]


def call(path, body=None, cookie=None):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1",18080,timeout=30)) as conn:
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        conn.request("POST" if body is not None else "GET","/api/"+path,json.dumps(body) if body is not None else None,headers)
        r=conn.getresponse()
        return r.status,r.getheader("Set-Cookie","").split(";")[0],json.loads(r.read())


@contextlib.contextmanager
def start(version, directory):
    root=directory/"root"
    root.mkdir(exist_ok=True)
    sock=directory/"agent.sock"
    password=directory/"initial-password"
    env=dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin",HOME=str(directory),FERRITE_AGENT_FAKE="1",
             FERRITE_AGENT_ROOT=str(root),FERRITE_AGENT_SOCKET=str(sock),FERRITE_LISTEN="127.0.0.1:18080",
             FERRITE_DATA_DIR=str(directory/"panel"),FERRITE_INITIAL_PASSWORD_FILE=str(password))
    package=base/"deliver"/f"ferrite-{version}-amd64"
    sp.run(["sha256sum","--quiet","-c","SHA256SUMS"],cwd=package,check=True)
    processes=[]
    try:
        for name in ["ferrite-agent","ferrite-panel"]:
            processes.append(sp.Popen([*runner,package/"bin"/name],env=env,stdin=sp.DEVNULL,
                                      stdout=sp.DEVNULL,stderr=sp.DEVNULL))
        for _ in range(180):
            if any(p.poll() is not None for p in processes):
                raise RuntimeError("模拟运行未能启动，退出码 "+str([p.poll() for p in processes]))
            try:
                if sock.exists() and call("health")[2]["version"]==version:
                    break
            except OSError:
                pass
            time.sleep(.25)
        else:
            raise RuntimeError("模拟启动超时")
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(str(sock))
            s.sendall(b'{"op":"ping"}\n')
            s.shutdown(socket.SHUT_WR)
            assert json.loads(s.makefile().readline())["status"]=="pong"
        yield password
    finally:
        for p in reversed(processes):
            p.terminate()
            try:
                p.wait(timeout=10)
            except sp.TimeoutExpired:
                p.kill()
                p.wait()


def initialize(path):
    assert path.stat().st_mode&0o777==0o600
    status,ck,_=call("auth/login",dict(username="admin",password=path.read_text().strip()))
    assert status==200 and ck
    assert call("auth/change-password",dict(new_password=secrets.token_hex(18)),ck)[0]==200
    return ck


old,new=sys.argv[1:]
with tempfile.TemporaryDirectory(prefix="smoke-",dir=base) as d:
    original=Path(d)
    with start(old,original) as output:
        session=initialize(output)
        output.unlink(missing_ok=True)
        device=dict(name="fixture",server="https://127.0.0.1:1",device_key=secrets.token_hex(10),events=["wan"])
        assert call("bark/save",dict(enabled=False,devices=[device]),session)[0]==200
        before=call("auth/me",cookie=session)[2]
        cfg=original/"panel/config/bark.toml"
        digest=hashlib.sha256(cfg.read_bytes()).digest()
    with start(new,original) as output:
        assert not output.exists() and before==call("auth/me",cookie=session)[2]
        assert hashlib.sha256(cfg.read_bytes()).digest()==digest
        assert call("bark/config",cookie=session)[2]["devices"][0]["device_key"]==""
        assert call("maintenance/status")[0]==401
        print("amd64 模拟迁移通过，旧账号、会话、已保存通知配置保留")
with tempfile.TemporaryDirectory(prefix="smoke-",dir=base) as d:
    with start(new,Path(d)) as output:
        initialize(output)
        assert not output.exists()
        print("amd64 模拟新装通过，首改后初始口令文件已移除")
