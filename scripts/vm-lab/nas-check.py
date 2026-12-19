"""只在 nas-boot.py 临时生成的无外接网卡子机中运行。"""
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess as sp
import time

stage = re.search(r"ferrite.nas=([012])\b",Path("/proc/cmdline").read_text())
if not __debug__ or not stage or os.getuid()!=0 or not Path("/opt/ferrite-boot-lab").exists():
    raise SystemExit("仅限隔离子机")
assert {p.name for p in Path("/sys/class/net").iterdir()} <= {"lo","br-lan"}
stage = int(stage[1])
base = Path("/srv/ferrite/data")
off = dict(volume=None,writable=False,auto_mount=False,idle_minutes=0,files="off",user="",time_machine_gib=0)


def api(op, **kw):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(90)
        sock.connect("/run/ferrite/agent.sock")
        sock.sendall((json.dumps(dict(op=op,**kw))+"\n").encode())
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile() as f:
            out=json.loads(f.readline())
    return out


def status():
    for _ in range(30):
        r=api("read_nas")
        if r.get("message")!="正在处理系统变更，请稍后刷新":
            break
        time.sleep(.5)
    assert r["status"]=="nas",r.get("message")
    return r["state"]


def wait(condition, seconds=38):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if condition():
            return
        time.sleep(.6)
    raise RuntimeError("运行状态未按时就绪")


def change(c,decision="confirm"):
    s=status()
    p=dict(before=s["config"],after=c,target=s["volumes"][0] if s["volumes"] else None,
           lan=s["lan"] if c["user"] else None,mounted=s["mounted"],sharing=s["sharing"])
    args=dict(writes=[],reload=dict(kind="nas",plan=p))
    r=api("preflight",**args)
    assert r["status"]=="preflight",r.get("message")
    failed=[v["detail"] for v in r["checks"] if v["outcome"]=="fail"]
    if decision=="reject":
        assert failed
        return
    assert not failed,failed
    r=api("apply",request_id=secrets.randbelow(2**50),**args)
    assert r["status"]=="applied",r.get("message")
    if decision=="timeout":
        wait(lambda:api("status")["pending"] is None,48)
    else:
        assert api(decision,change_id=r["change_id"])["status"] in ("confirmed","rolled_back")
    assert api("status")["last"]["clean"]


def client(name,op,allowed=True):
    p=sp.run(["smbclient","//192.168.50.1/"+name,"-A","/run/client","-c",op,"-m","SMB3"],capture_output=True,timeout=22)
    assert (p.returncode==0)==allowed, (name,op,p.returncode,re.findall(r"NT_STATUS_\w+",p.stdout.decode(errors="ignore")))


def run():
    wait(lambda: Path("/run/ferrite/agent.sock").is_socket())
    if stage==0:
        wait(lambda:status()["lan"]=="192.168.50.1/24")
        time.sleep(6)
        s=status()
        assert s["config"]["auto_mount"] and not s["volumes"] and not s["mounted"] and not s["sharing"]
        assert not base.is_mount() and not (base/"FerriteShares").exists()
        assert not sp.check_output(["ss","-Hltn","sport = :445"])
        print("NAS: 缺盘启动不开放共享，不在系统盘创建共享目录")
        print("NAS: PASS",stage)
        return
    wait(lambda:status()["lan"]=="192.168.50.1/24" and len(status()["volumes"])==1)
    s=status()
    vol=s["volumes"][0]
    assert vol["name"]=="sda" and vol["disk"]=="sda"
    print("NAS: 机械盘休眠能力",vol["standby"])
    assert s["fruit"] and s["samba"] and s["hdparm"]
    mount=dict(off,volume=vol["id"],writable=True,auto_mount=True)
    share=dict(mount,files="write",user="labnas",time_machine_gib=1)
    original=Path("/etc/samba/smb.conf").read_bytes()
    if stage==1:
        assert not s["mounted"] and not s["sharing"]
        change(dict(mount,writable=False),"rollback_now")
        assert not base.is_mount()
        print("NAS: 只读挂载与手动退回通过")
        change(mount)
        assert base.is_mount()
        (base/"preserved").write_text("original")
        os.umask(0o077)
        pwd=secrets.token_hex(18)
        sp.run(["smbpasswd","-s","-a","labnas"],input=(pwd+"\n"+pwd+"\n").encode(),stdout=sp.DEVNULL,stderr=sp.DEVNULL,check=True)
        Path("/run/client").write_text("username = labnas\npassword = "+pwd+"\n")
        Path("/run/sample").write_text("nas-sample")
        with socket.socket() as s:
            s.bind(("192.168.50.1",445))
            s.listen()
            change(share,"reject")
        (base/"FerriteShares").symlink_to("/etc")
        change(share,"reject")
        (base/"FerriteShares").unlink()
        change(share)
        assert status()["sharing"]
        with socket.create_connection(("192.168.50.1",445),timeout=4):
            change(off,"reject")
        assert status()["sharing"]
        if vol["standby"]:
            def service_pid():
                return sp.check_output(["systemctl","show","ferrite-nas-smb.service","-p","MainPID","--value"]).strip()
            pid=service_pid()
            change(dict(share,idle_minutes=30))
            assert status()["config"]["idle_minutes"]==30 and pid!=b"0" and service_pid()==pid
            print("NAS: 调整休眠不重启共享服务")
        client("FerriteFiles","put /run/sample document")
        client("FerriteBackup","put /run/sample check")
        assert (base/"FerriteShares/Files/document").read_text()=="nas-sample"
        assert (base/"FerriteShares/TimeMachine/check").read_text()=="nas-sample"
        client("FerriteFiles","get preserved /run/unwanted",False)
        client("FerriteFiles","get check /run/unwanted",False)
        client("FerriteBackup","get document /run/unwanted",False)
        anonymous=sp.run(["smbclient","//192.168.50.1/FerriteFiles","-N","-c","ls"],capture_output=True,timeout=22)
        assert anonymous.returncode!=0
        change(dict(share,files="read"))
        client("FerriteFiles","get document /run/copy")
        client("FerriteFiles","put /run/sample denied",False)
        assert not (base/"FerriteShares/Files/denied").exists()
        print("NAS: 冲突拒绝、认证、只读、读写和时间机器目录隔离通过")
    else:
        wait(lambda:status()["sharing"])
        assert base.is_mount() and (base/"preserved").read_text()=="original"
        assert (base/"FerriteShares/Files/document").read_text()=="nas-sample"
        change(mount,"timeout")
        assert status()["sharing"]
        change(mount)
        assert not status()["sharing"]
        change(off)
        assert not base.is_mount() and not (base/"FerriteShares").exists()
        assert not Path("/var/lib/ferrite/agent-nas.json").exists()
        print("NAS: 冷启动恢复、超时退回和正常卸载通过")
    assert original==Path("/etc/samba/smb.conf").read_bytes()
    print("NAS: PASS",stage)


try:
    run()
except Exception:
    for name in ("srv-ferrite-data.mount","ferrite-nas-smb.service"):
        r=sp.run(["systemctl","show",name,"-p","ActiveState","-p","Transient","-p","Result"],capture_output=True,text=True)
        print("NAS:",name, r.stdout.strip().replace("\n"," "))
    for unit in ("srv-ferrite-data.mount","ferrite-nas-smb.service"):
        r=sp.run(["journalctl","-b","-u",unit,"--no-pager","-o","cat","-n","12"],capture_output=True,text=True)
        for line in r.stdout.splitlines():
            if re.search("fail|denied|rror|invalid|unknown|mount:",line,re.I):
                print("NAS: journal",line[:190])
    raise
