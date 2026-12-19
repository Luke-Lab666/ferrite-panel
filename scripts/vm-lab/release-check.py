"""仅在一次性无网卡 QEMU 子机执行，密钥、账号及更新源均为临时测试数据。"""
import contextlib
import http.client
import http.server
import json
import os
import pty
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import subprocess as sp
import threading
import time

stage=re.search(r"ferrite.release=([12])\b",Path("/proc/cmdline").read_text())
if not __debug__ or not stage or os.getuid()!=0 or not Path("/opt/ferrite-boot-lab").exists():
    raise SystemExit("仅限发布验收子机")
assert [p.name for p in Path("/sys/class/net").iterdir()]==["lo"]
os.chdir("/opt/test")
os.environ["FERRITE_CTL_HEALTH_SECS"]="18"
os.environ["PATH"]="/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
ctl="/usr/local/sbin/ferrite-ctl"
var=Path("/var/lib/ferrite")
current=Path("/opt/ferrite/current")
initial=var/"panel/initial-password"
package="ferrite-1.0.1-arm64.tar.gz"
broken="ferrite-1.0.2-arm64.tar.gz"


def note(*args):
    print("RELEASE:",*args,flush=True)


def run(*args,ok=True):
    p=sp.run(args,timeout=180,stdout=sp.PIPE,stderr=sp.STDOUT,stdin=sp.DEVNULL)
    if (p.returncode==0)!=ok:
        # 只输出固定错误与操作名，永不打印管理员凭据。
        note("command failed",Path(args[0]).name,p.returncode)
        for line in p.stdout.decode(errors="replace").splitlines()[-4:]:
            if not any(x in line for x in ["密码","初始","口令","密钥","PRIVATE","token"]):
                note(line[:160])
        for name in ("ferrite-agent","ferrite-panel"):
            lines=sp.run(["journalctl","-b","--no-pager","-o","cat","-u",name,"-n","20"],capture_output=True,text=True)
            for line in lines.stdout.splitlines():
                if re.search(r"failed|error|denied|panic|拒绝|失败|无法|缺少|unknown|not found|退出|offline|no such",line,re.I) and not re.search("初始|口令|密码|token|key|pass",line,re.I):
                    note(name,line[:180])
        note("listen",sp.run(["ss","-lntH","sport = :8080"],capture_output=True).stdout!=b"")
        raise RuntimeError("命令结果不符")
    return p.stdout


def api(path,body=None,cookie=None):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1",8080,timeout=25)) as conn:
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        conn.request("POST" if body else "GET","/api/"+path,json.dumps(body) if body else None,headers)
        resp=conn.getresponse()
        return resp.status,resp.getheader("set-cookie","").split(";")[0],json.loads(resp.read())


def wait(check):
    for _ in range(240):
        try:
            if check():
                return
        except (OSError,ValueError):
            pass
        time.sleep(.25)
    raise RuntimeError("等待服务超时")


def version(v):
    return api("health")[2].get("version")==v


if stage[1]=="2":
    wait(lambda:version("1.0.0"))
    assert not (var/"update-pending.json").exists()
    run(ctl,"doctor")
    assert api("auth/me",cookie=Path("/root/test-session").read_text())[0]==200
    note("开机恢复旧版和会话通过")
    run(ctl,"factory-reset",ok=False)
    # 此处是无外接网卡子机内的临时面板，演练可撤销的本机重置。
    master,slave=pty.openpty()
    try:
        p=sp.Popen([ctl,"factory-reset"],stdin=slave,stdout=slave,stderr=slave)
        os.write(master,b"RESET PANEL\n")
        assert p.wait(timeout=100)==0
    finally:
        os.close(master)
        os.close(slave)
    assert initial.exists() and api("auth/me",cookie=Path("/root/test-session").read_text())[0]==401
    run(ctl,"rollback","--yes")
    assert not initial.exists() and api("auth/me",cookie=Path("/root/test-session").read_text())[0]==200
    note("PASS 2 面板重置、同版本退回通过，未接入外部网络")
    raise SystemExit

run("openssl","req","-new","-config","/etc/ssl/openssl.cnf","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-x509","-nodes",
    "-keyout","tls.key","-out","/etc/ssl/certs/ca-certificates.crt","-subj","/CN=localhost",
    "-addext","basicConstraints=critical,CA:TRUE","-addext","subjectAltName=IP:127.0.0.1","-days","1")
ssl_path=Path("/usr/lib/ssl/cert.pem")
ssl_path.symlink_to("/etc/ssl/certs/ca-certificates.crt")


run("initial/install.sh","--check")
assert not current.exists()
with socket.socket() as sk:
    sk.bind(("127.0.0.1",8080))
    sk.listen(1)
    run("initial/install.sh","--check",ok=False)
assert not current.exists()
note("只读预检和端口占用通过")
output=run("initial/install.sh")
assert version("1.0.0") and initial.stat().st_mode&0o777==0o600
pw=initial.read_text().strip()
assert pw and pw.encode() not in output and pw.encode() not in run("journalctl","--no-pager","-u","ferrite-panel")
assert b"127.0.0.1:8080" in run("ss","-lnt")
s,ck,_=api("auth/login",dict(username="admin",password=pw))
assert s==200 and ck
s,_,r=api("auth/change-password",dict(new_password=secrets.token_hex(20)),ck)
assert s==200 and not initial.exists()
Path("/root/test-session").write_text(ck)
run(ctl,"doctor")
run(ctl,"update","check",ok=False)
run("initial/install.sh")
note("安装、隐私默认值、首次改密与幂等安装通过")
run("openssl","genpkey","-algorithm","Ed25519","-out","sign.key")
run("openssl","pkey","-in","sign.key","-pubout","-out","sign.pub")
run("python3","sign-release.py",package,"--key","sign.key","--from-version","1.0.0")
class Local(http.server.SimpleHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_GET(self):
        assert self.path in ("/stable-arm64.json","/stable-arm64.json.sig","/"+package)
        super().do_GET()


server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Local)
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/etc/ssl/certs/ca-certificates.crt","tls.key")
server.socket=context.wrap_socket(server.socket,server_side=True)
threading.Thread(target=server.serve_forever,daemon=True).start()
url="https://127.0.0.1:"+str(server.server_port)
run(ctl,"update","enable",url,"sign.pub","--auto")
run(ctl,"verify",package,"stable-arm64.json","sign.pub")
run("systemctl","is-active","ferrite-update.timer")
manifest=Path("stable-arm64.json")
original=manifest.read_bytes()
manifest.write_bytes(original+b" ")
run(ctl,"update","check",ok=False)
manifest.write_bytes(original)
run(ctl,"update","check")
assert version("1.0.0")
note("独立签名、HTTPS 回环源及变更清单拒绝通过")
run("systemctl","start","ferrite-update.service")
assert version("1.0.1") and api("auth/me",cookie=ck)[0]==200
run(ctl,"doctor")
note("自动更新及会话保留通过")
run(ctl,"rollback","--yes")
assert version("1.0.0") and api("auth/me",cookie=ck)[0]==200
run(ctl,"update","enable",url,"sign.pub")
run(ctl,"update","apply",ok=False)
assert version("1.0.0")
note("主动退回及旧清单重放拒绝通过")
for f in ("stable-arm64.json","stable-arm64.json.sig"):
    Path(f).unlink()
run("python3","sign-release.py",broken,"--key","sign.key","--from-version","1.0.0")
assert "已恢复原版本" in run(ctl,"upgrade",broken,ok=False).decode()
assert version("1.0.0") and api("auth/me",cookie=ck)[0]==200
assert not (var/"update-pending.json").exists()
note("异常包退回检查通过")
p=sp.Popen([ctl,"upgrade",broken],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
wait(lambda: (current/"VERSION").read_text().strip()=="1.0.2")
p.send_signal(signal.SIGKILL)
p.wait()
assert (var/"update-pending.json").is_file()
run("sync")
note("PASS 1 已在切换后中断，保留恢复日志")
