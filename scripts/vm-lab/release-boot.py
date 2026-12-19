"""仅在 Debian 13 arm64 实验机以普通用户生成一次性无网卡的安装、升级及断电恢复子机。"""
import hashlib
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess as sp
import tarfile
import tempfile

BASE = Path.cwd()
SRC = BASE / "src"
LAB = SRC / "scripts/vm-lab"
TOOLS = BASE / "tools/usr"
TREE = Path("tree")
FIXTURE = TREE / "opt/test"


def package(version, binary, broken=False):
    name = f"ferrite-{version}-arm64"
    root = Path(name)
    shutil.copytree(BASE / "assets", root)
    for f in ["install.sh", "ferrite-ctl", "panel.env", "ferrite-update.py"]:
        shutil.copy2(SRC / "packaging" / f, root / f)
    for f in (SRC / "packaging/systemd").glob("ferrite-*"):
        shutil.copy2(f, root/"systemd"/f.name)
    (root/"bin").mkdir()
    shutil.copy2(BASE / "agent", root / "bin/ferrite-agent")
    if broken:
        (root/"bin/ferrite-panel").write_text("#!/bin/sh\nexit 1\n")
    else:
        shutil.copy2(BASE / binary, root / "bin/ferrite-panel")
    (root/"VERSION").write_text(version+"\n")
    (root/"ARCH").write_text("arm64\n")
    checks = []
    for f in sorted(root.rglob("*")):
        f.chmod(0o755 if f.is_dir() or f.name in ("ferrite-ctl","install.sh","ferrite-panel","ferrite-agent") else 0o644)
        if f.is_file():
            checks.append(hashlib.sha256(f.read_bytes()).hexdigest()+"  "+str(f.relative_to(root)))
    (root/"SHA256SUMS").write_text("\n".join(checks)+"\n")
    if version == "1.0.0":
        shutil.move(root, FIXTURE/"initial")
    else:
        def owner(member):
            member.uid = member.gid = 0
            member.uname = member.gname = "root"
            return member
        archive = FIXTURE/(name+".tar.gz")
        with tarfile.open(archive,"w:gz",compresslevel=3) as t:
            t.add(root,arcname=name,filter=owner)
        Path(str(archive)+".sha256").write_text(hashlib.sha256(archive.read_bytes()).hexdigest()+"  "+archive.name+"\n")
        shutil.rmtree(root)


def prepare():
    Path("src").symlink_to(SRC)
    Path("guest-boot-check.py").symlink_to(LAB/"release-check.py")
    image = runpy.run_path(str(LAB/"guest-boot-image.py"))
    image["ramdisk"]()
    image["filesystem"]()
    put,copy=image["put"],image["copy"]
    # 仅处理由脚本生成的临时根文件系统。
    shutil.rmtree(TREE/"opt/ferrite")
    (TREE/"etc/systemd/system/ferrite-agent.service").unlink()
    (TREE/"etc/ferrite/agent.env").unlink()
    for prog in ("tar gzip df du ss find touch dirname basename sort head tail tr sha256sum flock id chown install "
                 "timeout realpath cmp dpkg dpkg-query openssl date mawk env chgrp getent stat").split():
        copy("bin/"+prog)
    for prog in ["useradd","groupadd","runuser","nologin"]:
        copy("sbin/"+prog)
    (TREE/"usr/bin/awk").symlink_to("mawk")
    for d in ["usr/local/sbin","var/lib/dpkg/updates","var/lib/dpkg/info","var/backups","etc/default","etc/ssl/certs","etc/skel"]:
        (TREE/d).mkdir(parents=True,exist_ok=True)
    put("etc/ssl/openssl.cnf","[req]\ndistinguished_name=dn\n[dn]\n")
    (TREE/"usr/lib/ssl").mkdir(exist_ok=True)
    (TREE/"usr/lib/ssl/openssl.cnf").symlink_to("/etc/ssl/openssl.cnf")
    put("etc/shadow","root:!:19000:0:99999:7:::\n",0o600)
    put("etc/gshadow","root:!::\n",0o600)
    put("etc/login.defs","SYS_UID_MIN 100\nSYS_UID_MAX 900\nSYS_GID_MIN 100\nSYS_GID_MAX 900\n")
    deps="iproute2 nftables ppp radvd dnsmasq-base python3 openssl".split()
    put("var/lib/dpkg/status", "\n\n".join(sp.check_output(["dpkg-query","-s",p],text=True).strip() for p in deps)+"\n")
    FIXTURE.mkdir()
    shutil.copy2(SRC/"scripts/sign-release.py",FIXTURE)
    package("1.0.0","panel-1.0.0")
    package("1.0.1","panel-1.0.1")
    package("1.0.2",None,True)
    put("etc/systemd/system/lab-release.service","""[Unit]
After=network.target ferrite-recover.service
[Service]
ExecStart=/usr/bin/python3 -u /opt/guest-boot-check.py
ExecStopPost=/usr/bin/systemctl --no-block poweroff
RuntimeMaxSec=660
TimeoutStopSec=10
StandardOutput=journal+console
StandardError=journal+console
""")
    image["unit"]("lab-release.service","multi-user")
    sp.run(["bash","-o","pipefail","-c","find . -print0 | cpio --quiet --null -o -H newc --owner=0:0 | gzip -1 >../initrd.gz"],
           cwd="ram",check=True)
    with open("system.raw","xb") as file:
        file.truncate(2048*1024**2)
    sp.run(["fakeroot","sh","-ec","chown -hR 0:0 tree; mkfs.ext4 -q -F -m 0 -d tree system.raw"],check=True)
    shutil.rmtree(TREE)


def boot(stage):
    args=[TOOLS/"bin/qemu-system-aarch64","-no-user-config","-nodefaults","-machine","virt,gic-version=3",
          "-accel","tcg,thread=multi","-cpu","max","-smp","2","-m","1536","-nic","none","-display","none",
          "-monitor","none","-serial","stdio","-no-reboot","-L",TOOLS/"share/qemu","-kernel","/boot/vmlinuz",
          "-initrd","initrd.gz","-drive","file=system.raw,format=raw,if=none,id=sys","-device",
          "virtio-blk-pci,drive=sys","-device","virtio-rng-pci",
          "-append",f"console=ttyAMA0 root=/dev/vda rw panic=1 systemd.show_status=error ferrite.release={stage}"]
    path=BASE/f"console-{stage}.log"
    with path.open("wb") as log:
        result=sp.run(args,env={"LD_LIBRARY_PATH":str(TOOLS/"lib/aarch64-linux-gnu")},timeout=750,
                      stdin=sp.DEVNULL,stdout=log,stderr=sp.STDOUT)
    lines=path.read_text(errors="replace").splitlines()
    for line in lines:
        if "RELEASE: " in line:
            print(line[line.index("RELEASE: "):],flush=True)
    if result.returncode or not any(f"RELEASE: PASS {stage}" in l for l in lines) or not any("Power down" in l for l in lines):
        raise SystemExit("发布与救援验收未通过")


if __name__=="__main__":
    if (not __debug__ or os.getuid()==0 or os.uname().machine!="aarch64" or BASE.parent!=Path.home() or
        not Path("/etc/debian_version").read_text().startswith("13.") or BASE.stat().st_mode&0o077 or
        BASE.stat().st_uid!=os.getuid() or not re.fullmatch(r"ferrite-release\.[a-zA-Z0-9]{8}",BASE.name) or
        any(Path(p).exists() for p in ["/var/lib/ferrite/agent-pending.json","/var/lib/ferrite/panel/config/tls.pending.json"])):
        raise SystemExit("仅限 Debian 13 实验机私有目录")
    os.environ["PATH"]="/usr/sbin:/usr/bin:/sbin:/bin"
    with tempfile.TemporaryDirectory(prefix="child-",dir=BASE) as tmp:
        os.chdir(tmp)
        try:
            os.umask(0o022)
            prepare()
            boot(1)
            boot(2)
        finally:
            os.chdir(BASE)
