"""只在 Debian 13 实验机私有目录生成无网卡子机，禁止使用宿主 Docker 服务和卷。"""
from pathlib import Path
import os
import re
import runpy
import shutil
import subprocess as sp
import sys
import tempfile

base = Path.cwd()
tools = base / "tools/usr"
src = base / "src"
lab = src / "scripts/vm-lab"
# 默认跑应用验收；参数 reach 改跑防火墙新规则、容器直达与加固运行的核对
CHECK = "docker-reach-check.py" if sys.argv[1:] == ["reach"] else "docker-check.py"


def prepare():
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    Path("src").symlink_to(src)
    Path("guest-boot-check.py").symlink_to(lab / CHECK)
    img = runpy.run_path(str(lab / "guest-boot-image.py"))
    img["ramdisk"]()
    img["filesystem"]()
    put, copy = img["put"], img["copy"]
    for name in ("bin/tar", "bin/gzip", "bin/df", "bin/ps", "bin/ss", "bin/find", "bin/touch", "bin/dirname"):
        copy(name)
    for name in ("bin", "sbin", "libexec/docker", "lib/aarch64-linux-gnu"):
        shutil.copytree(tools/name, Path("tree/usr")/name, dirs_exist_ok=True, symlinks=True,
                        ignore=shutil.ignore_patterns("qemu*", "busybox"))
    shutil.copy2(tools/"bin/busybox", "tree/opt/static")
    for name in ("iptables", "ip6tables", "iptables-save", "iptables-restore", "ip6tables-save", "ip6tables-restore"):
        (Path("tree/usr/sbin")/name).symlink_to("xtables-nft-multi")
    put("etc/systemd/network/20-ferrite-lan.netdev", "[NetDev]\nName=br-lan\nKind=bridge\n")
    put("etc/systemd/network/21-ferrite-lan-bridge.network",
        "[Match]\nName=br-lan\n[Network]\nAddress=192.168.50.1/24\nConfigureWithoutCarrier=yes\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n")
    put("etc/systemd/system/lab-apps.service", """[Unit]
After=systemd-networkd.service ferrite-agent.service
[Service]
ExecStart=/usr/bin/python3 -u /opt/guest-boot-check.py
ExecStopPost=/usr/bin/systemctl --no-block poweroff
RuntimeMaxSec=430
TimeoutStopSec=12
StandardOutput=journal+console
StandardError=journal+console
Delegate=yes
""")
    for name in ("ferrite-agent.service", "lab-apps.service"):
        img["unit"](name, "multi-user")
    sp.run(["bash","-o","pipefail","-c","find . -print0 | cpio --quiet --null -o -H newc --owner=0:0 | gzip -1 >../initrd.gz"],
           cwd="ram", check=True)
    with open("system.raw","xb") as f:
        f.truncate(3072*1024**2)
    sp.run(["fakeroot","sh","-ec","chown -hR 0:0 tree; mkfs.ext4 -q -F -m 0 -d tree system.raw"],check=True)


def boot():
    args = [tools/"bin/qemu-system-aarch64", "-no-user-config","-nodefaults","-machine","virt,gic-version=3",
            "-accel","tcg,thread=multi","-cpu","max","-smp","2","-m","1536","-nic","none","-display","none",
            "-monitor","none","-serial","stdio","-no-reboot","-L",tools/"share/qemu",
            "-kernel","/boot/vmlinuz","-initrd","initrd.gz","-drive","file=system.raw,format=raw,if=none,id=sys",
            "-device","virtio-blk-pci,drive=sys","-device","virtio-rng-pci",
            "-append","console=ttyAMA0 root=/dev/vda rw panic=1 systemd.show_status=error ferrite.apps=1"]
    with (base/"console.log").open("wb") as log:
        r=sp.run(args,env={"LD_LIBRARY_PATH":str(tools/"lib/aarch64-linux-gnu")},timeout=520,
                 stdin=sp.DEVNULL,stdout=log,stderr=sp.STDOUT)
    lines=(base/"console.log").read_text(errors="replace").splitlines()
    for line in lines:
        if "APPS: " in line:
            print(line[line.index("APPS: "):])
    if r.returncode or not any("APPS: PASS" in l for l in lines) or not any("Power down" in l for l in lines):
        raise SystemExit("应用子机验收未通过")


if __name__=="__main__":
    if (not __debug__ or os.getuid()==0 or os.uname().machine!="aarch64" or base.parent!=Path.home() or
        not Path("/etc/debian_version").read_text().startswith("13.") or base.stat().st_mode&0o077 or
        base.stat().st_uid!=os.getuid() or not re.fullmatch(r"ferrite-apps\.[a-zA-Z0-9]{8}",base.name)
        or any(Path(p).exists() for p in ["/var/lib/ferrite/agent-pending.json","/var/lib/ferrite/panel/config/tls.pending.json"])):
        raise SystemExit("仅限 Debian 13 实验机私有目录")
    with tempfile.TemporaryDirectory(prefix="child-",dir=base) as tmp:
        os.chdir(tmp)
        try:
            prepare()
            boot()
        finally:
            os.chdir(base)
