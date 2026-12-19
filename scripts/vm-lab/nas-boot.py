"""Debian 13 临时无网卡子机。仅生成新镜像，使用三次启动检查数据卷与 Samba。"""
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess as sp
import tempfile

BASE = Path.cwd()
SRC = BASE / "src"
TOOLS = BASE / "tools"
LAB = SRC / "scripts/vm-lab"


def prepare():
    Path("src").symlink_to(SRC, target_is_directory=True)
    Path("guest-boot-check.py").symlink_to(LAB / "nas-check.py")
    image = runpy.run_path(str(LAB / "guest-boot-image.py"))
    image["ramdisk"]()
    image["filesystem"]()
    put, copy, unit = image["put"], image["copy"], image["unit"]
    root = Path("tree")
    for program in ("bin/systemd-mount", "bin/systemd-run", "bin/ss", "bin/lsblk", "bin/umount",
                    "bin/mountpoint", "bin/findmnt", "sbin/blkid"):
        copy(program)
    for name in ("sbin/smbd", "bin/smbclient", "bin/testparm", "bin/smbpasswd", "bin/pdbedit", "sbin/hdparm"):
        shutil.copy2(TOOLS / "usr" / name, root / "usr" / name)
    for name in ("lib/aarch64-linux-gnu", "share/samba"):
        shutil.copytree(TOOLS / "usr" / name, root / "usr" / name, symlinks=True, dirs_exist_ok=True)
    for d in ("srv", "var/lib/samba/private", "var/cache/samba", "var/log/samba", "var/spool/samba", "etc/samba"):
        (root / d).mkdir(parents=True, exist_ok=True)
    with (root / "etc/passwd").open("a") as file:
        file.write("labnas:x:1200:1200:Test:/home/labnas:/bin/false\n")
    with (root / "etc/group").open("a") as file:
        file.write("labnas:x:1200:\n")
    put("etc/samba/smb.conf", "[global]\nserver role = standalone server\npassdb backend = tdbsam\n")
    put("etc/systemd/network/20-ferrite-lan.netdev", "[NetDev]\nName=br-lan\nKind=bridge\n")
    put("etc/systemd/network/21-ferrite-lan-bridge.network",
        "[Match]\nName=br-lan\n[Network]\nAddress=192.168.50.1/24\nConfigureWithoutCarrier=yes\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n")
    put("etc/systemd/system/lab-nas.service", """[Unit]
Description=Ferrite NAS lab
After=systemd-networkd.service ferrite-agent.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /opt/guest-boot-check.py
ExecStopPost=/usr/bin/systemctl --no-block poweroff
RuntimeMaxSec=220
StandardOutput=journal+console
StandardError=journal+console
""")
    for name in ("ferrite-agent.service", "lab-nas.service"):
        unit(name, "multi-user")
    sp.run(["bash", "-o", "pipefail", "-c",
            "find . -print0 | cpio --quiet --null -o -H newc --owner=0:0 | gzip -1 >../initrd.gz"], cwd="ram", check=True)
    for name,mb in (("system.raw",1024),("volume.raw",2048)):
        with open(name,"xb") as file:
            file.truncate(mb*1024*1024)
    sp.run(["fakeroot", "sh", "-ec", "chown -hR 0:0 tree; mkfs.ext4 -q -F -m 0 -d tree system.raw"], check=True)
    sp.run(["mkfs.ext4","-q","-F","-m","0","volume.raw"], check=True)


def boot(stage):
    args = [TOOLS / "usr/bin/qemu-system-aarch64", "-no-user-config", "-nodefaults", "-machine", "virt,gic-version=3",
            "-accel", "tcg,thread=multi", "-cpu", "max", "-smp", "2", "-m", "1024", "-nic", "none", "-display", "none",
            "-monitor", "none", "-serial", "stdio", "-no-reboot", "-L", TOOLS / "usr/share/qemu",
            "-kernel", "/boot/vmlinuz", "-initrd", "initrd.gz", "-drive", "file=system.raw,format=raw,if=none,id=sys",
            "-device", "virtio-blk-pci,drive=sys", "-device", "virtio-rng-pci",
            "-device","ich9-ahci,id=ahci","-drive","file=volume.raw,format=raw,if=none,id=data",
            "-device","ide-hd,drive=data,bus=ahci.0,serial=NASLAB001",
            "-append", f"console=ttyAMA0 root=/dev/vda rw panic=1 systemd.show_status=error ferrite.nas={stage}"]
    if stage == 0:
        del args[args.index("ich9-ahci,id=ahci")-1:args.index("-append")]
    result = sp.run(args, env={"LD_LIBRARY_PATH": str(TOOLS / "usr/lib/aarch64-linux-gnu")}, timeout=310,
                    stdout=sp.PIPE,stderr=sp.STDOUT,stdin=sp.DEVNULL)
    lines=result.stdout.decode(errors="replace").splitlines()
    for line in lines:
        if "NAS: " in line:
            print(line[line.index("NAS: "):],flush=True)
    if result.returncode or not any(f"NAS: PASS {stage}" in l for l in lines) or not any("Power down" in l for l in lines):
        for line in lines[-42:]:
            if "Error" in line or "FAILED" in line or "line " in line or "failed" in line:
                print(line[:260])
        raise SystemExit("子机验收未通过")


if __name__=="__main__":
    if (not __debug__ or os.geteuid()==0 or os.uname().machine!="aarch64" or
            not Path("/etc/debian_version").read_text().startswith("13.") or BASE.parent!=Path.home() or
            not re.fullmatch(r"ferrite-nas\.[a-zA-Z0-9]{8}",BASE.name) or BASE.stat().st_mode & 0o077 or
            BASE.stat().st_uid!=os.getuid() or any(Path(p).exists() for p in
            ["/var/lib/ferrite/agent-pending.json","/var/lib/ferrite/panel/config/tls.pending.json"])):
        raise SystemExit("仅允许在 Debian 13 实验机私有目录以普通用户执行")
    with tempfile.TemporaryDirectory(prefix="child-",dir=BASE) as tmp:
        os.umask(0o022)
        os.chdir(tmp)
        try:
            prepare()
            boot(1)
            boot(0)
            boot(2)
        finally:
            os.chdir(BASE)
