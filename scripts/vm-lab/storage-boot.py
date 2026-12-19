"""Debian 13 arm64 实验机，用普通用户构建无外接网卡的临时子机，挂载的均为新建镜像。"""
import hashlib
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

BASE = Path.cwd()
TOOLS = BASE / "tools"
BIN = BASE / "src/target/debug"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def install(src, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)


def binary(root, source, path):
    install(source, root / path)
    libraries = subprocess.check_output(["ldd", source], text=True)
    for lib in re.findall(r"(/[^ ]+) \(0x", libraries):
        install(lib, root / lib.lstrip("/"))


def script(path, body):
    path.write_text("#!/bin/sh\nset -eu\n" + body)
    path.chmod(0o755)


def initramfs():
    ram = Path("ram")
    for directory in ["dev", "root", "proc", "sys"]:
        (ram / directory).mkdir(parents=True)
    binary(ram, "/usr/bin/busybox", "bin/busybox")
    (ram / "bin/sh").symlink_to("busybox")
    init = """bb=/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
"""
    modules = []
    for name in ("virtio_pci", "virtio_blk", "sd_mod", "ahci", "nvme", "ext4"):
        for line in subprocess.check_output(["modprobe", "--show-depends", name], text=True).splitlines():
            if not line.startswith("insmod "):
                continue
            path = Path(line.split()[1])
            if path in modules:
                continue
            modules.append(path)
            data = path.read_bytes()
            if path.suffix == ".xz":
                data = lzma.decompress(data)
            assert data.startswith(b"\x7fELF")
            module = f"{len(modules)}.ko"
            (ram / module).write_bytes(data)
            init += f"$bb insmod /{module}\n"
    init += """for i in 1 2 3 4 5; do [ -b /dev/vda ] && break; $bb sleep 1; done
$bb mount -t ext4 -o ro,noload /dev/vda /root
for d in dev sys proc; do $bb mount -o move /$d /root/$d; done
exec $bb switch_root /root /init
"""
    script(ram / "init", init)
    run("bash", "-o", "pipefail", "-c",
        "find . -print0 | cpio --quiet --null -o -H newc --owner=0:0 | gzip -1 >../initrd.gz", cwd=ram)


def images():
    root = Path("tree")
    for d in ["dev", "sys", "proc", "run", "etc", "var/lib/ferrite", "tmp"]:
        (root / d).mkdir(parents=True)
    for name in ["bin", "lib", "sbin"]:
        (root / "usr" / name).mkdir(parents=True)
        (root / name).symlink_to("usr/" + name)
    (root / "etc/mtab").symlink_to("/proc/self/mounts")
    # 面板初始化 HTTPS 客户端时需要可信根，只复制 Debian 自带的一张公共根证书。
    install("/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt", root / "etc/ssl/certs/ca-certificates.crt")
    for name in ["lsblk", "busybox", "python3"]:
        binary(root, "/usr/bin/" + name, "usr/bin/" + name)
    (root / "usr/bin/sh").symlink_to("busybox")
    shutil.copytree("/usr/lib/python3.13", root / "usr/lib/python3.13", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ["libbz2.so.1.0", "liblzma.so.5", "libffi.so.8", "libexpat.so.1", "libssl.so.3", "libcrypto.so.3", "libz.so.1"]:
        install("/usr/lib/aarch64-linux-gnu/" + name, root / "usr/lib/aarch64-linux-gnu" / name)
    binary(root, TOOLS / "usr/sbin/smartctl", "usr/sbin/smartctl")
    for name in ["ferrite-agent", "ferrite-panel"]:
        binary(root, BIN / name, "opt/" + name)
    install(BASE / "src/scripts/vm-lab/storage-check.py", root / "opt/check.py")
    script(root / "init", """bb=/bin/busybox
export PATH=/usr/sbin:/usr/bin:/bin
$bb mount -t tmpfs tmpfs /run
$bb mount -t tmpfs tmpfs /tmp
$bb mount -t tmpfs tmpfs /var/lib/ferrite
$bb ip link set lo up
python3 -B /opt/check.py || echo 'STORAGE: failed'
$bb poweroff -f
""")
    for name, size in (("root", 512), ("ata", 64), ("nvme", 128)):
        with open(name + ".raw", "xb") as f:
            f.truncate(size * 1024 * 1024)
    run("mkfs.ext4", "-q", "-F", "-m", "0", "-d", root, "root.raw")
    run("mkfs.ext4", "-q", "-F", "-m", "0", "nvme.raw")


def hashes():
    with_images = {}
    for f in Path().glob("*.raw"):
        with f.open("rb") as stream:
            with_images[f.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    assert len(with_images) == 3
    return with_images


def boot():
    before = hashes()
    qemu = TOOLS / "usr/bin/qemu-system-aarch64"
    args = [qemu, "-no-user-config", "-nodefaults", "-machine", "virt,gic-version=3", "-cpu", "max",
            "-accel", "tcg,thread=multi", "-smp", "2", "-m", "1024", "-nic", "none", "-display", "none",
            "-serial", "stdio", "-monitor", "none", "-no-reboot", "-L", TOOLS / "usr/share/qemu",
            "-kernel", "/boot/vmlinuz", "-initrd", "initrd.gz", "-append", "console=ttyAMA0 panic=1 storage.lab=1",
            "-drive", "file=root.raw,format=raw,if=none,id=system,readonly=on", "-device", "virtio-blk-pci,drive=system",
            "-device", "ich9-ahci,id=ahci", "-drive", "file=ata.raw,format=raw,if=none,id=ata",
            "-device", "ide-hd,drive=ata,bus=ahci.0", "-drive", "file=nvme.raw,format=raw,if=none,id=ssd",
            "-device", "nvme,drive=ssd,serial=SIMULATED-NVME", "-device", "virtio-rng-pci"]
    result = subprocess.run(args, env={"LD_LIBRARY_PATH": str(TOOLS / "usr/lib/aarch64-linux-gnu")},
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=160)
    lines = result.stdout.decode(errors="replace").splitlines()
    assert before == hashes(), "有镜像发生变化"
    print("三份磁盘镜像 SHA-256 一致")
    for line in lines:
        if line.startswith("STORAGE:"):
            print(line)
    if result.returncode or "STORAGE: PASS" not in lines or not any("Power down" in line for line in lines):
        for line in lines[-18:]:
            if "Error" in line or "line " in line:
                print(line[:240])
        raise SystemExit("子机验收未通过")


if __name__ == "__main__":
    if (not __debug__ or os.geteuid() == 0 or os.uname().machine != "aarch64" or
            not Path("/etc/debian_version").read_text().startswith("13.") or
            BASE.parent != Path.home() or not re.fullmatch(r"ferrite-storage\.[a-zA-Z0-9]{8}", BASE.name) or
            BASE.stat().st_uid != os.geteuid() or BASE.stat().st_mode & 0o077 or
            any(Path(p).exists() for p in ("/var/lib/ferrite/agent-pending.json", "/var/lib/ferrite/panel/config/tls.pending.json"))):
        raise SystemExit("仅允许普通用户在专用 Debian 13 目录执行")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="child-", dir=BASE) as tmp:
        os.chdir(tmp)
        try:
            initramfs()
            images()
            boot()
        finally:
            os.chdir(BASE)
