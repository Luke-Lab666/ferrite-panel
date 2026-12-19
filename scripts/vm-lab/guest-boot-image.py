"""在 Debian 13 arm64 实验机用普通用户构造一次性根文件系统。只读系统程序，不带入宿主配置。"""
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import uuid

ROUTING = os.environ.get("FERRITE_LAB_ROUTING") == "1"
ROOT = Path("tree")
RAM = Path("ram")
UNITS = "etc/systemd/system/"
NET = "etc/systemd/network/"


def put(name, content, mode=0o644, dest=ROOT):
    path = dest / name
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(content)
    path.chmod(mode)


def symlink(name, target, dest=ROOT):
    path = dest / name
    path.parent.mkdir(exist_ok=True, parents=True)
    path.symlink_to(target)


def unit(name, target):
    symlink(UNITS + target + ".target.wants/" + name, "../" + name)


def copy(name):
    src = Path("/usr") / name
    dst = ROOT / "usr" / name
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
    else:
        shutil.copy2(src, dst, follow_symlinks=False)


def ramdisk():
    for d in ("bin", "lib", "proc", "sys", "dev", "root"):
        (RAM / d).mkdir(parents=True)
    shutil.copy2("/usr/bin/busybox", RAM / "bin/busybox")
    symlink("bin/sh", "busybox", RAM)
    libs = subprocess.check_output(["ldd", "/usr/bin/busybox"], text=True)
    for lib in re.findall(r"(/[^ ]+) \(0x", libs):
        path = RAM / lib.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(lib, path)
    modules = []
    for mod in ("virtio_blk", "ext4"):
        for line in subprocess.check_output(["modprobe", "--show-depends", mod], text=True).splitlines():
            if line.startswith("insmod "):
                src = Path(line.split()[1])
                if src not in modules:
                    modules.append(src)
    init = """#!/bin/sh
set -eu
bb=/bin/busybox
$bb mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
"""
    for index, module in enumerate(modules):
        data = module.read_bytes()
        if module.suffix == ".xz":
            data = lzma.decompress(data)
        if not data.startswith(b"\x7fELF"):
            raise ValueError("不支持的内核模块格式")
        (RAM / f"{index}.ko").write_bytes(data)
        init += f"$bb insmod /{index}.ko\n"
    init += """for i in 1 2 3 4 5; do [ -b /dev/vda ] && break; $bb sleep 1; done
$bb mount -t ext4 -o rw /dev/vda /root
$bb mount -o move /proc /root/proc
$bb mount -o move /sys /root/sys
$bb mount -o move /dev /root/dev
exec $bb switch_root /root /usr/lib/systemd/systemd
"""
    put("init", init, 0o755, RAM)


def filesystem():
    for d in ("dev proc sys run etc/ferrite etc/systemd/network etc/systemd/system etc/dbus-1/system.d home root tmp var/tmp var/log "
              "var/lib/misc var/lib/ferrite var/lib/dbus var/lib/systemd opt/ferrite/current/bin").split():
        (ROOT / d).mkdir(exist_ok=True, parents=True)
    for d in ["tmp", "var/tmp"]:
        (ROOT / d).chmod(0o1777)
    for name in ("bin", "sbin", "lib"):
        symlink(name, "usr/" + name)
    symlink("etc/mtab", "/proc/self/mounts")
    symlink("var/run", "/run")
    symlink("etc/os-release", "../usr/lib/os-release")
    symlink("etc/localtime", "../usr/share/zoneinfo/Etc/UTC")
    for name in ("lib/aarch64-linux-gnu", "lib/ld-linux-aarch64.so.1", "lib/systemd", "lib/udev", "lib/modprobe.d",
                 "lib/tmpfiles.d", "lib/sysusers.d", "lib/os-release", "lib/python3.13", "share/dbus-1",
                 "share/zoneinfo/Etc/UTC", "lib/modules/" + os.uname().release):
        copy(name)
    for name in ("bash dash sh cat chmod cp cut dbus-daemon dbus-send env false grep hostname ip journalctl "
                 "kmod ln ls mkdir mount mv networkctl ping python3 python3.13 readlink rm sed sleep stat sync "
                 "systemctl systemd-analyze systemd-sysusers systemd-tmpfiles touch true udevadm umount busybox").split():
        copy("bin/" + name)
    for name in "dnsmasq init ip modprobe nft sysctl tc".split():
        copy("sbin/" + name)
    shutil.copy2("src/target/debug/ferrite-agent", ROOT / "opt/ferrite/current/bin/")
    shutil.copy2("guest-boot-check.py", ROOT / "opt/")
    if ROUTING:
        shutil.copy2("guest-boot-routing.py", ROOT / "opt/lab_routing.py")
    shutil.copy2("src/packaging/systemd/ferrite-agent.service", ROOT / UNITS)
    (ROOT / UNITS / "ferrite-agent.service").chmod(0o644)
    put("opt/ferrite-boot-lab", "ferrite isolated boot test\n")
    put("etc/machine-id", uuid.uuid4().hex + "\n")
    put("etc/hostname", "ferrite-guest-lab\n")
    put("etc/hosts", "127.0.0.1 localhost ferrite-guest-lab\n")
    put("etc/fstab", "")
    put("etc/passwd", """root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/:/bin/false
dnsmasq:x:988:65534:dnsmasq:/:/bin/false
messagebus:x:990:990:dbus:/:/bin/false
systemd-network:x:998:998:network:/:/bin/false
""")
    put("etc/group", "root:x:0:\nnogroup:x:65534:\nmessagebus:x:990:\nsystemd-network:x:998:\n")
    put("etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\nhosts: files\n")
    put("etc/ferrite/agent.env", "FERRITE_AGENT_ALLOWED_UID=0\n")
    put("etc/sysctl.d/90-ferrite-forward.conf", "net.ipv4.ip_forward=1\n")
    put("etc/systemd/networkd.conf.d/10-lab.conf", "[Network]\nIPv4Forwarding=yes\n")
    # 不启动登录、时钟同步或外部服务。保留系统自带的 udev、dbus、sysctl 和 networkd。
    for target, names in {
        "multi-user": {"dbus.service"},
        "sysinit": {"systemd-udevd.service", "systemd-udev-trigger.service", "systemd-sysctl.service",
                    "systemd-journald.service", "systemd-sysusers.service", "systemd-tmpfiles-setup.service",
                    "systemd-tmpfiles-setup-dev.service", "systemd-tmpfiles-setup-dev-early.service"},
        "sockets": {"dbus.socket", "systemd-journald.socket", "systemd-journald-dev-log.socket",
                    "systemd-udevd-control.socket", "systemd-udevd-kernel.socket"},
    }.items():
        for item in (ROOT / "usr/lib/systemd/system" / (target + ".target.wants")).iterdir():
            if item.name not in names and item.is_symlink():
                item.unlink()
    symlink(UNITS + "default.target", "/usr/lib/systemd/system/multi-user.target")
    symlink(UNITS + "dbus-org.freedesktop.network1.service", "/usr/lib/systemd/system/systemd-networkd.service")
    symlink(UNITS + "multi-user.target.wants/systemd-networkd.service", "/usr/lib/systemd/system/systemd-networkd.service")
    symlink(UNITS + "network-online.target.wants/systemd-networkd-wait-online.service",
            "/usr/lib/systemd/system/systemd-networkd-wait-online.service")
    put(UNITS + "systemd-networkd-wait-online.service.d/lab.conf", """[Service]
ExecStart=
ExecStart=/usr/lib/systemd/systemd-networkd-wait-online -i br-lan:routable -i wan0:routable --timeout=45
""")
    symlink(UNITS + "serial-getty@ttyAMA0.service", "/dev/null")


def network():
    raw = Path("src/crates/agent/src/config.rs").read_text()
    for const, name in [("FIREWALL_UNIT", "ferrite-firewall.service"), ("DNSMASQ_UNIT", "ferrite-dnsmasq.service")]:
        body = raw.split("pub const " + const + ': &str = "', 1)[1].split('";', 1)[0]
        if not body.endswith("\n") or "\\" in body:
            raise ValueError("服务单元模板有变化")
        put(UNITS + name, body)
    put("etc/ferrite/firewall.nft", json.loads(Path("guest.json").read_text())["main.nft"])
    put("etc/ferrite/dnsmasq-lan.conf", """interface=br-lan
bind-dynamic
dhcp-authoritative
dhcp-range=192.0.2.20,192.0.2.50,255.255.255.0,60m
dhcp-option=option:router,192.0.2.1
dhcp-option=option:dns-server,1.1.1.1
""")
    put("etc/ferrite/dnsmasq-dns.conf", "port=0\n")
    put(NET + "10-ferrite-wan.network", """[Match]
Name=wan0
[Network]
Address=198.51.100.1/24
Gateway=198.51.100.2
LinkLocalAddressing=no
IPv6AcceptRA=no
""")
    put(NET + "20-ferrite-lan.netdev", "[NetDev]\nName=br-lan\nKind=bridge\n")
    put(NET + "21-ferrite-lan-bridge.network", """[Match]
Name=br-lan
[Network]
Address=192.0.2.1/24
ConfigureWithoutCarrier=yes
IPv6AcceptRA=no
""")
    ports = "lan0 lan1 lan2 lan3" if ROUTING else "lan0 lan1"
    put(NET + "22-ferrite-lan-ports.network", f"[Match]\nName={ports}\n[Network]\nBridge=br-lan\nLinkLocalAddressing=no\n")
    put("opt/lease.sh", """#!/bin/sh
if [ "$1" = bound ]; then
    printf '%s %s %s\\n' "$ip" "$router" "$dns" >/run/lab-lease
fi
""", 0o755)
    put("opt/links.sh", """#!/bin/bash
set -eu
grep -Eq 'ferritelab.stage=[12]' /proc/cmdline
test -f /opt/ferrite-boot-lab
test "$(ls /sys/class/net)" = lo
for name in visitor home isp; do ip netns add "$name"; done
ip link add lan0 type veth peer name pc0 netns visitor
ip link add lan1 type veth peer name pc0 netns home
ip link add wan0 type veth peer name pc0 netns isp
for name in visitor home isp; do ip -n "$name" link set pc0 up; done
ip -n visitor link add link pc0 name tag33 type vlan id 33
ip -n visitor link set tag33 up
ip -n isp addr add 198.51.100.2/24 dev pc0
ip -n isp addr add 1.1.1.1/32 dev pc0
tc qdisc add dev wan0 root handle 55: fq_codel
""", 0o755)
    if ROUTING:
        with (ROOT / "opt/links.sh").open("a") as script:
            script.write("""for id in 2 3; do
    name=branch$id
    ip netns add "$name"
    ip link add "lan$id" type veth peer name pc0 netns "$name"
    ip -n "$name" link set lo up
    ip -n "$name" link set pc0 up
    ip -n "$name" addr add "192.0.2.$id/24" dev pc0
    ip -n "$name" addr add 10.77.0.9/32 dev lo
done
""")
    put(UNITS + "lab-links.service", """[Unit]
Description=Ferrite isolated peers
DefaultDependencies=no
After=systemd-udevd.service local-fs.target
Before=systemd-networkd.service network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/links.sh
""")
    put(UNITS + "lab-check.service", """[Unit]
Description=Ferrite boot checks
Wants=network-online.target
After=network-online.target lab-links.service ferrite-agent.service ferrite-dnsmasq.service ferrite-guest.service
[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /opt/guest-boot-check.py
ExecStopPost=/usr/bin/systemctl --no-block poweroff
StandardOutput=journal+console
StandardError=journal+console
RuntimeMaxSec=240
""")
    for name in ["lab-links.service", "ferrite-firewall.service"]:
        unit(name, "sysinit")
    for name in ["ferrite-agent.service", "ferrite-dnsmasq.service", "lab-check.service"]:
        unit(name, "multi-user")


if __name__ == "__main__":
    if os.geteuid() == 0 or os.uname().machine != "aarch64" or not Path("/etc/debian_version").read_text().startswith("13."):
        raise SystemExit("只能在 Debian 13 arm64 实验机以普通用户构建")
    if ROOT.exists() or RAM.exists() or not re.fullmatch(r"ferrite-boot\.[A-Za-z0-9]{8}", Path.cwd().name):
        raise SystemExit("只能在本次独立临时目录构建")
    os.umask(0o022)
    ramdisk()
    filesystem()
    network()
