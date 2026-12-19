#!/bin/bash
# 只在 Debian 13 arm64 实验机的专用临时目录运行。每次执行前核对隔离条件和恢复步骤。
# --prepare 只生成文件，不启动子机。默认一次执行包含同一磁盘的两次冷启动。
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
[[ $EUID != 0 && $(uname -m) == aarch64 && $(id -un) = lab ]]
grep -q '^13\.' /etc/debian_version
[[ $PWD == "$HOME"/ferrite-boot.???????? && -O . && ! -L . && -f guest.json ]]
[[ ! -e /var/lib/ferrite/agent-pending.json && ! -e /var/lib/ferrite/panel/config/tls.pending.json ]]
[[ ! -e first.log && ! -e second.log && ! -e started ]]
prepare=0
routing=0
if [[ ${1:-} = --prepare ]]; then prepare=1; shift; fi
if [[ ${1:-} = --routing ]]; then routing=1; shift; fi
[[ $# = 0 ]]
if [[ $prepare = 1 ]]; then
    [[ ! -e disk.raw && ! -e initrd.gz ]]
    if [[ ! -e tree && ! -e ram ]]; then FERRITE_LAB_ROUTING="$routing" python3 guest-boot-image.py; fi
    [[ -f tree/opt/ferrite-boot-lab && ! -L tree && ! -L ram && -x ram/init ]]
    cmp guest-boot-check.py tree/opt/guest-boot-check.py
    if [[ $routing = 1 ]]; then
        cmp guest-boot-routing.py tree/opt/lab_routing.py
    else
        [[ ! -e tree/opt/lab_routing.py ]]
    fi
    printf '%s\n' "$routing" >boot-mode
    cmp src/target/debug/ferrite-agent tree/opt/ferrite/current/bin/ferrite-agent
    systemd-analyze --root="$PWD/tree" --man=no verify lab-links.service lab-check.service \
        ferrite-firewall.service ferrite-agent.service ferrite-dnsmasq.service systemd-networkd.service
    for service in lab-links lab-check ferrite-firewall ferrite-agent ferrite-dnsmasq systemd-networkd; do
        [[ $(systemctl --root="$PWD/tree" is-enabled "$service.service") = enabled ]]
    done
    (cd ram && find . -print0 | cpio --quiet --null -o -H newc --owner=0:0 | gzip -1) >initrd.gz
    gzip -t initrd.gz
    truncate -s 768M disk.raw
    fakeroot sh -ec 'chown -hR 0:0 tree; mkfs.ext4 -q -F -m 0 -d tree disk.raw'
    debugfs -R 'stat /opt/ferrite/current/bin/ferrite-agent' disk.raw 2>/dev/null | grep -Eq 'User: +0 +Group: +0'
    debugfs -R 'cat /etc/ferrite/firewall.nft' disk.raw 2>/dev/null | cmp - tree/etc/ferrite/firewall.nft
    sha256sum boot-mode disk.raw initrd.gz /boot/vmlinuz guest-boot-check.py guest-boot-image.py guest-boot.sh >prepared.sha256
    echo "临时磁盘与启动文件离线校验通过"
    exit 0
fi
[[ $(cat boot-mode) = "$routing" && -f disk.raw && -O disk.raw && ! -L disk.raw && -f prepared.sha256 ]]
sha256sum --quiet -c prepared.sha256
qemu="$PWD/tools/usr/bin/qemu-system-aarch64"
[[ -x "$qemu" ]]
export QEMU_LIB="$PWD/tools/usr/lib/aarch64-linux-gnu"
LD_LIBRARY_PATH="$QEMU_LIB" "$qemu" --version | head -n 1
# 不接入用户网络、虚拟交换机、宿主目录、物理磁盘或管理端口。
boot(){
    local phase=$1 log=$2
    local status=0
    LD_LIBRARY_PATH="$QEMU_LIB" timeout --kill-after=10 420 "$qemu" \
        -no-user-config -nodefaults -machine virt,gic-version=3 -accel tcg,thread=multi -cpu max -smp 2 -m 1024 \
        -nic none -display none -monitor none -serial stdio -no-reboot \
        -L "$PWD/tools/usr/share/qemu" -kernel /boot/vmlinuz -initrd initrd.gz \
        -drive file=disk.raw,format=raw,if=none,id=testdisk -device virtio-blk-pci,drive=testdisk \
        -device virtio-rng-pci -append "console=ttyAMA0 root=/dev/vda rw panic=1 systemd.show_status=error ferritelab.stage=$phase ferritelab.routing=$routing" \
        </dev/null >"$log" 2>&1 || status=$?
    grep -a 'LAB:' "$log" || :
    if [[ $status != 0 ]] || ! grep -aq "LAB: PASS $phase" "$log" || ! grep -aiq 'Power down' "$log"; then
        echo "第 $phase 次启动未通过，退出码 $status" >&2
        tail -60 "$log" >&2
        exit 1
    fi
}
mkdir started
boot 1 first.log
boot 2 second.log
echo "两次冷启动及停用恢复通过"
