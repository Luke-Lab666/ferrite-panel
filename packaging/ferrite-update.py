#!/usr/bin/python3 -I
"""Ferrite 本机更新器。只由主机管理员运行，不向 panel 和 agent 开放下载及安装接口。"""
import base64
import contextlib
import fcntl
import gzip
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import signal

OPT = Path("/opt/ferrite")
VAR = Path("/var/lib/ferrite")
ETC = Path("/etc/ferrite")
UNITS = Path("/etc/systemd/system")
CURRENT = OPT / "current"
DATA = VAR / "panel"
BACKUPS = VAR / "backups"
STATE = VAR / "update-pending.json"
SOURCE = ETC / "update.json"
RECORD = VAR / "update-record.json"
LOCK = Path("/run/ferrite-ctl.lock")
SERVICES = ("ferrite-agent.service", "ferrite-panel.service")
SUPPORT = ("ferrite-recover.service", "ferrite-update.service", "ferrite-update.timer")
LEGACY = {"VERSION", "ARCH", "bin/ferrite-agent", "bin/ferrite-panel", "install.sh", "ferrite-ctl",
          "panel.env", *("systemd/" + u for u in SERVICES)}
FILES = LEGACY | {"ferrite-update.py", "LICENSE", "MPL-SOURCES.tar", "THIRD_PARTY_NOTICES.txt",
                  "docs/handbook.md", "docs/compatibility.md", "docs/licensing.md",
                  *("systemd/" + u for u in SUPPORT)}
EXECUTABLE = {"bin/ferrite-agent", "bin/ferrite-panel", "install.sh", "ferrite-ctl"}
MAX_ARCHIVE = 64 * 1024**2
MAX_CONTENT = 192 * 1024**2
RESERVE = 64 * 1024**2
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "SYSTEMD_PAGER": "cat"}


class Failure(Exception):
    """只返回固定的错误描述，不打印源地址、远端正文或用户配置。"""


def require(ok, msg):
    if not ok:
        raise Failure(msg)


def command(*args, timeout=45):
    try:
        return subprocess.run(args, check=True, timeout=timeout, stdin=subprocess.DEVNULL, env=ENV,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
    except (subprocess.SubprocessError, OSError) as e:
        raise Failure("本机命令失败，请检查 " + Path(args[0]).name) from e


def system(*args):
    return command("systemctl", *args, timeout=125)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(f.name, path)
            sync_dir(path.parent)
        finally:
            Path(f.name).unlink(missing_ok=True)


def save(path, obj):
    write(path, (json.dumps(obj, sort_keys=True) + "\n").encode())


def read(path, limit=16384):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit, "文件缺失、类型或大小不符")
    return path.read_bytes()


def metadata(path):
    require(path.stat().st_uid == 0 and not path.stat().st_mode & 0o077, "更新记录或配置权限异常")
    return json.loads(read(path))


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(256 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def version(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9][A-Za-z0-9.+~-]{0,62}", value)
            and ".." not in value, "版本号无效")
    return value


def stable(value):
    require(re.fullmatch(r"(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2}", version(value)), "自动更新只接受稳定版本")
    return tuple(map(int, value.split(".")))


def architecture():
    arch = command("dpkg", "--print-architecture").decode().strip()
    require(arch in ("amd64", "arm64"), "不支持此架构")
    return arch


def release(v):
    return OPT / "releases" / version(v)


def installed():
    v = version(read(CURRENT / "VERSION", 80).decode().strip())
    require(CURRENT.is_symlink() and CURRENT.resolve() == release(v) and not release(v).is_symlink(), "当前版本链接异常")
    return v


def check_tree(path, arch, expected=None, legacy=False):
    """校验完整目录、文件类型和摘要。拒绝重复名称、额外文件、链接和路径偏移。"""
    require(path.is_dir() and not path.is_symlink(), "安装目录无效")
    manifest = {}
    for line in read(path / "SHA256SUMS").decode("ascii").splitlines():
        m = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_./-]+)", line)
        require(m and m[2] not in manifest and m[2] in FILES, "清单含未知或重复的文件")
        manifest[m[2]] = m[1]
    require(set(manifest) == FILES or (legacy and set(manifest) == LEGACY), "安装清单不完整")
    dirs = {"systemd", "bin"} | ({"docs"} if set(manifest) == FILES else set())
    seen = set()
    for entry in path.rglob("*"):
        name = entry.relative_to(path).as_posix()
        mode = entry.lstat()
        require(not mode.st_mode & 0o7022, "目录或文件权限不安全")
        if name in dirs:
            require(stat.S_ISDIR(mode.st_mode), "安装目录类型错误")
            continue
        require(stat.S_ISREG(mode.st_mode) and mode.st_nlink == 1 and
                name in set(manifest) | {"SHA256SUMS"}, "安装内容不符合清单")
        if name in manifest:
            require(sha(entry) == manifest[name], "文件摘要不匹配")
        seen.add(name)
    require(seen == set(manifest) | {"SHA256SUMS"}, "缺少安装文件")
    v = version(read(path / "VERSION", 80).decode().strip())
    require((expected is None or expected == v) and read(path / "ARCH", 10).decode().strip() == arch,
            "版本或架构与目标不符")
    return v


def extract(archive, stage, arch, expected=None):
    """只流式写入包内固定普通文件。先验证签名或离线摘要，再调用此函数。"""
    require(0 < archive.stat().st_size <= MAX_ARCHIVE, "安装包大小异常")
    # 先限制解压流长度，再交给 tarfile 解析元数据。
    with tempfile.TemporaryFile(dir=stage.parent) as raw:
        with gzip.open(archive, "rb") as gz:
            while buf := gz.read(256 * 1024):
                require(raw.tell() + len(buf) <= MAX_CONTENT, "安装包解压后过大")
                raw.write(buf)
        raw.seek(0)
        seen = set()
        root = None
        with tarfile.open(fileobj=raw, mode="r:") as tar:
            for item in tar:
                require(item.name not in seen and len(seen) < len(FILES) + 6, "安装包文件重复或过多")
                seen.add(item.name)
                top, _, name = item.name.partition("/")
                root = root or top
                require(top == root and top.startswith("ferrite-") and item.uid == item.gid == 0,
                        "归档目录或属主异常")
                if item.isdir():
                    require(name in ("", "bin", "systemd", "docs"), "额外的归档目录")
                    continue
                require(name in FILES | {"SHA256SUMS"} and item.isreg() and not item.sparse
                        and 0 < item.size <= MAX_CONTENT, "拒绝未知文件、链接或特殊文件")
                out = stage / name
                out.parent.mkdir(mode=0o755, exist_ok=True)
                with tar.extractfile(item) as src, out.open("xb") as dst:
                    shutil.copyfileobj(src, dst, 256 * 1024)
                    dst.flush()
                    os.fchmod(dst.fileno(), 0o755 if name in EXECUTABLE else 0o644)
                    os.fsync(dst.fileno())
                out.parent.chmod(0o755)
                sync_dir(out.parent)
    v = check_tree(stage, arch, expected)
    require(root == f"ferrite-{v}-{arch}", "归档名称与内容不符")
    return v


def check_source(url):
    u = urllib.parse.urlsplit(url)
    require(u.scheme == "https" and u.hostname and not u.username and not u.password and
            re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[a-zA-Z0-9_.~-]+)*/?", url)
            and u.port != 0 and not set(u.path.split("/")) & {".", ".."}, "请指定无凭据、无参数的 HTTPS 更新目录")
    return u


# 单个文件的下载总时限（秒）
FETCH_SECONDS = 180


def fetch(url, name, path, limit):
    u = check_source(url)
    conn = http.client.HTTPSConnection(u.hostname, u.port, timeout=15, context=ssl.create_default_context())
    try:
        conn.request("GET", u.path.rstrip("/") + "/" + name, headers={"Accept-Encoding": "identity"})
        sock = conn.sock  # 响应带 Connection: close 时 getresponse 会把 conn.sock 置空，先留住
        res = conn.getresponse()
        require(res.status == 200 and not res.getheader("Content-Encoding") and
                (res.length is None or 0 < res.length <= limit), "更新源拒绝、重定向或响应超限")
        end = time.monotonic() + FETCH_SECONDS
        with path.open("xb") as f:
            while True:
                # 每次读取的等待都不超过剩余时间，read1 有多少取多少：慢速推送也不能拖过总时限
                left = end - time.monotonic()
                require(left > 0, "下载超时或过大")
                sock.settimeout(min(15, left))
                try:
                    block = res.read1(128 * 1024)
                except OSError:  # 含超时（3.9 的 socket.timeout 不是 TimeoutError）
                    raise Failure("下载超时或中断") from None
                if not block:
                    break
                require(time.monotonic() <= end and f.tell() + len(block) <= limit, "下载超时或过大")
                f.write(block)
    finally:
        conn.close()


def public_key(pem):
    # 只允许标准 SubjectPublicKeyInfo Ed25519 公钥，绝不接收或保存签名私钥。
    match = re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\s+([a-zA-Z0-9+/=\s]+)-----END PUBLIC KEY-----\s*", pem)
    require(match, "需单独提供 Ed25519 PEM 公钥")
    der = base64.b64decode(b"".join(match[1].split()), validate=True)
    require(len(der) == 44 and der[:12] == bytes.fromhex("302a300506032b6570032100"), "公钥类型不符")
    return pem.decode("ascii")


def verify_manifest(path, signature, pem, arch, now):
    raw = read(path)
    sig = read(signature, 64)
    require(len(sig) == 64, "签名长度错误")
    with tempfile.TemporaryDirectory() as td:
        key = Path(td) / "key.pem"
        key.write_text(public_key(pem.encode("ascii")))
        # 验签与解析使用同一份字节，不重新打开可被替换的输入文件。
        message = Path(td) / "manifest"
        detached = Path(td) / "signature"
        message.write_bytes(raw)
        detached.write_bytes(sig)
        try:
            command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", key,
                    "-rawin", "-in", message, "-sigfile", detached)
        except Failure as e:
            raise Failure("发布签名未通过，已拒绝更新") from e
    info = json.loads(raw)
    require(set(info) == {"format", "version", "arch", "sha256", "size", "issued", "expires", "from"}
            and info["format"] == 1 and info["arch"] == arch, "发布清单格式或架构不符")
    stable(info["version"])
    require(type(info["size"]) is int and 0 < info["size"] <= MAX_ARCHIVE and
            re.fullmatch(r"[a-f0-9]{64}", info["sha256"]), "发布清单大小或摘要无效")
    require(all(type(info[k]) is int for k in ("issued", "expires")) and
            info["issued"] <= now < info["expires"] <= info["issued"] + 31 * 86400, "发布清单过期或系统时钟异常")
    require(isinstance(info["from"], list) and 0 < len(info["from"]) <= 64, "缺少兼容版本清单")
    for source in info["from"]:
        version(source)
    return info


def check_target(info, current, highest):
    target = stable(info["version"])
    if info["version"] == current:
        return False
    require(current in info["from"], "发布者未确认当前版本可以直接升级")
    require(target > stable(current.split("+", 1)[0]) and target > stable(highest),
            "拒绝旧版本、重放或已回滚的自动更新")
    return True


def space(path, needed):
    require(shutil.disk_usage(path).free >= needed + RESERVE, "可用空间不足，未切换版本")


def copy_file(source, dest, limit):
    require(source.is_file() and not source.is_symlink(), "输入文件不是普通文件")
    with source.open("rb") as src, dest.open("xb") as out:
        require(stat.S_ISREG(os.fstat(src.fileno()).st_mode), "安装包不是普通文件")
        while block := src.read(256 * 1024):
            require(out.tell() + len(block) <= limit, "输入文件过大")
            out.write(block)


def check_download(pkg, info):
    require(pkg.stat().st_size == info["size"] and sha(pkg) == info["sha256"], "安装包与签名清单不匹配")


def panel_address():
    env = read(ETC / "panel.env").decode()
    matches = re.findall(r"^FERRITE_LISTEN=(.+)$", env, re.M)
    require(len(matches) == 1, "请核实 panel.env 监听地址")
    host, port = matches[0].rsplit(":", 1)
    ip = ipaddress.ip_address(host.strip("[]"))
    require(port.isdigit() and 0 < int(port) <= 65535, "面板端口无效")
    return ("127.0.0.1" if ip.is_unspecified else str(ip), int(port))


def healthy(v, wait=0):
    end = time.monotonic() + wait
    while True:
        try:
            for name in SERVICES:
                unit = name.removesuffix(".service")
                pid = int(system("show", "--value", "-p", "MainPID", name))
                require(pid > 1 and Path(f"/proc/{pid}/exe").resolve() == release(v) / "bin" / unit,
                        "服务进程版本不匹配")
            command(CURRENT / "bin/ferrite-agent", "ping", timeout=5)
            conn = http.client.HTTPConnection(*panel_address(), timeout=4)
            try:
                conn.request("GET", "/api/health", headers={"Host": "localhost"})
                res = conn.getresponse()
                report = json.loads(res.read(4096))
                require(res.status == 200 and report["status"] == "ok" and report["version"] == v, "面板健康检查失败")
            finally:
                conn.close()
            return
        except (Failure, OSError, ValueError, KeyError, http.client.HTTPException):
            if time.monotonic() >= end:
                raise Failure("服务健康检查未通过") from None
            time.sleep(1)


def pending():
    for path in (VAR / "agent-pending.json", DATA / "config/tls.pending.json"):
        require(not os.path.lexists(path), "存在待确认的系统或 HTTPS 变更")
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect("/run/ferrite/agent.sock")
        s.sendall(b'{"op":"status"}\n')
        s.shutdown(socket.SHUT_WR)
        reply = json.loads(s.makefile().readline(65536))
        require(reply["status"] == "status" and not reply["busy"] and reply["pending"] is None,
                "执行服务忙或有待确认变更")
    reboot = VAR / "reboot-plan.json"
    if reboot.exists():
        plan = json.loads(read(reboot))
        require(plan["next"] is None, "有已安排的重启任务，请先核对或取消")


def database(folder):
    db = folder / "ferrite.db"
    require(db.is_file() and not db.is_symlink(), "面板数据库缺失")
    with contextlib.closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        require(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                and not conn.execute("PRAGMA foreign_key_check").fetchone(), "面板数据库校验失败")
        require(not conn.execute("SELECT 1 FROM module_state WHERE module GLOB '*_pending' LIMIT 1").fetchone(),
                "面板变更尚未完成")


def data_size():
    require(DATA.is_dir() and not DATA.is_symlink(), "面板数据目录异常")
    total = 0
    for path in DATA.rglob("*"):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
                "面板数据包含链接或特殊文件，请先检查")
        total += info.st_size + 4096
    return total


def backup_path(value, v):
    path = Path(value)
    require(path.parent == BACKUPS and re.fullmatch(re.escape(version(v)) + r"-[0-9]{8}-[0-9]{6}\.tar\.gz", path.name),
            "退回归档路径异常")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0 and
            stat.S_IMODE(info.st_mode) == 0o600, "退回归档权限异常")
    return path


def backup(v):
    path = BACKUPS / (v + "-" + time.strftime("%Y%m%d-%H%M%S") + ".tar.gz")
    require(not os.path.lexists(path), "同名备份已存在，请稍后再试")
    with tempfile.NamedTemporaryFile(dir=BACKUPS, delete=False) as f:
        try:
            with tarfile.open(fileobj=f, mode="w:gz", compresslevel=1) as archive:
                archive.add(DATA, arcname="panel")
            f.flush()
            os.fsync(f.fileno())
            command("gzip", "-t", f.name, timeout=180)
            os.replace(f.name, path)
            sync_dir(BACKUPS)
        finally:
            Path(f.name).unlink(missing_ok=True)
    return path


def restore(path, digest):
    require(sha(path) == digest, "退回备份校验未通过，未覆盖当前数据")
    account = pwd.getpwnam("ferrite")
    with tempfile.TemporaryDirectory(dir=VAR) as tmp:
        base = Path(tmp)
        with tarfile.open(path, "r:gz") as archive:
            for item in archive:
                parts = Path(item.name).parts
                require(parts and parts[0] == "panel" and ".." not in parts and
                        (item.isreg() or item.isdir()), "退回备份含未知文件类型")
                dest = base / item.name
                if item.isdir():
                    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with archive.extractfile(item) as source, dest.open("xb") as file:
                        shutil.copyfileobj(source, file, 256 * 1024)
                        file.flush()
                        os.fsync(file.fileno())
        restored = base / "panel"
        database(restored)
        for f in [restored, *restored.rglob("*")]:
            os.chown(f, account.pw_uid, account.pw_gid)
            os.chmod(f, 0o700 if f.is_dir() else 0o600)
            if f.is_dir():
                sync_dir(f)
        if DATA.exists():
            os.replace(DATA, base / "prior")
        os.replace(restored, DATA)
        sync_dir(VAR)


def fingerprint():
    # 排除流量、租约和 IPv6 剩余寿命等正常变化的值。
    values = [command("ip", "-br", "addr"), command("ip", "-4", "route"), command("ip", "-4", "rule"),
              command("ip", "-6", "rule"), command("nft", "-s", "-t", "list", "ruleset"),
              Path("/etc/resolv.conf").read_bytes() if Path("/etc/resolv.conf").exists() else b""]
    values.append(re.sub(rb"expires [0-9.]+sec", b"expires", command("ip", "-6", "route")))
    return hashlib.sha256(b"\0".join(values)).hexdigest()


def install_support():
    # 在切换前独立保存救援入口。即使 current 无法解析，启动时仍能恢复旧版本。
    write(OPT / "recover.py", read(CURRENT / "ferrite-update.py", 256 * 1024), 0o700)
    for unit in SUPPORT:
        write(UNITS / unit, read(CURRENT / "systemd" / unit), 0o644)
    system("daemon-reload")
    system("enable", "--now", SUPPORT[0])


def switch(v, boot=False):
    link = OPT / ".next"
    link.unlink(missing_ok=True)
    link.symlink_to(release(v))
    os.replace(link, CURRENT)
    sync_dir(OPT)
    for unit in SERVICES:
        write(UNITS / unit, read(CURRENT / "systemd" / unit), 0o644)
    if not boot:
        system("daemon-reload")


def restart(v):
    for name in SERVICES:
        system("restart", name)
    healthy(v, 60)
    time.sleep(2)
    healthy(v)
    database(DATA)


def previous():
    saved = VAR / "install-previous"
    if not saved.exists():
        return None
    v = version(read(saved).decode().strip())
    path = backup_path(read(VAR / "install-backup").decode().strip(), v)
    pin = VAR / "install-backup.sha256"
    digest = read(pin).decode().strip() if pin.exists() else sha(path)
    return dict(version=v, archive=str(path), digest=digest)


def remember(prev):
    for key, field in [("install-backup", "archive"), ("install-backup.sha256", "digest"), ("install-previous", "version")]:
        path = VAR / key
        if prev:
            write(path, (prev[field] + "\n").encode())
        else:
            path.unlink(missing_ok=True)
    sync_dir(VAR)


def finish():
    STATE.unlink()
    sync_dir(VAR)


def recover(boot=False):
    if not STATE.exists():
        print("没有未完成的升级")
        return
    change = metadata(STATE)
    old = version(change["old"])
    check_tree(release(old), architecture(), old, legacy=True)
    if change["snapshot"]:
        path = backup_path(change["snapshot"], old)
        if not boot:
            system("stop", SERVICES[1])
        switch(old, boot)
        restore(path, change["sha256"])
        remember(change["previous"])
        if not boot:
            restart(old)
    elif not boot:
        system("start", SERVICES[1])
        healthy(old, 60)
    finish()
    print("已恢复原版本", old)


def prune():
    # 仅轮转本工具命名的备份，保留当前退回目标和未识别的资料。
    keep = previous()
    archives = sorted((p for p in BACKUPS.glob("*.tar.gz") if re.fullmatch(
        r"[0-9][A-Za-z0-9.+~-]{0,62}-[0-9]{8}-[0-9]{6}\.tar\.gz", p.name) and not p.is_symlink()),
        key=lambda p: p.stat().st_mtime_ns, reverse=True)
    for path in archives[3:]:
        if not keep or str(path) != keep["archive"]:
            path.unlink()

    retained = {installed(), keep["version"] if keep else None}
    arch = architecture()
    for path in (OPT / "releases").iterdir():
        if path.name in retained or path.is_symlink() or not path.is_dir():
            continue
        try:
            check_tree(path, arch, path.name, legacy=True)
        except (Failure, OSError, ValueError):
            continue
        shutil.rmtree(path)


def change_to(v, rollback=None, automatic=False, reset=False):
    require(not STATE.exists(), "有中断的升级，请先运行 ferrite-ctl recover")
    old = installed()
    require(v != old or reset or rollback, "目标已经是当前版本")
    arch = architecture()
    check_tree(CURRENT.resolve(), arch, old, legacy=True)
    check_tree(release(v), arch, v, legacy=bool(rollback))
    pending()
    if not rollback:
        healthy(old)
    database(DATA)
    space(VAR, 3 * data_size())
    if rollback:
        path = backup_path(rollback["archive"], v)
        require(sha(path) == rollback["digest"], "退回备份校验未通过")
        command("gzip", "-t", path, timeout=180)
    before = fingerprint()
    install_support()
    transaction = dict(old=old, snapshot=None, previous=previous())
    save(STATE, transaction)
    try:
        system("stop", SERVICES[1])
        pending()
        database(DATA)
        space(VAR, 3 * data_size())
        saved = backup(old)
        transaction.update(snapshot=str(saved), sha256=sha(saved))
        save(STATE, transaction)
        if reset:
            # 仅重置面板私有数据。保留服务地址、所有系统网络配置、外部卷和 agent 状态。
            account = pwd.getpwnam("ferrite")
            with tempfile.TemporaryDirectory(dir=VAR) as tmp:
                os.replace(DATA, Path(tmp) / "previous")
                DATA.mkdir(mode=0o700)
                os.chown(DATA, account.pw_uid, account.pw_gid)
                sync_dir(VAR)
        elif rollback:
            restore(path, rollback["digest"])
        switch(v)
        restart(v)
        require(fingerprint() == before, "网络状态发生变化")
        remember(None if rollback else dict(version=old, archive=str(saved), digest=transaction["sha256"]))
        if automatic:
            save(RECORD, {"highest": v})
        finish()
    except BaseException as e:
        try:
            recover()
        except Exception as failure:
            raise Failure("恢复尚未完成，保留备份和恢复记录，请在控制台运行 ferrite-ctl recover") from failure
        raise Failure("切换未通过，已恢复原程序和面板数据") from e
    print("切换成功，当前版本", v, "，网络指纹一致")
    try:
        prune()
    except Exception:
        print("备份轮转未完成，请检查磁盘空间", file=sys.stderr)


def stage_and_run(pkg, arch, expected=None, automatic=False):
    with tempfile.TemporaryDirectory(dir=OPT, prefix=".stage-") as tmp:
        stage = Path(tmp)
        target = extract(pkg, stage, arch, expected)
        destination = release(target)
        if destination.exists():
            check_tree(destination, arch, target)
            require(sha(stage / "SHA256SUMS") == sha(destination / "SHA256SUMS"), "同版本已有其他内容")
        else:
            os.replace(stage, destination)
            sync_dir(destination.parent)
        change_to(target, automatic=automatic)


def source_config():
    if not SOURCE.exists():
        return None
    cfg = metadata(SOURCE)
    check_source(cfg["url"])
    public_key(cfg["key"].encode("ascii"))
    require(type(cfg["auto"]) is bool and type(cfg["enabled"]) is bool, "更新设置损坏")
    return cfg


def high_water():
    return metadata(RECORD)["highest"] if RECORD.exists() else "0.0.0"


def configure(url, keyfile, auto):
    check_source(url)
    pem = public_key(read(Path(keyfile), 1024))
    command("openssl", "version")
    install_support()
    save(SOURCE, dict(url=url, key=pem, auto=auto, enabled=True))
    if auto:
        system("enable", "--now", "ferrite-update.timer")
    else:
        system("disable", "--now", "ferrite-update.timer")
    print("已启用每日签名更新" if auto else "已配置签名源，仅按命令检查")
    print("公钥 PEM SHA-256", hashlib.sha256(pem.encode("ascii")).hexdigest())


def disable():
    if SOURCE.exists():
        cfg = metadata(SOURCE)
        cfg.update(auto=False, enabled=False)
        save(SOURCE, cfg)
    if (UNITS / "ferrite-update.timer").exists():
        system("disable", "--now", "ferrite-update.timer")
    print("更新检查和定时安装已关闭。已配置的公钥仍用于本地包验证。")


def online(op):
    cfg = source_config()
    if op == "scheduled" and not (cfg and cfg["auto"] and cfg["enabled"]):
        return
    require(cfg and cfg["enabled"], "未启用更新源，不发起外部请求")
    arch = architecture()
    v = installed()
    if op != "check":
        pending()
    if op == "scheduled":
        require(not (VAR / "update-blocked").exists(), "上次自动更新未完成，请先人工核对")
    with tempfile.TemporaryDirectory(dir=OPT, prefix=".fetch-") as tmp:
        manifest = Path(tmp) / f"stable-{arch}.json"
        sig = Path(str(manifest) + ".sig")
        fetch(cfg["url"], manifest.name, manifest, 16384)
        fetch(cfg["url"], sig.name, sig, 64)
        info = verify_manifest(manifest, sig, cfg["key"], arch, int(time.time()))
        if not check_target(info, v, high_water()):
            print("当前版本已是目标版本", v)
            return
        print("签名通过，可升级到", info["version"])
        if op == "check":
            return
        space(OPT, MAX_ARCHIVE + 2 * MAX_CONTENT)
        pkg = Path(tmp) / f"ferrite-{info['version']}-{arch}.tar.gz"
        fetch(cfg["url"], pkg.name, pkg, info["size"])
        check_download(pkg, info)
        require(int(time.time()) < info["expires"], "下载期间签名清单已过期")
        if op == "scheduled":
            write(VAR / "update-blocked", b"1\n")
        stage_and_run(pkg, arch, info["version"], True)
        (VAR / "update-blocked").unlink(missing_ok=True)


def pinned_install(src, archive):
    """卸载时保留了发布者公钥：重新安装也要用它核对签名清单，解压目录须与签名归档一致。
    返回 False 表示没有固定公钥，按首次安装处理（由管理员先用独立工具验证）。"""
    cfg = source_config()
    if not cfg:
        return False
    require(archive, "这台主机保留了发布者公钥，请加 --archive <安装包.tar.gz>，同目录放签名清单")
    arch = architecture()
    pkg = Path(archive)
    require(pkg.is_file() and not pkg.is_symlink(), "安装包不存在或不是普通文件")
    with tempfile.TemporaryDirectory(prefix="ferrite-pin-") as tmp:
        local = Path(tmp) / "local.tar.gz"
        copy_file(pkg, local, MAX_ARCHIVE)
        manifest = Path(tmp) / f"stable-{arch}.json"
        sig = Path(str(manifest) + ".sig")
        for dest in [manifest, sig]:
            copy_file(pkg.parent / dest.name, dest, 16384)
        info = verify_manifest(manifest, sig, cfg["key"], arch, int(time.time()))
        check_download(local, info)
        require(stable(info["version"]) >= stable(high_water()), "拒绝低于历史已安装签名版本的安装包")
        stage = Path(tmp) / "stage"
        stage.mkdir()
        require(extract(local, stage, arch, info["version"]) == info["version"], "归档版本与签名清单不符")
        require(sha(stage / "SHA256SUMS") == sha(Path(src) / "SHA256SUMS"), "解压目录与签名归档内容不一致")
    print("已用固定公钥核对签名", info["version"])
    return True


def offline(path):
    pending()
    # 迁移旧的本地运维流程；一旦设置公钥，禁用定时器也不会解除签名要求。
    arch = architecture()
    cfg = source_config()
    pkg = Path(path)
    require(pkg.is_file() and not pkg.is_symlink(), "本地安装包不存在或不是普通文件")
    space(OPT, MAX_ARCHIVE + 2 * MAX_CONTENT)
    with tempfile.TemporaryDirectory(dir=OPT, prefix=".fetch-") as tmp:
        local = Path(tmp) / "local.tar.gz"
        copy_file(pkg, local, MAX_ARCHIVE)
        if cfg:
            manifest = Path(tmp) / f"stable-{arch}.json"
            sig = Path(str(manifest) + ".sig")
            for dest in [manifest, sig]:
                copy_file(pkg.parent / dest.name, dest, 16384)
            info = verify_manifest(manifest, sig, cfg["key"], arch, int(time.time()))
            check_download(local, info)
            require(check_target(info, installed(), high_water()), "已经是当前版本")
            stage_and_run(local, arch, info["version"], True)
        else:
            expected = read(Path(path + ".sha256"), 1024).decode().split()[0]
            require(sha(local) == expected, "本地包摘要不匹配")
            print("仅验证本地包摘要，未配置发布者公钥")
            stage_and_run(local, arch)
        (VAR / "update-blocked").unlink(missing_ok=True)


def doctor():
    v = installed()
    check_tree(CURRENT.resolve(), architecture(), v, legacy=True)
    require(not STATE.exists(), "发现中断的更新，请先运行 ferrite-ctl recover")
    healthy(v)
    pending()
    database(DATA)
    space(VAR, 3 * data_size())
    prev = previous()
    if prev:
        check_tree(release(prev["version"]), architecture(), prev["version"], legacy=True)
        require(sha(Path(prev["archive"])) == prev["digest"], "退回归档校验失败")
        command("gzip", "-t", prev["archive"], timeout=180)
    print("当前版本", v, "程序、服务、数据库和可用空间正常")
    print("退回目标", prev["version"] if prev else "尚无备份")
    status()


def status():
    cfg = source_config()
    print("更新状态", "关闭" if not cfg or not cfg["enabled"] else "自动安装" if cfg["auto"] else "手动检查")
    print("签名验证", "已固定公钥" if cfg else "未配置，仅允许管理员本地升级")
    if (VAR / "update-blocked").exists():
        print("上次自动更新未完成，定时安装已暂停")
    if STATE.exists():
        print("检测到中断，请执行 ferrite-ctl recover")


def main(args):
    os.umask(0o077)
    if len(args) == 2 and args[0] == "check-tree":
        print("包内校验通过", check_tree(Path(args[1]), architecture()))
        return
    if len(args) == 4 and args[0] == "verify":
        pkg, manifest, key = map(Path, args[1:])
        info = verify_manifest(manifest, Path(str(manifest) + ".sig"), public_key(read(key, 1024)),
                               architecture(), int(time.time()))
        check_download(pkg, info)
        print("签名和摘要通过", info["version"])
        return
    require(os.getuid() == 0, "请使用主机管理员账号")
    if len(args) in (2, 3) and args[0] == "pinned-install":
        pinned_install(Path(args[1]), args[2] if len(args) == 3 else None)
        return
    if args == ["recover-boot"] and not STATE.exists():
        return
    with LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise Failure("另一个管理操作正在运行") from e
        if args in (["recover"], ["recover-boot"]):
            recover(boot=args == ["recover-boot"])
        elif args == ["doctor"]:
            doctor()
        elif args == ["update", "status"]:
            status()
        elif args == ["update", "disable"]:
            disable()
        elif STATE.exists():
            raise Failure("存在未完成的升级，请先运行 ferrite-ctl recover")
        elif args == ["install-support"]:
            install_support()
        elif len(args) in (4, 5) and args[:2] == ["update", "enable"] and args[4:] in ([], ["--auto"]):
            configure(args[2], args[3], len(args) == 5)
        elif len(args) == 2 and args[0] == "update" and args[1] in ("check", "apply", "scheduled"):
            online(args[1])
        elif len(args) == 2 and args[0] == "upgrade":
            offline(args[1])
        elif args == ["factory-reset"]:
            require(sys.stdin.isatty() and sys.stdout.isatty(), "重置只允许在主机交互终端确认")
            require(ipaddress.ip_address(panel_address()[0]).is_loopback and
                    re.search(r"^FERRITE_LISTEN=127\.0\.0\.1:[0-9]+$", read(ETC / "panel.env").decode(), re.M)
                    and b"FERRITE_PUBLIC_ORIGIN=" not in read(ETC / "panel.env"), "先确保面板只在本机回环监听且无代理")
            pending()
            print("仅重置面板账号、草稿、TLS、历史和通知。保留系统网络与应用卷，停用自动更新。")
            print("将创建同版本退回点，覆盖当前退回指针。已应用的网络配置可能与新面板不一致。")
            require(input("若已保存离线备份并确认重置，请输入 RESET PANEL：") == "RESET PANEL", "已取消")
            disable()
            change_to(installed(), reset=True)
            print("请通过本机入口使用新的 initial-password 文件登录，必要时使用 rollback 恢复重置前数据。")
        elif args == ["rollback"]:
            prev = previous()
            require(prev, "没有可退回的版本")
            disable()
            change_to(prev["version"], rollback=prev)
        else:
            raise Failure("用法：ferrite-ctl update status | enable HTTPS目录 公钥文件 [--auto] | check | apply | disable")


if __name__ == "__main__":
    # 正常终止信号也走事务回退。强制结束则由下次开机或 recover 接手。
    def interrupted(_signum, _frame):
        raise Failure("操作已中断")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        main(sys.argv[1:])
    except Failure as error:
        print(error, file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print("操作未完成，请检查本机环境、更新源和恢复记录。错误类型", type(error).__name__, file=sys.stderr)
        sys.exit(1)
