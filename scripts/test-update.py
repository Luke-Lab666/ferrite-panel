#!/usr/bin/env python3
"""隔离更新验收，仅在临时目录内模拟介质、信任源与服务。签名测试使用临时 Ed25519。"""
import fcntl
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("update", ROOT / "packaging/ferrite-update.py")
update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update)


class UpdateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.pkg = self.root / "ferrite-1.2.3-amd64.tar.gz"
        self.archive()

    def archive(self, extra=None, omit="", version="1.2.3", arch="amd64"):
        members = {key: b"test" for key in update.FILES}
        members.update(VERSION=version.encode(), ARCH=arch.encode())
        members.pop(omit, None)
        members["SHA256SUMS"] = "".join(hashlib.sha256(data).hexdigest()+"  "+key+"\n"
                                       for key, data in members.items()).encode()
        root = "ferrite-1.2.3-amd64/"
        with tarfile.open(self.pkg, "w:gz") as f:
            for k, data in members.items():
                member = tarfile.TarInfo(root+k)
                member.size = len(data)
                f.addfile(member, io.BytesIO(data))
            if extra:
                f.addfile(extra)

    def extract(self):
        return update.extract(self.pkg, self.stage, "amd64", "1.2.3")

    def test_valid_package_and_changed_file(self):
        self.assertEqual(self.extract(), "1.2.3")
        (self.stage/"panel.env").write_bytes(b"changed")
        with self.assertRaises(update.Failure):
            update.check_tree(self.stage, "amd64")

    def test_wrong_platform_version_and_missing_docs(self):
        for kwargs in [dict(arch="arm64"), dict(version="2.0.0"), dict(omit="LICENSE")]:
            with self.subTest(kwargs=kwargs):
                self.archive(**kwargs)
                with self.assertRaises(update.Failure):
                    self.extract()
                shutil.rmtree(self.stage)
                self.stage.mkdir()

    def test_archive_is_closed_set(self):
        for name, kind in [("../other",tarfile.REGTYPE),("VERSION",tarfile.REGTYPE),
                           ("link",tarfile.SYMTYPE),("other",tarfile.REGTYPE)]:
            entry = tarfile.TarInfo("ferrite-1.2.3-amd64/"+name)
            entry.type = kind
            entry.linkname = "ARCH" if kind==tarfile.SYMTYPE else ""
            self.archive(entry)
            with self.assertRaises(update.Failure):
                self.extract()
            self.assertFalse((self.root/"other").exists())
            shutil.rmtree(self.stage)
            self.stage.mkdir()

    def test_small_disk_and_size_limits(self):
        with mock.patch.object(update.shutil, "disk_usage", return_value=mock.Mock(free=1)):
            with self.assertRaises(update.Failure):
                update.space(self.root, 5)
        with mock.patch.object(update, "MAX_CONTENT", 512):
            with self.assertRaises(update.Failure):
                self.extract()

    def test_no_network_when_disabled(self):
        with mock.patch.object(update, "SOURCE", self.root/"missing"), mock.patch.object(update, "fetch") as fetch:
            update.online("scheduled")
            with self.assertRaises(update.Failure):
                update.online("check")
            fetch.assert_not_called()

    def test_source_and_replay_policy(self):
        for url in ["http://example.org", "https://u:p@example.org", "https://example.org/?a=b",
                    "https://example.org/../folder", "file:///tmp/test"]:
            with self.assertRaises(update.Failure):
                update.check_source(url)
        self.assertEqual(update.check_source("https://example.org/updates/").path, "/updates/")
        info={"version":"1.2.3","from":["0.1.0+abcdef1","1.2.4"]}
        self.assertTrue(update.check_target(info,"0.1.0+abcdef1","0.0.0"))
        self.assertFalse(update.check_target(info,"1.2.3","1.2.3"))
        for current,high in [("0.1.0+abcdef1","1.2.3"), ("1.2.4","0.0.0"), ("0.9.0","0.0.0")]:
            with self.assertRaises(update.Failure):
                update.check_target(info,current,high)

    def test_reject_bad_download(self):
        info = {"size": self.pkg.stat().st_size, "sha256": update.sha(self.pkg)}
        update.check_download(self.pkg, info)
        with self.assertRaises(update.Failure):
            update.check_download(self.pkg, dict(info, size=1))
        with self.assertRaises(update.Failure):
            update.check_download(self.pkg, dict(info, sha256="0"*64))

    def test_slow_drip_download_hits_total_deadline(self):
        import http.client, http.server, threading
        class Drip(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "100000")
                self.end_headers()
                try:
                    for _ in range(200):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(0.2)
                except OSError:
                    pass
            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Drip)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        plain = lambda host, p, timeout, context: http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        start = time.monotonic()
        with mock.patch.object(update, "FETCH_SECONDS", 1), mock.patch.object(update.http.client, "HTTPSConnection", plain):
            with self.assertRaises(update.Failure):
                update.fetch("https://updates.example.org/", "pkg", self.root / "slow.part", 1 << 20)
        self.assertLess(time.monotonic() - start, 3)

    def test_reinstall_with_pinned_key_requires_matching_signed_archive(self):
        with mock.patch.object(update, "source_config", return_value=None):
            self.assertFalse(update.pinned_install(self.stage, None))
        info = {"version": "1.2.3", "size": self.pkg.stat().st_size, "sha256": update.sha(self.pkg)}
        for name in ["stable-amd64.json", "stable-amd64.json.sig"]:
            (self.root / name).write_bytes(b"{}")
        good = self.root / "good"
        good.mkdir()
        update.extract(self.pkg, good, "amd64", "1.2.3")
        bad = self.root / "bad"
        bad.mkdir()
        (bad / "SHA256SUMS").write_bytes(b"other\n")
        with mock.patch.object(update, "source_config", return_value={"key": "k"}), \
             mock.patch.object(update, "architecture", return_value="amd64"), \
             mock.patch.object(update, "verify_manifest", return_value=info), \
             mock.patch.object(update, "high_water", return_value="0.0.0"):
            with self.assertRaises(update.Failure):
                update.pinned_install(good, None)  # 必须给出签名归档
            with self.assertRaises(update.Failure):
                update.pinned_install(bad, str(self.pkg))  # 解压目录被换过
            self.assertTrue(update.pinned_install(good, str(self.pkg)))
            with mock.patch.object(update, "high_water", return_value="2.0.0"), self.assertRaises(update.Failure):
                update.pinned_install(good, str(self.pkg))  # 低于历史版本
            with self.assertRaises(update.Failure):
                update.pinned_install(good, str(self.root / "missing.tar.gz"))

    def test_signer_and_authentication(self):
        if not update.command("openssl","version").startswith(b"OpenSSL 3."):
            self.skipTest("需在 Debian 13 OpenSSL 3 执行")
        key=self.root/"test.pem"
        update.command("openssl","genpkey","-algorithm","Ed25519","-out",key)
        public=update.command("openssl","pkey","-in",key,"-pubout").decode()
        Path(str(self.pkg)+".sha256").write_text(update.sha(self.pkg)+"  "+self.pkg.name+"\n")
        subprocess.run(["python3",ROOT/"scripts/sign-release.py",self.pkg,"--key",key,"--from-version","1.0.0"],
                       check=True,stdout=subprocess.DEVNULL)
        path=self.root/"stable-amd64.json"
        signature=Path(str(path)+".sig")
        now=int(time.time())
        info=update.verify_manifest(path,signature,public,"amd64",now)
        self.assertEqual(info["version"],"1.2.3")
        for args in [("arm64",now),("amd64",info["issued"]-1),("amd64",info["expires"])]:
            with self.assertRaises(update.Failure):
                update.verify_manifest(path,signature,public,*args)
        with self.assertRaises(update.Failure):
            update.public_key(key.read_bytes())
        path.write_text(json.dumps(dict(info,version="1.2.4")))
        with self.assertRaises(update.Failure):
            update.verify_manifest(path,signature,public,"amd64",now)

    def test_refuse_running_change(self):
        with mock.patch.object(update,"VAR",self.root):
            (self.root/"agent-pending.json").touch()
            with self.assertRaises(update.Failure):
                update.pending()

    def test_exclusive_maintenance_and_incomplete_upgrade(self):
        lock = self.root / "lock"
        pending = self.root / "state"
        with mock.patch.multiple(update, LOCK=lock, STATE=pending), mock.patch.object(update.os, "getuid", return_value=0), \
             mock.patch.object(update, "online") as perform:
            with lock.open("w") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                with self.assertRaises(update.Failure):
                    update.main(["update","apply"])
            pending.touch()
            with self.assertRaises(update.Failure):
                update.main(["update","apply"])
            perform.assert_not_called()

    def test_backup_error_lifts_stop_without_switch(self):
        with mock.patch.multiple(update, STATE=self.root/"pending", VAR=self.root), \
             mock.patch.object(update,"installed",return_value="1.0.0"), \
             mock.patch.object(update,"architecture",return_value="amd64"), \
             mock.patch.object(update,"check_tree"), mock.patch.object(update,"healthy"), \
             mock.patch.object(update,"pending"), mock.patch.object(update,"database"), \
             mock.patch.object(update,"data_size",return_value=64), mock.patch.object(update,"space"), \
             mock.patch.object(update,"install_support"), mock.patch.object(update,"fingerprint",return_value="same"), \
             mock.patch.object(update,"backup",side_effect=OSError()), \
             mock.patch.object(update,"metadata",side_effect=lambda p: json.loads(p.read_bytes())), \
             mock.patch.object(update,"system") as system, mock.patch.object(update,"switch") as switch:
            with self.assertRaisesRegex(update.Failure,"已恢复原程序"):
                update.change_to("1.2.3")
            self.assertEqual(system.call_args_list,[
                mock.call("stop","ferrite-panel.service"),mock.call("start","ferrite-panel.service")])
            switch.assert_not_called()
            self.assertFalse(update.STATE.exists())

    def test_failed_recovery_preserves_journal(self):
        journal=self.root/"state"
        journal.write_text("unreadable")
        with mock.patch.object(update,"STATE",journal),mock.patch.object(update,"system") as system:
            with self.assertRaises((update.Failure,ValueError)):
                update.recover()
            system.assert_not_called()
            self.assertTrue(journal.is_file())

    def test_damaged_rollback_never_replaces_data(self):
        (self.root/"panel").mkdir()
        marker=self.root/"panel/marker"
        marker.write_text("unchanged")
        with mock.patch.multiple(update,VAR=self.root,DATA=self.root/"panel"):
            with self.assertRaises(update.Failure):
                update.restore(self.pkg,"0"*64)
        self.assertEqual(marker.read_text(),"unchanged")

    def test_preflight_stops_before_switch(self):
        with mock.patch.object(update, "STATE", self.root/"txn"), mock.patch.object(update,"installed",return_value="1.0.0"), \
             mock.patch.object(update,"architecture",return_value="amd64"), mock.patch.object(update,"check_tree"), \
             mock.patch.object(update,"healthy"), mock.patch.object(update,"pending"), mock.patch.object(update,"database"), \
             mock.patch.object(update,"data_size",return_value=64), mock.patch.object(update,"space",side_effect=update.Failure("空间不足")), \
             mock.patch.object(update,"system") as system, mock.patch.object(update,"switch") as switch:
            with self.assertRaises(update.Failure):
                update.change_to("1.2.3")
            system.assert_not_called()
            switch.assert_not_called()
            self.assertFalse(update.STATE.exists())


if __name__ == "__main__":
    unittest.main()
