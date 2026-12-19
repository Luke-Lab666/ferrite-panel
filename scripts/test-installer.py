#!/usr/bin/env python3
"""离线验证首次安装入口。替换环境检查与下载，不访问 APT、生产目录或系统服务。"""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "install.sh").read_text()
FUNCTIONS, entry = SCRIPT.rsplit('\nmain "$@"', 1)
assert not entry.strip()


class Installer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root / "fixture.tar.gz"
        self.metadata = self.root / "fixture.json"
        self.asset = {
            "name": "ferrite-0.1.0-amd64.tar.gz",
            "size": 123,
            "state": "uploaded",
            "browser_download_url": "https://github.com/example/ferrite-panel/releases/download/preview-0.1.0/ferrite-0.1.0-amd64.tar.gz",
        }

    def call(self, body, success=True):
        # 保持真实脚本参数解析、清理、哈希核对、受限解包和安装器交接。
        script = FUNCTIONS + """
export PATH="$ORIGINAL_PATH"
""" + body
        import os
        proc = subprocess.run(["bash", "-c", script], cwd=self.root, capture_output=True,
                              text=True, env={"ORIGINAL_PATH": os.environ["PATH"]})
        self.assertEqual(proc.returncode == 0, success, proc.stderr)
        return proc.stdout

    def release(self, **changes):
        obj = {"tag_name": "preview-0.1.0", "draft": False, "assets": [self.asset]}
        obj.update(changes)
        self.metadata.write_text(json.dumps(obj))

    def package(self, version="0.1.0", extra=False):
        from runpy import run_path
        tool = ROOT / "packaging/ferrite-update.py"
        files = {name: b"sample" for name in run_path(str(tool))["FILES"]}
        files.update(ARCH=b"amd64", VERSION=version.encode())
        files["ferrite-update.py"] = tool.read_bytes()
        files["install.sh"] = b'printf "handoff %s\\n" "$1"'
        files["SHA256SUMS"] = "".join(hashlib.sha256(v).hexdigest()+"  "+k+"\n" for k,v in files.items()).encode()
        if extra:
            files["unexpected"] = b"unexpected"
        with tarfile.open(self.archive, "w:gz") as t:
            for k, v in files.items():
                item = tarfile.TarInfo("ferrite-0.1.0-amd64/"+k)
                item.size = len(v)
                t.addfile(item, io.BytesIO(v))
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def exercise(self, digest, success):
        self.release()
        out = self.call("""
check_host() { arch=amd64; select_package "$arch"; digest=""" + digest + """; }
prepare_dependencies() { :; }
mktemp() { mkdir "$PWD/session"; echo "$PWD/session"; }
fetch() {
    if [[ $2 == *.json ]]; then cp fixture.json "$2"; else cp fixture.tar.gz "$2"; fi
}
main --check
""", success)
        self.assertEqual("handoff --check" in out, success)
        self.assertFalse((self.root / "session").exists())

    def test_architectures(self):
        for arch in ("amd64","arm64"):
            self.assertEqual(self.call(f'select_package {arch}; echo "$file"').strip(),f"ferrite-0.1.0-{arch}.tar.gz")
            self.assertRegex(self.call(f'select_package {arch}; echo "$digest"').strip(),r"^[0-9a-f]{64}$")
        self.call("select_package mips", False)

    def test_arguments(self):
        self.assertIn("--check",self.call("main --help"))
        self.call("main --force", False)
        self.call("main --check extra", False)

    def test_release_metadata(self):
        cmd = "select_package amd64; release_url fixture.json"
        self.release()
        self.assertEqual(self.call(cmd).strip(),self.asset["browser_download_url"])
        for wrong in ({"draft":True},{"tag_name":"preview-older"},{"assets":[]},
                      {"assets":[self.asset,self.asset]},{"assets":[dict(self.asset,size=2**28)]},
                      {"assets":[dict(self.asset,browser_download_url="https://mirror.invalid/package")]}):
            self.release(**wrong)
            self.call(cmd, False)

    def test_checked_handoff(self):
        self.exercise(self.package(), True)

    def test_corrupt_or_mislabelled(self):
        self.package()
        self.exercise("0"*64,False)
        self.exercise(self.package(version="1.0.0"),False)
        self.exercise(self.package(extra=True),False)

    def test_missing_deps_in_check_mode(self):
        out=self.call("""
mode=--check
dpkg-query() { return 1; }
apt-get() { echo unexpected; }
prepare_dependencies
""",False)
        self.assertNotIn("unexpected",out)


if __name__ == "__main__":
    unittest.main()
