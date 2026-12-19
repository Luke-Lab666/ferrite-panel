#!/usr/bin/env python3
"""离线核对随包许可、MPL 原始源码、构建可重复性与失败分支。"""
import hashlib
import io
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

TOOLS = runpy.run_path(str(Path(__file__).with_name("third-party-notices.py")))
MODULES = Path(os.environ.get("FERRITE_NODE_MODULES", TOOLS["ROOT"] / "web/node_modules"))
TARGET = os.environ.get("FERRITE_TEST_TARGET", "x86_64-unknown-linux-gnu")


class Notices(unittest.TestCase):
    def test_reproducible_distribution(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            first = root / "one/THIRD_PARTY_NOTICES.txt"
            second = root / "two/THIRD_PARTY_NOTICES.txt"
            for destination in (first, second):
                TOOLS["generate"](TARGET, MODULES, destination)
            self.assertTrue(first.read_bytes() == second.read_bytes())
            archive = first.with_name("MPL-SOURCES.tar")
            self.assertTrue(archive.read_bytes() == second.with_name("MPL-SOURCES.tar").read_bytes())
            notices = first.read_text(encoding="utf-8")
            for expected in (TARGET, "MPL-2.0", "Mozilla Public License Version 2.0", "liuzhuohua",
                             "Feather project", "zrender", "LICENSE-d3",
                             "Apache ECharts", "SQLite", "Rust Standard Library"):
                self.assertIn(expected, notices)
            for filename in ("drouter-MIT.txt", "Ferrite-legacy-MIT.txt"):
                original = (TOOLS["ROOT"] / "docs/licenses" / filename).read_text(encoding="utf-8")
                self.assertIn(original.strip(), notices)
            self.assertIn("https://github.com/liuzhuohua/drouter", notices)
            self.assertNotIn(str(TOOLS["ROOT"]), notices)
            self.assertNotIn(str(Path.home()) + "/", notices)
            with tarfile.open(archive) as tar:
                names = tar.getnames()
                self.assertEqual(len(names), len(set(names)))
                self.assertTrue(any(name.startswith("crypto-glue-") for name in names))
                self.assertTrue(any(name.startswith("webauthn-rs-") for name in names))
                for member in tar:
                    self.assertTrue(member.isfile() and member.name.endswith(".crate"))
                    self.assertEqual(Path(member.name).name, member.name)
                    raw = tar.extractfile(member).read()
                    self.assertIn(hashlib.sha256(raw).hexdigest(), notices)
                    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as source:
                        self.assertIn(member.name[:-6] + "/Cargo.toml", source.getnames())
            with self.assertRaises(ValueError):
                TOOLS["generate"](TARGET, MODULES, first)
            with self.assertRaises(ValueError):
                TOOLS["generate"](TARGET, root / "missing_modules", root / "missing/THIRD_PARTY_NOTICES.txt")

    def test_source_must_match_both_lock_and_build(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            crate = root / "src/index/example-1.0.0"
            crate.mkdir(parents=True)
            archive = root / "cache/index/example-1.0.0.crate"
            archive.parent.mkdir(parents=True)
            raw = b"example"
            with tarfile.open(archive, "w:gz") as tar:
                entry = tarfile.TarInfo("example-1.0.0/source")
                entry.size = len(raw)
                tar.addfile(entry, io.BytesIO(raw))
            target = crate / "source"
            target.write_bytes(raw)
            expected = hashlib.sha256(archive.read_bytes()).hexdigest()

            def get(checksum):
                return TOOLS["source_bytes"](crate, "example", "1.0.0", checksum)

            self.assertEqual(get(expected), (archive.name, archive.read_bytes()))
            with self.assertRaises(ValueError):
                get("0" * 64)
            target.write_bytes(b"modified")
            with self.assertRaises(ValueError):
                get(expected)
            target.write_bytes(raw)
            (crate / "extra").write_bytes(raw)
            with self.assertRaises(ValueError):
                get(expected)


if __name__ == "__main__":
    unittest.main()
