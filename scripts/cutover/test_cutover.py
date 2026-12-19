"""ferrite-cutover.py 里纯函数的单元测试（本机 python3 -m unittest 即可，不碰系统）"""

import importlib.util
import json
from pathlib import Path
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("cutover", os.path.join(HERE, "ferrite-cutover.py"))
cutover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cutover)

RULESET = """table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
	}
}
table ip nat {
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
	}
	chain DOCKER {
	}
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "ppp0" tcp dport 18087 dnat to 172.17.0.2:18087
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "ppp0" masquerade
	}
}
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy accept;
	}
}
table ip6 example_lan_ipv6 {
	chain forward {
	}
}
"""

INTERFACES = """# 网口配置
source /etc/network/interfaces.d/*

auto lo
iface lo inet loopback

allow-hotplug enp1s0
iface enp1s0 inet dhcp

auto br-lan
iface br-lan inet static
    bridge_ports enp2s0 enp3s0 enp4s0
    address 10.0.0.1/24
"""


class Helpers(unittest.TestCase):
    def test_parse_ruleset(self):
        tables, chains = cutover.parse_nft_ruleset(RULESET)
        self.assertEqual(tables, {"inet filter", "ip nat", "ip filter", "ip6 example_lan_ipv6"})
        self.assertIn("ip nat PREROUTING", chains)
        self.assertIn("ip nat prerouting", chains)
        self.assertIn("ip6 example_lan_ipv6 forward", chains)

    def test_nft_removal_keeps_docker_chains(self):
        p = json.loads((Path(HERE) / "profile-example.json").read_text())
        tables, chains = cutover.parse_nft_ruleset(RULESET)
        script = cutover.nft_removal_script(p["nft_remove_tables"], p["nft_remove_chains"], tables, chains)
        self.assertEqual(script.splitlines(), [
            "flush chain ip nat prerouting", "delete chain ip nat prerouting",
            "flush chain ip nat postrouting", "delete chain ip nat postrouting",
            "delete table inet filter", "delete table ip6 example_lan_ipv6",
        ])
        # 大写链（Docker / iptables-nft）和 ip filter 表一个字都不碰
        self.assertNotIn("PREROUTING", script)
        self.assertNotIn("DOCKER", script)
        self.assertNotIn("ip filter", script)

    def test_nft_removal_only_what_exists(self):
        script = cutover.nft_removal_script([["inet", "filter"]], [["ip", "nat", "prerouting"]], {"ip nat"}, {"ip nat PREROUTING"})
        self.assertEqual(script, "")
        # 链所在的表整张要删时，不单独删链
        script = cutover.nft_removal_script([["ip", "nat"]], [["ip", "nat", "prerouting"]], {"ip nat"}, {"ip nat prerouting"})
        self.assertEqual(script, "delete table ip nat\n")

    def test_interfaces_lo_only(self):
        out = cutover.interfaces_lo_only(INTERFACES)
        self.assertIn("source /etc/network/interfaces.d/*\n", out)
        self.assertIn("auto lo\niface lo inet loopback\n", out)
        for gone in ("enp1s0", "br-lan", "bridge_ports", "10.0.0.1"):
            self.assertNotIn(gone, out)
        self.assertEqual(cutover.iface_stanzas(out), [])

    def test_interfaces_keep_management_iface(self):
        text = INTERFACES + "\nallow-hotplug enp0s1\niface enp0s1 inet dhcp\niface enp0s1 inet6 auto\n    privext 0\n"
        out = cutover.interfaces_lo_only(text, ["enp0s1"])
        self.assertEqual(cutover.iface_stanzas(out), ["enp0s1"])
        self.assertIn("allow-hotplug enp0s1\niface enp0s1 inet dhcp\niface enp0s1 inet6 auto\n    privext 0\n", out)
        for gone in ("enp1s0", "br-lan", "bridge_ports"):
            self.assertNotIn(gone, out)
        # 一行里列了好几个网口：只留下要保留的
        self.assertIn("auto enp0s1\n", cutover.interfaces_lo_only("auto enp1s0 enp0s1\niface enp0s1 inet dhcp\n", ["enp0s1"]))

    def test_iface_stanzas(self):
        self.assertEqual(cutover.iface_stanzas(INTERFACES), ["enp1s0", "br-lan"])
        self.assertEqual(cutover.iface_stanzas("auto ppp-fiber\niface ppp-fiber inet ppp\n  provider fiber\n"), ["ppp-fiber"])
        self.assertEqual(cutover.iface_stanzas("# 空\n"), [])

    def test_old_container_dns(self):
        rs = RULESET.replace("\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n",
                             "\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
                             "\t\tiifname { \"docker0\", \"br-*\" } udp dport 53 accept\n\t\tiifname \"br-lan\" udp dport 53 accept\n")
        self.assertEqual(cutover.old_container_dns(rs), ['iifname { "docker0", "br-*" } udp dport 53 accept'])
        self.assertEqual(cutover.old_container_dns(RULESET), [])
        # Ferrite 自己的表不算
        own = "table inet ferrite {\n\tchain input {\n\t\tiifname \"docker0\" udp dport 53 accept\n\t}\n}\n"
        self.assertEqual(cutover.old_container_dns(own), [])

    def test_dropins(self):
        w = cutover.wait_online_dropin(["br-lan"])
        self.assertIn("ExecStart=\n", w)
        self.assertIn(f"ExecStart={cutover.WAIT_ONLINE} --interface=br-lan:routable --timeout=60", w)
        a = cutover.after_online_dropin()
        self.assertIn("After=network-online.target", a)
        self.assertIn("Wants=network-online.target", a)

    def test_repo_profile_is_valid_and_has_no_addresses(self):
        with open(os.path.join(HERE, "profile-example.json")) as f:
            text = f.read()
        self.assertEqual(cutover.validate_profile(json.loads(text)), [])
        # 仓库里的 profile 只写服务名和文件名：除了回环和公共 DNS 不出现任何 IP
        import re
        ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)) - {"127.0.0.1", "1.1.1.1"}
        self.assertEqual(ips, set())

    def test_validate_profile_rejects_bad(self):
        bad = {"stop_units": ["rm -rf /"], "move_files": ["etc/x", "/etc/../x"], "modules": ["lan", "wan"],
               "nft_remove_tables": [["inet", "ferrite"]], "nft_remove_chains": [["inet", "ferrite", "input"]],
               "rewrite_files": {"/etc/network/interfaces": "whatever"}, "oops": 1}
        errs = cutover.validate_profile(bad)
        self.assertEqual(len(errs), 8, errs)

    def test_fill_checks(self):
        c = {"addrs": {"br-lan": ["{lan_cidr}"]}, "listen": ["{lan}:53", "127.0.0.1:53"]}
        out = cutover.fill_checks(c, {"lan_cidr": "10.0.0.1/24", "lan": "10.0.0.1"})
        self.assertEqual(out, {"addrs": {"br-lan": ["10.0.0.1/24"]}, "listen": ["10.0.0.1:53", "127.0.0.1:53"]})

    def test_copy_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "etc", "ppp", "peers", "fiber")
            os.makedirs(os.path.dirname(src))
            with open(src, "w") as f:
                f.write("plugin pppoe.so\n")
            sub = os.path.join(d, "etc", "x.d")
            os.makedirs(sub)
            (Path(sub) / "a.conf").write_text("a\n")
            bdir = os.path.join(d, "backup")
            saved = cutover.save_copy(src, bdir)
            saved_dir = cutover.save_copy(sub, bdir)
            self.assertIsNone(cutover.save_copy(os.path.join(d, "nope"), bdir))
            cutover.remove_path(src)
            cutover.remove_path(sub)
            cutover.write_file(src, "被改过\n")
            cutover.restore_copy(src, saved)
            cutover.restore_copy(sub, saved_dir)
            self.assertEqual(Path(src).read_text(), "plugin pppoe.so\n")
            self.assertEqual((Path(sub) / "a.conf").read_text(), "a\n")
            # 原来不存在的文件：退回时删掉
            new = os.path.join(d, "etc", "new.conf")
            cutover.write_file(new, "x")
            cutover.restore_copy(new, None)
            self.assertFalse(os.path.exists(new))


if __name__ == "__main__":
    unittest.main()
