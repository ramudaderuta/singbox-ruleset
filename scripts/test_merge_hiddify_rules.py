import json
from pathlib import Path
import tempfile
import unittest

from merge_hiddify_rules import CONFIG, DNS_DIR, PAC_TAGS, ROUTE_DIR, stage


def logical(mode, *rules):
    return {"type": "logical", "mode": mode, "rules": list(rules)}


class RulesMergeTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bundle = self.root / "bundle"
        self.output = self.root / "stage"
        (self.bundle / DNS_DIR).mkdir(parents=True)
        (self.bundle / ROUTE_DIR).mkdir(parents=True)
        sets = []
        for tag, rule in {
            "dns-cn-domains": {"domain_suffix": ["cn.test"]},
            "dns-pac-locals": {"domain_suffix": ["local.test"]},
            "dns-pac-shs": {"domain": ["south.test"]},
            "dns-pac-excluded": {"domain": ["no.local.test", "yes.cn.test"]},
            "dns-reject": {"domain_suffix": ["ad.test", "duplicate.test"]},
            "dns-local-ptr": {"domain_suffix": ["duplicate.test", "reverse.test"]},
        }.items():
            path = DNS_DIR / f"{tag}.json"
            self.write(path, {"version": 5, "rules": [rule]})
            sets.append({"tag": tag, "type": "local", "format": "source", "path": str(path)})
        for tag in ("locals", "shs"):
            path = ROUTE_DIR / f"{tag}-previous.srs"
            (self.bundle / path).write_bytes(b"SRS\x02" + tag.encode())
            sets.append({"tag": tag, "type": "local", "format": "binary", "path": str(path)})
        cn = logical("or",
                     logical("or", {"domain": ["special.test"]}, {"rule_set": ["dns-cn-domains"]}),
                     logical("and", {"rule_set": list(PAC_TAGS)},
                             {"rule_set": ["dns-pac-excluded"], "invert": True}))
        self.config = {
            "route": {"rules": [{"rule_set": ["locals"], "outbound": "DIRECT"},
                                {"domain": ["example.test"], "outbound": "PROXY"},
                                {"rule_set": ["shs"], "outbound": "CN"}],
                      "rule_set": sets, "final": "CN"},
            "dns": {"rules": [
                {"rule_set": ["dns-reject", "dns-local-ptr"], "action": "predefined", "rcode": "NXDOMAIN"},
                {**cn, "action": "route-options", "client_subnet": "192.0.2.0/24"},
                {**cn, "action": "evaluate", "server": "test-dns", "tag": "cn", "timeout": "1s"},
            ]},
        }
        self.write(CONFIG, self.config)

    def write(self, path, data):
        (self.bundle / path).write_text(json.dumps(data))

    def read_stage(self, path):
        return json.loads((self.output / path).read_bytes())

    def test_merge_preserves_routes_actions_and_exclusion_scope(self):
        self.assertEqual(stage(self.bundle, self.output), (8, 4))
        c = self.read_stage(CONFIG)
        self.assertEqual(c["route"]["rules"], self.config["route"]["rules"])
        self.assertEqual(c["route"]["final"], "CN")
        self.assertEqual(c["dns"]["rules"], [
            {"rule_set": ["dns-reject"], "action": "predefined", "rcode": "NXDOMAIN"},
            {"rule_set": ["dns-cn-query"], "action": "route-options", "client_subnet": "192.0.2.0/24"},
            {"rule_set": ["dns-cn-query"], "action": "evaluate", "server": "test-dns", "tag": "cn", "timeout": "1s"},
        ])
        self.assertEqual(self.read_stage(DNS_DIR / "dns-cn-query.json"), {"version": 5, "rules": [
            {"domain": ["special.test"]},
            {"domain_suffix": ["cn.test"]},
            logical("and", logical("or", {"domain_suffix": ["local.test"]}, {"domain": ["south.test"]}),
                    {"domain": ["no.local.test", "yes.cn.test"], "invert": True}),
        ]})
        self.assertEqual(self.read_stage(DNS_DIR / "dns-reject.json")["rules"],
                         [{"domain_suffix": ["ad.test", "duplicate.test", "reverse.test"]}])
        for tag in ("locals", "shs"):
            self.assertEqual((self.output / ROUTE_DIR / f"{tag}.srs").read_bytes(), b"SRS\x02" + tag.encode())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.output / CONFIG).stat().st_mode & 0o777, 0o600)

    def test_unknown_reference_fails_before_writing(self):
        self.config["route"]["rules"].append({"rule_set": ["dns-pac-excluded"], "outbound": "DIRECT"})
        self.write(CONFIG, self.config)
        with self.assertRaisesRegex(ValueError, "still referenced"):
            stage(self.bundle, self.output)
        self.assertFalse(self.output.exists())

    def test_different_matcher_fails_before_writing(self):
        self.config["dns"]["rules"][2]["rules"] = list(reversed(self.config["dns"]["rules"][2]["rules"]))
        self.write(CONFIG, self.config)
        with self.assertRaisesRegex(ValueError, "share the expected"):
            stage(self.bundle, self.output)
        self.assertFalse(self.output.exists())

    def test_git_worktree_is_rejected_as_output(self):
        (self.root / ".git").mkdir()
        with self.assertRaisesRegex(ValueError, "outside Git"):
            stage(self.bundle, self.output)


if __name__ == "__main__":
    unittest.main()
