import json
import re
import unittest
from ipaddress import ip_address, ip_network

from update_rules import LOCAL, ROOT


def matches(rule, host, address, source):
    if "rules" in rule:
        combine = all if rule.get("mode") == "and" else any
        result = combine(matches(child, host, address, source) for child in rule["rules"])
    elif "ip_cidr" in rule or "source_ip_cidr" in rule:
        key, value = ("ip_cidr", address) if "ip_cidr" in rule else ("source_ip_cidr", source)
        result = bool(value) and any(ip_address(value) in ip_network(net) for net in rule[key])
    else:
        result = (host in rule.get("domain", []) or
                  host.endswith(tuple(rule.get("domain_suffix", []))) or
                  any(re.search(pattern, host) for pattern in rule.get("domain_regex", [])))
    return result != rule.get("invert", False)


class LocalRoutes(unittest.TestCase):
    rules = json.loads((ROOT / LOCAL / "locals.json").read_text())

    def test_resolved_name_is_not_a_bare_address(self):
        self.assertTrue(matches(self.rules, "", "10.1.2.3", "192.0.2.1"))
        self.assertFalse(matches(self.rules, "test.invalid", "10.1.2.3", "192.0.2.1"))

    def test_office_only_range(self):
        self.assertTrue(matches(self.rules, "", "172.40.0.1", "133.184.15.1"))
        self.assertFalse(matches(self.rules, "", "172.40.0.1", "192.0.2.1"))

    def test_exact_vetoes_have_positive_matches(self):
        def check(rule):
            children = rule.get("rules", [])
            for child in children:
                if child.get("invert"):
                    for name in child.get("domain", []):
                        self.assertTrue(matches(children[0], name, None, "133.184.15.1"), name)
                check(child)

        check(self.rules)

    def test_exceptions_are_not_reintroduced_by_other_groups(self):
        for host in ("www.microsoft.com", "crm.apdc.mei.co.jp", "cloud-pc.panasonic.cn",
                     "10.75.9.129", "132.182.28.251", "133.184.42.62", "133.254.9.172"):
            for source in ("192.0.2.1", "133.184.15.1"):
                self.assertFalse(matches(self.rules, host, "10.1.2.3", source), host)

    def test_bare_ip_boundaries(self):
        for address, expected in [
            ("10.75.9.128", True), ("10.75.9.129", False), ("10.75.9.130", True),
            ("133.183.95.255", True), ("133.183.96.0", False),
            ("133.183.143.255", False), ("133.183.144.0", True),
        ]:
            self.assertEqual(matches(self.rules, "", address, "192.0.2.1"), expected, address)
        self.assertTrue(matches(self.rules, "", "133.183.96.0", "133.184.15.1"))

    def test_supplier_needs_an_address_or_office_source(self):
        host = "test.edi.niandc.ne.jp"
        self.assertFalse(matches(self.rules, host, None, "192.0.2.1"))
        self.assertTrue(matches(self.rules, host, "2001:db8::1", "192.0.2.1"))
        self.assertTrue(matches(self.rules, host, None, "133.184.15.1"))

    def test_aws_source_does_not_grant_all_office_routes(self):
        source = "10.194.32.1"
        self.assertTrue(matches(self.rules, "test.amazonaws.com", None, source))
        self.assertFalse(matches(self.rules, "test.amazonaws.com", None, "192.0.2.1"))
        self.assertFalse(matches(self.rules, "", "172.40.0.1", source))
