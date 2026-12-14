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
        names, bare = self.rules["rules"]
        veto, positive = names["rules"]
        for name in veto["domain"]:
            self.assertTrue(matches(positive, name, None, "133.184.15.1"), name)
            self.assertFalse(matches(self.rules, name, None, "133.184.15.1"), name)
        excluded, allowed = bare["rules"][1]["rules"][0]["rules"]
        for net in excluded["ip_cidr"]:
            address = str(ip_network(net).network_address)
            self.assertTrue(matches(allowed, "", address, "192.0.2.1"))
            self.assertFalse(matches(self.rules, "", address, "192.0.2.1"))
