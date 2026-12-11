import ipaddress
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import update_rules


def cidrs(*values):
    return [ipaddress.ip_network(value) for value in values]


def encoded(*values):
    return json.dumps({"version": 1, "rules": [{"ip_cidr": list(values)}]}).encode()


class GeoIPTests(unittest.TestCase):
    def test_refresh_maps_both_countries_to_one_upstream_snapshot(self):
        with patch.object(update_rules, "refresh_sources") as refresh:
            update_rules.refresh_geoip_sources()
        refresh.assert_called_once_with("MetaCubeX/meta-rules-dat", "sing", {
            "geo/geoip/cn.json": Path("rules/upstream/MetaCubeX/cn.json"),
            "geo/geoip/hk.json": Path("rules/upstream/MetaCubeX/hk.json"),
        })

    def test_refresh_walks_only_selected_trees_and_verifies_both_blobs(self):
        ref, geo, geoip = ("a" * 40, "b" * 40, "c" * 40)
        api = "https://api.github.com/repos/MetaCubeX/meta-rules-dat"
        raw = f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/{ref}/geo/geoip"
        cn = encoded("192.0.2.0/24", "2001:db8::/33")
        hk = encoded("198.51.100.0/24", "2001:db8:8000::/33")

        def tree(*items):
            return json.dumps({"truncated": False, "tree": list(items)}).encode()

        responses = {
            f"{api}/git/ref/heads/sing": json.dumps({"object": {"sha": ref}}).encode(),
            f"{api}/git/trees/{ref}": tree({"path": "geo", "type": "tree", "sha": geo}),
            f"{api}/git/trees/{geo}": tree({"path": "geoip", "type": "tree", "sha": geoip}),
            f"{api}/git/trees/{geoip}": tree(*(
                {"path": name, "type": "blob", "mode": "100644", "size": len(data),
                 "sha": update_rules.git_blob_sha(data)}
                for name, data in (("cn.json", cn), ("hk.json", hk))
            )),
            f"{raw}/cn.json": cn,
            f"{raw}/hk.json": hk,
        }
        with patch.object(update_rules, "download", side_effect=responses.__getitem__) as download:
            self.assertEqual(update_rules.refresh_geoip_sources(), {
                update_rules.METACUBEX / "cn.json": cn,
                update_rules.METACUBEX / "hk.json": hk,
            })
        self.assertEqual([call.args[0] for call in download.call_args_list], list(responses))

    def test_rejects_unsafe_geoip_sources(self):
        for data in (
            encoded("192.0.2.0/24"),
            encoded("0.0.0.0/0", "2001:db8::/32"),
            encoded("192.0.2.1/24", "2001:db8::/32"),
            b'{"version":1,"rules":[{"domain":["example.com"]}]}',
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                update_rules.geoip_networks(data, "test.json")

    def test_dual_stack_complement_partitions_the_address_spaces(self):
        allowed = cidrs(
            "0.0.0.0/32", "192.0.2.0/25", "192.0.2.128/25", "192.0.2.128/26", "255.255.255.255/32",
            "::/128", "2001:db8::/33", "2001:db8:8000::/33", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        )
        artifact = update_rules.non_cn_hk_source(allowed)
        self.assertEqual(artifact, update_rules.non_cn_hk_source(allowed[::-1]))
        complement = cidrs(*json.loads(artifact)["rules"][0]["ip_cidr"])
        for version in (4, 6):
            actual = [n for n in complement if n.version == version]
            excluded = list(ipaddress.collapse_addresses(n for n in allowed if n.version == version))
            self.assertFalse(any(a.overlaps(b) for a in actual for b in excluded))
            self.assertEqual(list(ipaddress.collapse_addresses(actual)), actual)
            self.assertEqual(sum(n.num_addresses for n in actual + excluded), 1 << actual[0].max_prefixlen)

    def test_rejects_a_full_address_space_even_when_split_into_prefixes(self):
        with self.assertRaisesRegex(ValueError, "empty IPv4 GeoIP complement"):
            update_rules.non_cn_hk_source(cidrs("0.0.0.0/1", "128.0.0.0/1", "2001:db8::/32"))


class DirectASNTests(unittest.TestCase):
    def test_refresh_requests_exact_asns_and_combines_only_ipv4(self):
        asns = (8075, 16625, 20940, 24429, 37963, 45102, 54113, 58593, 209242)
        replies = [[
            "8.8.8.128/25" if index == 0 else "8.8.8.0/25",
            "8.8.8.128/26",
            "2600::/32",
        ] for index in range(len(asns))]
        with patch.object(update_rules, "download", side_effect=map(json.dumps, replies)) as download:
            outputs = update_rules.refresh_direct_asn_source()
        self.assertEqual([call.args[0] for call in download.call_args_list],
                         [f"https://api.routeviews.org/asn/{asn}?af=4" for asn in asns])
        self.assertEqual(set(outputs), {Path("rules/upstream/RouteViews/direct-asn-ip.json")})
        data = outputs[update_rules.DIRECT_ASN_SOURCE]
        self.assertEqual(json.loads(data), json.loads(encoded("8.8.8.0/24")))
        update_rules.validate_direct_asn_source(data)

    def test_one_missing_asn_aborts_the_refresh(self):
        for response in ("[]", '["2600::/32"]', '{"error":"unavailable"}'):
            with self.subTest(response=response), patch.object(
                update_rules, "download", side_effect=['["8.8.8.0/24"]', response]
            ) as download, self.assertRaises(ValueError):
                update_rules.refresh_direct_asn_source()
            self.assertEqual(download.call_count, 2)

    def test_invalid_snapshot_is_rejected_offline(self):
        for data in (encoded("8.8.8.0/24", "2600::/32"), encoded("0.0.0.0/0"),
                     encoded("10.0.0.0/8"), encoded("8.8.8.1/24"), encoded("8.8.8.0/24", "8.8.8.0/25")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                update_rules.validate_direct_asn_source(data)

    def test_refresh_keeps_previous_outputs_when_compile_fails(self):
        with TemporaryDirectory() as directory, patch.object(
            update_rules, "ROOT", Path(directory)
        ), patch("sys.argv", ["update_rules.py", "--refresh-asn"]), patch.object(
            update_rules, "refresh_direct_asn_source",
            return_value={update_rules.DIRECT_ASN_SOURCE: encoded("8.8.8.0/24")},
        ), patch.object(
            update_rules, "build", side_effect=subprocess.CalledProcessError(1, "fixture-compiler")
        ), patch.object(update_rules, "refresh_sources") as refresh_other:
            source, srs = (Path(directory) / name for name in (update_rules.DIRECT_ASN_SOURCE, update_rules.DIRECT_ASN_SRS))
            source.parent.mkdir(parents=True)
            source.write_bytes(encoded("9.9.9.0/24"))
            srs.parent.mkdir()
            srs.write_bytes(b"existing SRS")
            with self.assertRaises(subprocess.CalledProcessError):
                update_rules.main()
            refresh_other.assert_not_called()
            self.assertEqual(source.read_bytes(), encoded("9.9.9.0/24"))
            self.assertEqual(srs.read_bytes(), b"existing SRS")


if __name__ == "__main__":
    unittest.main()
