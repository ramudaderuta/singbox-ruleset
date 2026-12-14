import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import zlib
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
LOCAL = Path("rules/local")
LOGICAL_RULES = {LOCAL / name for name in ("locals.json", "shs.json", "dns-cn-query.json", "dns-reject.json")}
DUSTIN = Path("rules/upstream/dustinwin")
METACUBEX = Path("rules/upstream/MetaCubeX")
FAKE_IP = LOCAL / "fake-ip-filter.json"
DUSTIN_RULES = ("ads", "cn", "proxy")
GEOIP_RULES = {"cnip": "cn", "hkip": "hk"}
NON_CN_HK = Path("srs/dns-non-cn-hk.srs")
DIRECT_ASNS = (8075, 16625, 20940, 24429, 37963, 45102, 54113, 58593, 209242)
DIRECT_ASN_SOURCE = Path("rules/upstream/RouteViews/direct-asn-ip.json")
DIRECT_ASN_SRS = Path("srs/direct-asn-ip.srs")
LEGACY_NAMES = {Path("cnc-ipv4"), Path("globalMedia")}
FLAT_FIELDS = {"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"}
MAX_DOWNLOAD = 16 * 1024 * 1024
SHA1 = re.compile(r"[0-9a-f]{40}")
SRS_V2 = b"SRS\x02"
MAX_SRS_PAYLOAD = 64 * 1024 * 1024


def download(url):
    with urlopen(Request(url, headers={"User-Agent": "singbox-ruleset-refresh"}), timeout=25) as response:
        data = response.read(MAX_DOWNLOAD + 1)
    if not data or len(data) > MAX_DOWNLOAD:
        raise ValueError(f"invalid download size: {url}")
    return data


def git_blob_sha(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def refresh_sources(repo, branch, paths):
    api = f"https://api.github.com/repos/{repo}"
    ref = json.loads(download(f"{api}/git/ref/heads/{branch}"))["object"]["sha"]
    if not SHA1.fullmatch(ref):
        raise ValueError(f"{repo}: invalid commit SHA")
    trees = {}

    def entry_for(remote):
        sha = ref
        parts = Path(remote).parts
        for index, part in enumerate(parts):
            if sha not in trees:
                tree = json.loads(download(f"{api}/git/trees/{sha}"))
                if tree["truncated"] is not False:
                    raise ValueError(f"{repo}: incomplete tree")
                trees[sha] = {item["path"]: item for item in tree["tree"]}
            entry = trees[sha].get(part, {})
            if index == len(parts) - 1:
                return entry
            sha = entry.get("sha", "")
            if entry.get("type") != "tree" or not SHA1.fullmatch(sha):
                raise ValueError(f"{repo}: missing or invalid directory for {remote}")
        raise ValueError(f"{repo}: empty source path")

    changes = {}
    for remote, local in paths.items():
        entry = entry_for(remote)
        sha = entry.get("sha", "")
        size = entry.get("size", 0)
        if entry.get("type") != "blob" or entry.get("mode") != "100644" or not SHA1.fullmatch(sha) or not 0 < size <= MAX_DOWNLOAD:
            raise ValueError(f"{repo}: missing or invalid source {remote}")
        existing = ROOT / local
        if existing.is_file() and git_blob_sha(existing.read_bytes()) == sha:
            continue
        data = download(f"https://raw.githubusercontent.com/{repo}/{ref}/{remote}")
        if len(data) != size or git_blob_sha(data) != sha:
            raise ValueError(f"{repo}: invalid blob {remote}")
        changes[local] = data
    print(f"{repo}@{ref}: {len(changes)} of {len(paths)} source files downloaded")
    return changes


def source_bytes(path, overrides):
    return overrides[path] if path in overrides else (ROOT / path).read_bytes()


def rules_json(data, path, allowed=FLAT_FIELDS):
    doc = json.loads(data)
    if not isinstance(doc, dict) or type(doc.get("version")) is not int or not 1 <= doc["version"] <= 5:
        raise ValueError(f"{path}: unsupported source version")
    rules = doc.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError(f"{path}: no rules")
    for rule in rules:
        if not isinstance(rule, dict) or not rule or any(key not in allowed for key in rule):
            raise ValueError(f"{path}: unsupported rule fields")
        for key, values in rule.items():
            if not isinstance(values, list) or not values or any(
                not isinstance(value, str) or not value.strip() or "\n" in value or "\r" in value or "\0" in value
                for value in values
            ):
                raise ValueError(f"{path}: invalid {key} values")
    return doc


def geoip_networks(data, path):
    doc = rules_json(data, path, allowed=("ip_cidr",))
    networks = [ipaddress.ip_network(value) for rule in doc["rules"] for value in rule["ip_cidr"]]
    if {net.version for net in networks} != {4, 6} or any(net.prefixlen == 0 for net in networks):
        raise ValueError(f"{path}: expected non-global IPv4 and IPv6 GeoIP ranges")
    return networks


def candidate_ipv4_prefixes(values, source, *, ignore_ipv6=False):
    if not isinstance(values, list) or any(not isinstance(value, str) or "/" not in value for value in values):
        raise ValueError(f"{source}: expected a list of CIDRs")
    networks = []
    for value in values:
        network = ipaddress.ip_network(value)
        if network.version == 6 and ignore_ipv6:
            continue
        if network.version != 4 or not network.prefixlen or not network.is_global or network.is_multicast:
            raise ValueError(f"{source}: invalid public IPv4 prefix: {value}")
        networks.append(network)
    if not networks:
        raise ValueError(f"{source}: no IPv4 prefixes")
    return networks


def refresh_direct_asn_source():
    networks = []
    for asn in DIRECT_ASNS:
        url = f"https://api.routeviews.org/asn/{asn}?af=4"
        prefixes = candidate_ipv4_prefixes(json.loads(download(url)), f"RouteViews AS{asn}", ignore_ipv6=True)
        print(f"RouteViews AS{asn}: {len(prefixes)} IPv4 prefixes")
        networks.extend(prefixes)
    cidrs = list(map(str, ipaddress.collapse_addresses(networks)))
    print(f"RouteViews: {len(cidrs)} IPv4 CIDRs in candidate union")
    return {DIRECT_ASN_SOURCE: (json.dumps({"version": 1, "rules": [{"ip_cidr": cidrs}]}, indent=2) + "\n").encode()}


def validate_direct_asn_source(data):
    doc = rules_json(data, DIRECT_ASN_SOURCE, allowed=("ip_cidr",))
    if doc["version"] != 1 or len(doc["rules"]) != 1:
        raise ValueError(f"{DIRECT_ASN_SOURCE}: expected a single IPv4 rule in source version 1")
    cidrs = doc["rules"][0]["ip_cidr"]
    networks = candidate_ipv4_prefixes(cidrs, DIRECT_ASN_SOURCE)
    if cidrs != list(map(str, ipaddress.collapse_addresses(networks))):
        raise ValueError(f"{DIRECT_ASN_SOURCE}: expected a canonical CIDR union")


def non_cn_hk_source(networks):
    result = []
    for family, address in ((4, ipaddress.IPv4Address), (6, ipaddress.IPv6Address)):
        ranges = sorted((int(net.network_address), int(net.broadcast_address))
                        for net in networks if net.version == family)
        end = (1 << address(0).max_prefixlen) - 1
        if not ranges:
            raise ValueError(f"missing IPv{family} GeoIP data")

        cidrs = []
        cursor = 0
        for start, stop in ranges:
            if start > cursor:
                cidrs.extend(ipaddress.summarize_address_range(address(cursor), address(start - 1)))
            cursor = max(cursor, stop + 1)
        if cursor <= end:
            cidrs.extend(ipaddress.summarize_address_range(address(cursor), address(end)))
        if not cidrs:
            raise ValueError(f"empty IPv{family} GeoIP complement")
        result.extend(map(str, cidrs))
    return (json.dumps({"version": 1, "rules": [{"ip_cidr": result}]}) + "\n").encode()


def validate_fake_ip(doc):
    domains = {value.lower() for rule in doc["rules"] for value in rule.get("domain", [])}
    suffixes = {value.lower() for rule in doc["rules"] for value in rule.get("domain_suffix", [])}
    for name in ("www.gstatic.com", "www.baidu.com", "www.bilibili.com"):
        if name in domains or any(name == suffix or name.endswith("." + suffix.lstrip(".")) for suffix in suffixes):
            raise ValueError(f"FakeIP exclusions must not match {name}")


def compile_srs(stage, outputs, compiler, source_path, target, data):
    source = stage / source_path
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_bytes(data)
    binary = stage / target
    binary.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([compiler, "rule-set", "compile", str(source), "-o", str(binary)], check=True)
    payload = binary.read_bytes()
    if len(payload) <= 4 or payload[:4] != SRS_V2:
        raise ValueError(f"{target}: expected SRS format v2")
    outputs[target] = binary


def build(stage, updates, compiler):
    outputs = {}
    inputs = {
        file.relative_to(ROOT / LOCAL).with_suffix(""): file.relative_to(ROOT)
        for file in (ROOT / LOCAL).rglob("*.json")
    }
    geoip = {Path("remote") / name: METACUBEX / f"{source}.json"
             for name, source in GEOIP_RULES.items()}
    extra = {Path("remote") / name: DUSTIN / f"{name}.json" for name in DUSTIN_RULES} | geoip
    reserved = {Path(path.stem) for path in (NON_CN_HK, DIRECT_ASN_SRS)}
    if inputs.keys() & (extra.keys() | LEGACY_NAMES | reserved):
        raise ValueError("local source conflicts with a reserved rule name")
    inputs.update(extra)
    networks = []

    for name, path in sorted(inputs.items()):
        data = source_bytes(path, updates)
        if path == FAKE_IP:
            validate_fake_ip(rules_json(data, path, allowed=("domain", "domain_suffix")))
        elif name in geoip:
            networks.extend(geoip_networks(data, path))
        elif path not in LOGICAL_RULES:
            rules_json(data, path)

        compile_srs(stage, outputs, compiler, path, Path("srs") / name.with_suffix(".srs"), data)

    compile_srs(stage, outputs, compiler, NON_CN_HK.with_suffix(".json"), NON_CN_HK,
                non_cn_hk_source(networks))
    direct_asn = source_bytes(DIRECT_ASN_SOURCE, updates)
    validate_direct_asn_source(direct_asn)
    compile_srs(stage, outputs, compiler, DIRECT_ASN_SOURCE, DIRECT_ASN_SRS, direct_asn)

    srs = Path("srs")
    unmanaged = {file.relative_to(ROOT) for file in (ROOT / srs).rglob("*.srs")} - outputs.keys()
    if any(file.relative_to(srs).with_suffix("") not in LEGACY_NAMES for file in unmanaged):
        raise ValueError(f"srs: remove or explicitly retain orphaned artifacts: {sorted(unmanaged)}")
    return outputs


def srs_payload(data):
    stream = zlib.decompressobj()
    payload = stream.decompress(data[len(SRS_V2):], MAX_SRS_PAYLOAD)
    if not stream.eof or stream.unused_data or stream.unconsumed_tail:
        raise ValueError("invalid or oversized SRS payload")
    return payload


def matches(path, candidate):
    if not path.is_file():
        return False
    current, built = path.read_bytes(), candidate.read_bytes()
    if current == built:
        return True
    if path.suffix != ".srs" or not (current.startswith(SRS_V2) and built.startswith(SRS_V2)):
        return False
    try:
        return srs_payload(current) == srs_payload(built)
    except (ValueError, zlib.error):
        return False


def refresh_geoip_sources():
    return refresh_sources(
        "MetaCubeX/meta-rules-dat", "sing",
        {f"geo/geoip/{name}.json": METACUBEX / f"{name}.json" for name in GEOIP_RULES.values()},
    )


def main():
    parser = argparse.ArgumentParser(description="Refresh sources and build sing-box rule sets.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--refresh", action="store_true", help="Fetch changed upstream blobs before building.")
    modes.add_argument("--check", action="store_true", help="Build offline and fail if committed outputs would change.")
    parser.add_argument("--compiler", default="hiddify-rules-compile", help="Path to the rules compiler.")
    args = parser.parse_args()
    updates = {}
    if args.refresh:
        updates = refresh_sources(
            "DustinWin/ruleset_geodata", "sing-box-ruleset",
            {f"{name}.json": DUSTIN / f"{name}.json" for name in DUSTIN_RULES},
        )
        updates.update(refresh_geoip_sources())
        updates.update(refresh_direct_asn_source())

    with TemporaryDirectory(prefix=".rule-build-", dir=ROOT) as directory:
        stage = Path(directory)
        outputs = build(stage, updates, args.compiler)
        for name, data in updates.items():
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            outputs[name] = target
        changes = {
            name: candidate
            for name, candidate in outputs.items()
            if not matches(ROOT / name, candidate)
        }
        if args.check and changes:
            parser.exit(1, "Out of date: " + ", ".join(str(name) for name in sorted(changes)) + "\n")
        for name, candidate in sorted(changes.items()):
            dest = ROOT / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.replace(candidate, dest)
            print(f"Updated {name}")
        print(f"Built {len(outputs) - len(updates)} artifacts; {len(changes)} changed.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error)) from error
