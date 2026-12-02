"""Stage a local Hiddify ruleset consolidation without publishing host data."""

import argparse
from copy import deepcopy
import json
from pathlib import Path


CONFIG = Path("config/config.json")
DNS_DIR = Path("config/dns-rules")
ROUTE_DIR = Path("config/rules")
PAC_TAGS = ("dns-pac-locals", "dns-pac-shs")
EXCLUSION_TAG = "dns-pac-excluded"
CN_TAG = "dns-cn-domains"
CN_INPUTS = {CN_TAG, *PAC_TAGS, EXCLUSION_TAG}
RETIRED = CN_INPUTS | {"dns-local-ptr"}
DOMAIN_FIELDS = {"domain", "domain_suffix", "domain_regex", "domain_keyword"}
LOGICAL_FIELDS = {"type", "mode", "rules"}


def read_json(path):
    return json.loads(path.read_bytes())


def contains_tag(value, tags):
    if isinstance(value, dict):
        return any(contains_tag(item, tags) for item in value.values())
    if isinstance(value, list):
        return any(contains_tag(item, tags) for item in value)
    return isinstance(value, str) and value in tags


def require(condition, message):
    if not condition:
        raise ValueError(message)


def input_path(bundle, definition, expected_format):
    require(
        definition.get("type") == "local" and definition.get("format") == expected_format,
        f"{definition['tag']} must be a local {expected_format} rule set",
    )
    path = (bundle / definition["path"]).resolve(strict=True)
    require(path.is_relative_to(bundle), "a rule-set path is outside the input bundle")
    return path


def require_domain_rule(rule, fields=DOMAIN_FIELDS):
    require(
        isinstance(rule, dict) and rule and set(rule) <= fields
        and all(isinstance(xs, list) and xs and all(isinstance(x, str) and x for x in xs)
                for xs in rule.values()),
        "expected a non-empty domain-only matcher",
    )


def encode(document, *, indent=None):
    return (json.dumps(document, ensure_ascii=False, indent=indent) + "\n").encode()


def build_overlay(bundle):
    bundle = bundle.resolve(strict=True)
    config = read_json(bundle / CONFIG)
    rule_sets = config["route"]["rule_set"]
    by_tag = {r["tag"]: r for r in rule_sets}
    require(len(by_tag) == len(rule_sets), "duplicate rule-set declarations")
    require(RETIRED | {"dns-reject", "locals", "shs"} <= by_tag.keys(), "missing legacy rule sets")
    require("dns-cn-query" not in by_tag, "dns-cn-query already exists")

    def domain_rules(tag, fields=DOMAIN_FIELDS):
        doc = read_json(input_path(bundle, by_tag[tag], "source"))
        require(doc.get("version") == 5 and doc.get("rules"), "expected non-empty v5 rule set")
        for r in doc["rules"]:
            require_domain_rule(r, fields)
        return doc["rules"]

    dns = config["dns"]["rules"]
    cn_rules = [r for r in dns if contains_tag(r, CN_INPUTS)]
    require([r.get("action") for r in cn_rules] == ["route-options", "evaluate"],
            "expected two CN matchers: route-options followed by evaluate")
    first, evaluate = cn_rules
    require(set(first) == LOGICAL_FIELDS | {"action", "client_subnet"}
            and set(evaluate) == LOGICAL_FIELDS | {"action", "server", "tag", "timeout"},
            "unexpected CN matcher options")
    require(all(r["type"] == "logical" and r["mode"] == "or" for r in cn_rules)
            and first["rules"] == evaluate["rules"] and len(first["rules"]) == 2,
            "CN matchers do not share the expected OR expression")
    independent, pac = first["rules"]
    require(independent.get("type") == "logical" and independent.get("mode") == "or"
            and set(independent) == LOGICAL_FIELDS and len(independent["rules"]) == 2
            and independent["rules"][1] == {"rule_set": [CN_TAG]},
            "unexpected independent CN branch")
    require_domain_rule(independent["rules"][0])
    require(pac == {
        "type": "logical", "mode": "and", "rules": [
            {"rule_set": list(PAC_TAGS)}, {"rule_set": [EXCLUSION_TAG], "invert": True}
        ],
    }, "unexpected PAC exclusion scope")
    excluded = sorted({x for r in domain_rules(EXCLUSION_TAG, {"domain"}) for x in r["domain"]})
    cn = [deepcopy(independent["rules"][0]), *domain_rules(CN_TAG), {
        "type": "logical", "mode": "and", "rules": [
            {"type": "logical", "mode": "or",
             "rules": [r for tag in PAC_TAGS for r in domain_rules(tag)]},
            {"domain": excluded, "invert": True},
        ],
    }]
    for r in cn_rules:
        for key in LOGICAL_FIELDS:
            del r[key]
        r["rule_set"] = ["dns-cn-query"]

    reject_rules = [r for r in dns if contains_tag(r, {"dns-local-ptr", "dns-reject"})]
    require(len(reject_rules) == 1 and reject_rules[0] == {
        "rule_set": ["dns-reject", "dns-local-ptr"], "action": "predefined", "rcode": "NXDOMAIN",
    }, "expected a shared DNS reject action")
    rejected = sorted({
        x for tag in ("dns-reject", "dns-local-ptr")
        for r in domain_rules(tag, {"domain_suffix"}) for x in r["domain_suffix"]
    })
    reject_rules[0]["rule_set"] = ["dns-reject"]
    cn_path = DNS_DIR / "dns-cn-query.json"
    reject_path = DNS_DIR / "dns-reject.json"
    kept = [r for r in rule_sets if r["tag"] not in RETIRED]
    kept.insert(next(i for i, r in enumerate(kept) if r["tag"].startswith("dns-")), {
        "tag": "dns-cn-query", "type": "local", "format": "source", "path": cn_path.as_posix(),
    })
    by_tag["dns-reject"]["path"] = reject_path.as_posix()
    config["route"]["rule_set"] = kept
    require(not contains_tag(config, RETIRED), "a retired rule set is still referenced")
    files = {
        cn_path: encode({"version": 5, "rules": cn}),
        reject_path: encode({"version": 5, "rules": [{"domain_suffix": rejected}]}),
    }
    for tag in ("locals", "shs"):
        p = ROUTE_DIR / f"{tag}.srs"
        data = input_path(bundle, by_tag[tag], "binary").read_bytes()
        require(data.startswith(b"SRS"), f"{tag} is not an SRS file")
        files[p] = data
        by_tag[tag]["path"] = p.as_posix()
    files[CONFIG] = encode(config, indent=2)
    return files, len(rule_sets), len(kept)


def stage(bundle, output):
    output = output.resolve()
    require(
        not any((p / ".git").exists() for p in (output, *output.parents)),
        "stage outside Git worktrees; the overlay contains private settings",
    )
    files, before, after = build_overlay(bundle)
    output.mkdir(mode=0o700)
    for relative, payload in files.items():
        path = output / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(payload)
        path.chmod(0o600)
    return before, after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private directory outside Git")
    args = parser.parse_args()
    try:
        before, after = stage(args.bundle, args.output)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"cannot stage Hiddify rules: {error}\n")
    print(f"Staged Hiddify overlay: {before} -> {after} declared rule sets. Nothing was installed.")


if __name__ == "__main__":
    main()
