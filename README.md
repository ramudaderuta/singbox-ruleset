# singbox-ruleset

Sing-box rule sets with editable sources, reproducible SRS binaries, and
plain-text DAT exports. Use the files under `srs/` for sing-box subscriptions.

## Repository layout

| Path | Purpose |
| --- | --- |
| [`rules/local/`](rules/local/) | Hand-maintained rules, such as the Steam and Epic download CDNs in `game-cdn.json`. |
| [`rules/upstream/`](rules/upstream/) | Snapshots fetched from upstream; do not edit them by hand. |
| [`srs/`](srs/) | Published sing-box binary rule sets. |
| [`dat/`](dat/) | Published line-based exports (domain rules and CIDRs, not binary GeoSite files). |
| [`scripts/`](scripts/) | Source refresh, validation, compiler installation, and build. |

The remaining SRS and DAT paths stay unchanged, including `srs/remote/{ads,cn,cnip,proxy}.srs`,
`srs/private-ip.srs`, `srs/game-cdn.srs`, and `srs/pt-site.srs`. The old root JSON
files now live under `rules/local/`; the old `remote/*.json` files live under
`rules/upstream/dustinwin/`. `cnc-ipv4` and `globalMedia` are frozen legacy
artifacts: their sources were removed previously and they are not regenerated.

The v5 sources `rules/local/locals.json` (direct) and `rules/local/shs.json`
(South proxy) use logical headless rules. For sing-box, load the JSON as
`format: source` or the corresponding `srs/*.srs` as `format: binary`.
In `route.rules`, put custom CN rules first, then `DIRECT` (including
`locals`), then `PROXY`, then the CN rule sets (including `shs`).
Do not add a negated `shs` test to the preceding routes: their order
already resolves overlap.
They classify explicit destinations only, not `route.final`.
Source networks match the address visible to the inbound. If a choice depends
on a DNS result that the router does not have, neither rule set claims it.
Each source has one dual-stack `/0` test, scoped to branches that need to
check whether a destination IP is known. It is not a catch-all route.

### Editing the local routing lists

- In `locals.json`, the first `invert` list is a global veto. Keep it first:
  the DNS exporter also reads it. Remove withdrawn names from positive
  lists, but keep the veto if a suffix or pattern could still match them.
- The following OR group starts with ordinary names and suffixes, then
  suffix exceptions, AWS source ranges and office-specific rules. The
  remaining branches handle local/Sanyo names, supplier and numeric-looking
  names, then bare IPs. A source-specific match is an alternative, not a
  global permission requirement.
- In `shs.json`, edit ordinary destinations first, then Panasonic exceptions,
  DNS-dependent cases and finally bare IPs. Keep the inverted `.+` domain
  test on bare-IP branches: a hostname with a known address is not a bare IP.
- A leading dot matches subdomains only. Do not replace numeric-looking
  hostname patterns with CIDRs: a hostname can arrive before its IP is known.

For mosdns, regenerate the text lists without compiling SRS with
`python3 scripts/update_rules.py --mosdns-local` (add `--check` to check for
stale outputs). Load `dat/locals.dat`, `dat/shs.dat` and
`dat/locals-excluded.dat` as `domain_set` files. In **Direct domains → CN**,
match the two positive lists together and exclude the third list in that
same rule (`!qname $locals_excluded_set`). This keeps a removed exact name
from being picked up again by a parent suffix or regex. Apply the exclusion
only to the PAC lists, not to independently maintained CN rules. IP-only
destinations and other traffic-routing guards are not DNS rules. A
leading-dot suffix still excludes the bare domain.

The old `locals-web`, `locals-ip`, `shs-web`, and `shs-ip` sources and exports
have been removed. Migrate consumers separately; the new rule sets
are derived from PAC policy and are not a coverage-preserving rename.

### Consolidate a local Hiddify deployment

For a Hiddify bundle using the split CN DNS sets, stage an offline, private
overlay with:

```sh
python3 scripts/merge_hiddify_rules.py \
  --bundle /opt/hiddify-core --output /var/tmp/hiddify-rules-overlay
```

The output directory must not exist and must be outside Git. The overlay
amends `config/config.json`, combines the independent CN and PAC conditions
into `dns-cn-query.json`, and combines the two NXDOMAIN lists into
`dns-reject.json`. An exact PAC exclusion does not override an independent
CN match. The existing `locals` and `shs` binary files are copied unchanged
to `locals.srs` and `shs.srs`; their routing order is unchanged.

This writes only the changed files, not a full bundle. Verify the overlay
with the target engine before applying it; the tool never reloads a service
or changes the input bundle. Do not commit the overlay or its host config.

The two approved DNS snapshots are published separately:

| Source JSON | Compiled SRS | Purpose |
| --- | --- | --- |
| [dns-cn-query.json](rules/local/dns-cn-query.json) | [dns-cn-query.srs](srs/dns-cn-query.srs) | Matches independent CN names or PAC names, with exact exclusions scoped to PAC only. |
| [dns-reject.json](rules/local/dns-reject.json) | [dns-reject.srs](srs/dns-reject.srs) | Matches names for the DNS rejection rule, including the merged reverse-lookup suffixes. |

These are DNS matchers, not connection-routing sets. The caller still sets
the DNS action and order. They have no DAT export: flattening the CN
matcher would lose its scoped exclusions. The existing DAT exports for
`locals`, `shs`, and `locals-excluded` are unchanged.

## FakeIP exclusions

- **Editable JSON:** [`rules/local/fake-ip-filter.json`](rules/local/fake-ip-filter.json)
- **SRS v2:** [`srs/fake-ip-filter.srs`](srs/fake-ip-filter.srs)
- **Text:** [`dat/fake-ip-filter.dat`](dat/fake-ip-filter.dat)

The JSON is the single source for both exports. It contains entries imported
from the [v2fly NTP](https://github.com/v2fly/domain-list-community/blob/master/data/category-ntp)
and [STUN](https://github.com/v2fly/domain-list-community/blob/master/data/category-stun)
lists (including NTP regional entries), plus locally reviewed LAN suffixes
and exact probe domains for Apple, Android, Windows, and Firefox. Edit this
file directly; scheduled refreshes do not modify it. The
[v2fly MIT notice](rules/local/fake-ip-filter.LICENSE) is included. The local probe
selection is intentionally narrower than the
[upstream connectivity-check list](https://github.com/v2fly/domain-list-community/blob/master/data/connectivity-check):
in particular, it does not exclude the whole `www.gstatic.com` host.

In sing-box or Hiddify Core, load this as a rule set and reference it from a
[DNS rule](https://sing-box.sagernet.org/configuration/dns/rule/#rule_set)
that selects the real resolver before FakeIP. Keep static hosts and bootstrap
rules ahead of it. This list does **not** force matching connections to go
`DIRECT` and is independent of `private-ip.srs`.

## Build and refresh

Use Python 3, Git, and Go 1.27.4. The released Hiddify Core CLI does not have
a rule-set compiler command. Instead,
[`install_hiddify_compiler.sh`](scripts/install_hiddify_compiler.sh) builds a
small compiler with the [same sing-box fork revision used by Hiddify Core v5.9.1](https://github.com/hiddify/hiddify-core/tree/v5.9.1/hiddify-sing-box).
It calls the fork's native SRS writer directly and writes SRS v2.

```sh
bash scripts/install_hiddify_compiler.sh /tmp/singbox-ruleset-bin
compiler=/tmp/singbox-ruleset-bin/hiddify-rules-compile

# Regenerate from the checked-in sources.
python3 scripts/update_rules.py --compiler "$compiler"

# Check reproducibility without changing published files.
python3 scripts/update_rules.py --check --compiler "$compiler"

# Fetch changed upstream inputs and rebuild.
python3 scripts/update_rules.py --refresh --compiler "$compiler"
```

The remote domain snapshots (`ads`, `cn`, and `proxy`) come from
[DustinWin's sing-box rules](https://github.com/DustinWin/ruleset_geodata/tree/sing-box-ruleset).
The China and Hong Kong GeoIP JSON snapshots come from
[MetaCubeX's sing branch](https://github.com/MetaCubeX/meta-rules-dat/tree/sing/geo/geoip)
and are saved unchanged in [`rules/upstream/MetaCubeX/`](rules/upstream/MetaCubeX).

| GeoIP input | Published artifacts |
| --- | --- |
| `cn.json` | `srs/remote/cnip.srs`, `dat/remote/cnip.dat` |
| `hk.json` | `srs/remote/hkip.srs`, `dat/remote/hkip.dat` |
| Both snapshots | `srs/dns-non-cn-hk.srs` |

`dns-non-cn-hk.srs` is the complement of the union of both lists, calculated
separately over the full IPv4 and IPv6 address spaces. It contains IP ranges,
not domain names. It lets a DNS policy reject a whole answer when any returned
address falls outside both GeoIP sets. The scheduled job fetches both source
files from the same MetaCubeX commit and publishes the three artifacts together.

### Direct ASN IPv4 candidates

The candidate list contains exactly AS8075, AS16625, AS20940, AS24429,
AS37963, AS45102, AS54113, AS58593, and AS209242. The refresh queries
[RouteViews by origin ASN](https://api.routeviews.org/docs/#asn), drops IPv6,
and collapses overlapping or adjacent IPv4 prefixes without widening their
union. It publishes the
[sing-box JSON source](rules/upstream/RouteViews/direct-asn-ip.json) and
[SRS v2](srs/direct-asn-ip.srs) together. There is no DAT export.

Each ASN must return at least one valid IPv4 prefix. A failed fetch,
invalid response, or failed compilation leaves the previous published pair
in place. RouteViews is refreshed in the same daily GitHub Actions build as
the other upstream sources. Offline builds and pull requests use the
checked-in JSON, not live BGP results. No local scheduler is needed.

This is a routing candidate set, not a guarantee that every IP in the ASN
is reachable. It is not merged into CN/HK or attached to `DIRECT`
automatically; selecting a route remains a separate deployment decision.

For Git-backed sources, refresh resolves each upstream branch once, compares
Git blob SHA-1 before fetching, and checks the size and blob ID of each changed
download. The builder validates source data and builds the full batch in
temporary staging before any replacement. Only changed files are replaced.
An existing SRS v2 file
is kept when its decoded rule payload matches the new output, even if the
compressed bytes differ. This avoids downloads caused only by a compressor change.

One [Rules workflow](.github/workflows/rules.yml) checks builds on pull
requests without write access, builds on pushes to `main`, and refreshes
upstream sources at 19:00 UTC (03:00 Beijing time the next day) or when run
manually on `main`. A successful publishing job commits changed source
snapshots and generated files together; a failed download or build does not
publish them.

