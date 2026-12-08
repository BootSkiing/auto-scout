#!/usr/bin/env python3
"""Tests for stage 6 name-server collection from bbot's JSON events.

Run directly:  python3 tests/test_subdomain_enum.py
Or with pytest: pytest tests/test_subdomain_enum.py

No network or external binaries are used.
"""
import json
import logging
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import stages.s6_subdomain_enum as s6
from lib.utils import filter_excluded

_LOG = logging.getLogger("test")


def _write_events(events: list[dict]) -> Path:
    """Write events as newline-delimited JSON to <tmp>/scan/output.json."""
    d = Path(tempfile.mkdtemp()) / "scan"
    d.mkdir(parents=True)
    with open(d / "output.json", "w") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")
    return d.parent


def test_collect_nameservers_unions_ns_and_soa():
    out = _write_events([
        {
            "type": "DNS_NAME", "data": "examplecreditcard.com",
            "dns_children": {
                "A": ["203.0.113.1"],
                "NS": ["ns1.markmonitor.com", "ns2.markmonitor.com"],
                "SOA": ["ns1.markmonitor.com"],
            },
        },
        {
            "type": "DNS_NAME", "data": "example.com",
            "dns_children": {
                "NS": ["ns-1658.awsdns-15.co.uk"],
                "SOA": ["ns-1658.awsdns-15.co.uk"],
            },
        },
    ])
    ns = s6._collect_nameservers(out, _LOG)
    assert ns == {
        "ns1.markmonitor.com",
        "ns2.markmonitor.com",
        "ns-1658.awsdns-15.co.uk",
    }


def test_collect_nameservers_excludes_hosting_endpoints():
    # The EC2/ELB safety property: hosting reached via A/CNAME must NOT be
    # treated as a name server, so it is never dropped downstream.
    out = _write_events([
        {
            "type": "DNS_NAME", "data": "app.example.com",
            "dns_children": {
                "A": ["203.0.113.9"],
                "CNAME": ["app-123.us-east-1.elb.amazonaws.com"],
                "NS": ["ns1.markmonitor.com"],
            },
        },
    ])
    ns = s6._collect_nameservers(out, _LOG)
    assert "ns1.markmonitor.com" in ns
    assert "app-123.us-east-1.elb.amazonaws.com" not in ns  # A/CNAME -> kept


def test_collect_nameservers_normalizes_and_tolerates_junk():
    d = Path(tempfile.mkdtemp()) / "scan"
    d.mkdir(parents=True)
    (d / "output.json").write_text(
        '{"type": "DNS_NAME", "dns_children": {"NS": ["NS1.Example.COM."]}}\n'
        '\n'                      # blank line
        'not valid json at all\n'  # partial/garbage line -> skipped
        '{"type": "DNS_NAME"}\n'   # no dns_children -> fine
    )
    ns = s6._collect_nameservers(d.parent, _LOG)
    assert ns == {"ns1.example.com"}  # lowercased, trailing dot stripped


def test_under_apex_carveout_protects_self_hosted_ns():
    # Mirrors the removal predicate in run(): a name server that is itself under
    # a seeded apex (target self-hosts DNS) is kept; third-party ones are dropped.
    apexes = {"target.com"}

    def under_apex(host: str) -> bool:
        h = host.strip().lower().rstrip(".")
        return any(h == a or h.endswith("." + a) for a in apexes)

    nameservers = {"ns1.target.com", "ns1.markmonitor.com"}
    subdomains = ["ns1.target.com", "ns1.markmonitor.com", "www.target.com"]
    removed = sorted(
        s for s in subdomains
        if s.lower().rstrip(".") in nameservers and not under_apex(s)
    )
    assert removed == ["ns1.markmonitor.com"]          # third-party NS dropped
    assert "ns1.target.com" not in removed             # self-hosted NS kept
    assert "www.target.com" not in removed             # ordinary subdomain kept


def test_group_by_registrable_handles_multilabel_suffix():
    # The com.cn regression: names under example.com.cn must group under
    # example.com.cn (an input apex), NOT the public suffix com.cn.
    apexes = {"example.com.cn", "aboutexample.com.cn", "example.com"}
    subs = [
        "www.example.com.cn", "autodiscover.example.com.cn", "example.com.cn",
        "_dmarc.aboutexample.com.cn", "www.example.com",
    ]
    grouped = s6._group_by_registrable(subs, apexes)
    assert "com.cn" not in grouped, grouped
    assert set(grouped["example.com.cn"]) == {
        "www.example.com.cn", "autodiscover.example.com.cn", "example.com.cn"}, grouped
    assert grouped["aboutexample.com.cn"] == ["_dmarc.aboutexample.com.cn"], grouped
    assert grouped["example.com"] == ["www.example.com"], grouped


def test_group_by_registrable_longest_apex_wins():
    # Both an apex and a sub-apex are inputs -> most specific registrable wins.
    apexes = {"example.com", "corp.example.com"}
    grouped = s6._group_by_registrable(
        ["a.corp.example.com", "b.example.com"], apexes)
    assert grouped["corp.example.com"] == ["a.corp.example.com"], grouped
    assert grouped["example.com"] == ["b.example.com"], grouped


def test_group_by_registrable_fallback_when_no_apex_matches():
    # A name under no input apex falls back to last-two-labels (not dropped),
    # and case/trailing dot are normalised.
    grouped = s6._group_by_registrable(["Mail.Partner.NET.", "x"], apexes=set())
    assert grouped["partner.net"] == ["Mail.Partner.NET."], grouped
    assert grouped["x"] == ["x"], grouped


def test_group_by_registrable_fallback_is_suffix_aware():
    # No apex match, but the name sits under a multi-label public suffix -> the
    # fallback must yield <label>.<suffix>, not the bare suffix (the com.hk/co.uk
    # residue of the com.cn bug). example-brand.com.hk was not an input apex here.
    grouped = s6._group_by_registrable(
        ["www.example-brand.com.hk", "imap.example-reg.co.uk"], apexes=set())
    assert "com.hk" not in grouped and "co.uk" not in grouped, grouped
    assert grouped["example-brand.com.hk"] == ["www.example-brand.com.hk"], grouped
    assert grouped["example-reg.co.uk"] == ["imap.example-reg.co.uk"], grouped


def test_excluded_patterns_drop_edge_cname_targets():
    # The s6 regex-exclusion pass (cleanup.excluded_domain_patterns, via
    # filter_excluded). s6 discovers CDN/edge CNAME targets -- e.g. load-balancer
    # hostnames under *.akadns.net -- that never pass through s5's filter and that
    # Scope's seeded blocklist can't catch. They must be dropped before s7/s8;
    # a real in-scope subdomain under a seeded apex must survive.
    patterns = [r"\.akadns\.net$", r"\.cloudfront\.net$"]
    subs = [
        "wlb.app.example.com.akadns.net",   # edge CNAME target -> dropped
        "d123.cloudfront.net",              # CDN endpoint        -> dropped
        "www.example.com",                  # real asset          -> kept
        "api.example.com",                  # real asset          -> kept
    ]
    kept, removed = filter_excluded(subs, patterns)
    assert sorted(removed) == [
        "d123.cloudfront.net", "wlb.app.example.com.akadns.net"], removed
    assert kept == ["www.example.com", "api.example.com"], kept


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
