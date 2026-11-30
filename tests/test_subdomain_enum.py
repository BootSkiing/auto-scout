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
