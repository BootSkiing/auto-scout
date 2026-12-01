#!/usr/bin/env python3
"""Tests for stage 7 masscan parsing, port-arg selection, and port-set grouping.

Run directly:  python3 tests/test_port_scan.py
Or with pytest: pytest tests/test_port_scan.py

No network or external binaries are used.
"""
import logging
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import stages.s7_port_scan as s7

_LOG = logging.getLogger("test")


def _write(name: str, text: str) -> str:
    p = Path(tempfile.mkdtemp()) / name
    p.write_text(text)
    return str(p)


def test_parse_masscan_groups_ports_and_filters_proto():
    f = _write("m.json", (
        '[\n'
        '{ "ip": "1.1.1.1", "ports": [ {"port": 443, "proto": "tcp", "status": "open"} ] }\n,\n'
        '{ "ip": "1.1.1.1", "ports": [ {"port": 80, "proto": "tcp", "status": "open"} ] }\n,\n'
        '{ "ip": "2.2.2.2", "ports": [ {"port": 48291, "proto": "tcp", "status": "open"} ] }\n,\n'
        '{ "ip": "3.3.3.3", "ports": [ {"port": 53, "proto": "udp", "status": "open"} ] }\n'
        ']'
    ))
    got = s7._parse_masscan(f, _LOG)
    # ports grouped+sorted per IP; the high port is kept; the udp record dropped.
    assert got == {"1.1.1.1": [80, 443], "2.2.2.2": [48291]}, got


def test_parse_masscan_salvages_interrupted_output():
    # No closing bracket, trailing comma -- what a killed multi-day scan leaves.
    f = _write("partial.json", (
        '[\n'
        '{ "ip": "1.1.1.1", "ports": [ {"port": 443, "proto": "tcp", "status": "open"} ] }\n,\n'
        '{ "ip": "2.2.2.2", "ports": [ {"port": 22, "proto": "tcp", "status": "open"} ] }\n,'
    ))
    assert s7._parse_masscan(f, _LOG) == {"1.1.1.1": [443], "2.2.2.2": [22]}


def test_parse_masscan_empty_and_missing():
    assert s7._parse_masscan(_write("empty.json", ""), _LOG) == {}
    assert s7._parse_masscan(str(Path(tempfile.mkdtemp()) / "nope.json"), _LOG) == {}


def test_masscan_port_args_by_mode():
    full, label = s7._masscan_port_args({"port_scan": {"scan_mode": "full"}})
    assert full == ["-p", "1-65535"] and label == "all-65535"
    top, label = s7._masscan_port_args(
        {"port_scan": {"scan_mode": "top-ports", "masscan_top_ports": 1000}})
    assert top == ["--top-ports=1000"] and label == "top-1000"


def test_parse_masscan_proto_selects_udp():
    # Same mixed-proto file: proto="udp" keeps only the udp record, and the
    # default (tcp) keeps only the tcp ones -- the two sweeps never cross over.
    f = _write("mixed.json", (
        '[\n'
        '{ "ip": "1.1.1.1", "ports": [ {"port": 443, "proto": "tcp", "status": "open"} ] }\n,\n'
        '{ "ip": "3.3.3.3", "ports": [ {"port": 53, "proto": "udp", "status": "open"} ] }\n,\n'
        '{ "ip": "3.3.3.3", "ports": [ {"port": 161, "proto": "udp", "status": "open"} ] }\n'
        ']'
    ))
    assert s7._parse_masscan(f, _LOG, proto="udp") == {"3.3.3.3": [53, 161]}
    assert s7._parse_masscan(f, _LOG) == {"1.1.1.1": [443]}


def test_masscan_udp_port_args_uses_curated_list():
    # Default: the curated DEFAULT_UDP_PORTS, U:-prefixed, never a range.
    args, label = s7._masscan_udp_port_args({"port_scan": {}})
    expected = ",".join(f"U:{p}" for p in s7.DEFAULT_UDP_PORTS)
    assert args == ["-p", expected] and label == f"udp-{len(s7.DEFAULT_UDP_PORTS)}"
    assert "1-65535" not in expected  # curated, not a sweep
    # Override from config.
    args, label = s7._masscan_udp_port_args({"port_scan": {"udp_ports": [53, 161]}})
    assert args == ["-p", "U:53,U:161"] and label == "udp-2"


def test_udp_ports_default_and_override():
    assert s7._udp_ports({"port_scan": {}}) == s7.DEFAULT_UDP_PORTS
    assert s7._udp_ports({"port_scan": {"udp_ports": [123, 500]}}) == [123, 500]
    # Strings coerce to ints (YAML quirks / hand edits).
    assert s7._udp_ports({"port_scan": {"udp_ports": ["53", "161"]}}) == [53, 161]


_ONE_HOST = '[{"ip":"1.1.1.1","ports":[{"port":443,"proto":"tcp","status":"open"}]}]'


def test_reuse_masscan_returns_cached_when_marked_complete():
    out = _write("masscan_output.json", _ONE_HOST)
    s7._mark_masscan_done(out)
    assert Path(out).with_suffix(".done").exists()
    # reuse_masscan defaults true; completed sweep -> cached result, no rescan.
    assert s7._reuse_masscan(out, {}, _LOG) == {"1.1.1.1": [443]}


def test_reuse_masscan_skips_without_done_marker():
    # A scan killed mid-sweep leaves output but no .done marker -> not reused.
    out = _write("masscan_output.json", _ONE_HOST)
    assert s7._reuse_masscan(out, {}, _LOG) is None


def test_reuse_masscan_disabled_by_config():
    out = _write("masscan_output.json", _ONE_HOST)
    s7._mark_masscan_done(out)
    assert s7._reuse_masscan(out, {"reuse_masscan": False}, _LOG) is None


def test_reuse_masscan_ignores_empty_completed_sweep():
    # Marker present but no open-port hosts -> nothing to service-scan; re-scan.
    out = _write("masscan_output.json", "")
    s7._mark_masscan_done(out)
    assert s7._reuse_masscan(out, {}, _LOG) is None


def test_reuse_resolution_returns_saved_map():
    d = Path(tempfile.mkdtemp())
    (d / "ip_hostname_map.json").write_text('{"1.1.1.1": ["a.example.com"]}')
    assert s7._reuse_resolution(d, {}, _LOG) == {"1.1.1.1": ["a.example.com"]}


def test_reuse_resolution_skips_when_absent_or_disabled():
    d = Path(tempfile.mkdtemp())
    assert s7._reuse_resolution(d, {}, _LOG) is None  # no saved map yet
    (d / "ip_hostname_map.json").write_text('{"1.1.1.1": ["a.example.com"]}')
    # Same switch as the sweep disables resolution reuse too.
    assert s7._reuse_resolution(d, {"reuse_masscan": False}, _LOG) is None


def test_reuse_resolution_ignores_empty_map():
    d = Path(tempfile.mkdtemp())
    (d / "ip_hostname_map.json").write_text('{}')
    assert s7._reuse_resolution(d, {}, _LOG) is None


def test_resolution_gate_drops_excluded_and_service_labels():
    # Offline: stub out DNS resolution and capture what survives the gate's
    # filtering passes. Exclusion patterns (NS infra) and underscore/service
    # labels must both be dropped before resolution, and both recorded.
    import json

    d = Path(tempfile.mkdtemp())
    captured = {}

    def fake_resolve(hostnames, logger, **kw):
        captured["scannable"] = list(hostnames)
        return {}, list(hostnames)  # nothing resolves; all land in unresolved

    orig = s7._resolve_to_ips
    s7._resolve_to_ips = fake_resolve
    try:
        s7._resolution_gate(
            [
                "www.example.com",
                "hunts.ns.cloudflare.com",
                "ns2.dyna-ns.net",
                "_dmarc.example.com",
            ],
            d,
            _LOG,
            exclusion_patterns=[r"\.ns\.cloudflare\.com$", r"\.dyna-ns\.net$"],
        )
    finally:
        s7._resolve_to_ips = orig

    # Only the real host reaches resolution.
    assert captured["scannable"] == ["www.example.com"]
    audit = json.loads((d / "resolution_gate.json").read_text())
    assert audit["filtered_excluded_patterns"] == [
        "hunts.ns.cloudflare.com",
        "ns2.dyna-ns.net",
    ]
    assert audit["filtered_service_labels"] == ["_dmarc.example.com"]
    assert audit["input_hostnames"] == 4


def test_port_set_grouping():
    # Mirrors the grouping in run(): hosts with the same open-port set share one
    # nmap job; each host scanned by its representative hostname (or IP).
    scannable = {"1.1.1.1": [80, 443], "10.0.0.9": [80, 443], "2.2.2.2": [48291]}
    ip2h = {"1.1.1.1": ["a.example.com"], "10.0.0.9": ["b.example.com"]}
    groups: dict[tuple, list[str]] = {}
    for ip, ports in scannable.items():
        names = sorted(ip2h.get(ip, []))
        groups.setdefault(tuple(ports), []).append(names[0] if names else ip)
    assert groups[(80, 443)] == ["a.example.com", "b.example.com"]
    assert groups[(48291,)] == ["2.2.2.2"]  # unnamed -> scanned by IP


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
