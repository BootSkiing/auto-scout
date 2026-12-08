#!/usr/bin/env python3
"""Tests for the stage output-cleanup helpers.

Run directly:  python3 tests/test_cleanup.py
Or with pytest: pytest tests/test_cleanup.py
"""
import logging
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib.utils import clean_stage_dir, wipe_stage_dir
from stages.s5_cleanup import _check_dns_liveness, _dig

_LOG = logging.getLogger("test")


class _FakeRun:
    """Stub for lib.utils.run_command: maps (rtype, domain) -> dig stdout."""

    def __init__(self, responses, returncode=0):
        self.responses = responses
        self.returncode = returncode

    def __call__(self, cmd, timeout=None):
        import types
        rtype, domain = cmd[-2], cmd[-1]
        out = self.responses.get((rtype, domain), "")
        return types.SimpleNamespace(returncode=self.returncode, stdout=out, stderr="")


def _dig_from(answers_by_type: dict):
    """Build a _dig replacement: {rtype: (rcode, [answers])} for one domain."""
    def fake(domain, rtype, timeout):
        return answers_by_type.get(rtype, ("NOERROR", []))
    return fake


def _populate() -> Path:
    d = Path(tempfile.mkdtemp())
    (d / "domains_approved.txt").write_text("keep")   # human-approved -> preserve
    (d / "asns_approved.json").write_text("keep")     # *_approved.* -> preserve
    (d / "progress.json").write_text("{}")            # resume state -> preserve
    (d / "rdns_raw.json").write_text("stale")         # regenerated -> remove
    (d / "nmap_results_1.xml").write_text("stale")    # regenerated -> remove
    sub = d / "bbot_output"
    sub.mkdir()
    (sub / "scan.txt").write_text("stale")            # regenerated dir -> remove
    return d


def test_clean_stage_dir_preserves_approved_and_progress():
    d = _populate()
    removed = clean_stage_dir(d, logger=_LOG)
    remaining = sorted(p.name for p in d.iterdir())
    assert remaining == ["asns_approved.json", "domains_approved.txt", "progress.json"], remaining
    assert removed == 3  # rdns_raw.json, nmap_results_1.xml, bbot_output/


def test_clean_stage_dir_custom_preserve():
    d = _populate()
    clean_stage_dir(d, preserve=("*.json",), logger=_LOG)
    remaining = sorted(p.name for p in d.iterdir())
    # Only .json files survive under this preserve glob.
    assert remaining == ["asns_approved.json", "progress.json", "rdns_raw.json"], remaining


def test_wipe_stage_dir_removes_everything():
    d = _populate()
    wipe_stage_dir(d, logger=_LOG)
    assert list(d.iterdir()) == []


def test_missing_dir_is_noop():
    missing = Path(tempfile.mkdtemp()) / "nope"
    assert clean_stage_dir(missing, logger=_LOG) == 0
    assert wipe_stage_dir(missing, logger=_LOG) == 0


# --- DNS-liveness filter -----------------------------------------------------

def test_liveness_ns_present_is_live_and_short_circuits():
    calls = []

    def fake(domain, rtype, timeout):
        calls.append(rtype)
        return ("NOERROR", ["ns1.example.com."]) if rtype == "NS" else ("NOERROR", [])

    r = _check_dns_liveness("live.example.com", 3, _dig=fake)
    assert r["live"] and r["has_ns"], r
    assert calls == ["NS"], calls  # NS alone proves the zone exists; stop early


def test_liveness_mail_only_is_kept():
    # No NS/A at the apex but an MX record -> live zone, must be kept.
    r = _check_dns_liveness("mail.example.com", 3, _dig=_dig_from({
        "NS": ("NOERROR", []), "A": ("NOERROR", []), "MX": ("NOERROR", ["10 mx.example.com."]),
    }))
    assert r["live"] and r["has_mx"] and not r["has_ns"], r


def test_liveness_dead_zone_dropped():
    # Every query resolves cleanly with no records -> dead (NXDOMAIN-class).
    r = _check_dns_liveness("dead.example.com", 3, _dig=_dig_from({
        "NS": ("NXDOMAIN", []), "A": ("NXDOMAIN", []), "MX": ("NXDOMAIN", []),
    }))
    assert not r["live"] and r["resolved"], r


def test_liveness_timeout_is_kept():
    # Resolver could not answer anything -> never drop on flakiness.
    r = _check_dns_liveness("flaky.example.com", 3, _dig=_dig_from({
        "NS": ("TIMEOUT", []), "A": ("TIMEOUT", []), "MX": ("TIMEOUT", []),
    }))
    assert r["live"] and not r["resolved"], r  # kept despite no records


def test_dig_parses_rcode_and_answers():
    # NS answer present with a NOERROR status line.
    out = (";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
           "example.com.\t3600\tIN\tNS\tns1.example.com.\n")
    rcode, answers = _dig("example.com", "NS", 3, _run=_FakeRun({("NS", "example.com"): out}))
    assert rcode == "NOERROR" and answers == ["example.com.\t3600\tIN\tNS\tns1.example.com."], (rcode, answers)


def test_dig_nxdomain_no_answers():
    out = ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 2\n"
    rcode, answers = _dig("nope.example.com", "A", 3, _run=_FakeRun({("A", "nope.example.com"): out}))
    assert rcode == "NXDOMAIN" and answers == [], (rcode, answers)


def test_dig_empty_output_is_timeout():
    rcode, answers = _dig("x.example.com", "NS", 3, _run=_FakeRun({}))
    assert rcode == "TIMEOUT" and answers == [], (rcode, answers)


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
