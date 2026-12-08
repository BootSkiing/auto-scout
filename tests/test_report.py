#!/usr/bin/env python3
"""Tests for stage 10 report building: the nmap-XML workbook (relocated from the
stage 7 tests) and the gowitness-SQLite web enrichment.

Run directly:  python3 tests/test_report.py
Or with pytest: pytest tests/test_report.py

No network or external binaries are used. Excel tests skip if openpyxl is absent.
"""
import logging
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import stages.s10_report as rpt

_LOG = logging.getLogger("test")


def _write(name: str, text: str) -> str:
    p = Path(tempfile.mkdtemp()) / name
    p.write_text(text)
    return str(p)


def _tmp(name: str) -> str:
    return str(Path(tempfile.mkdtemp()) / name)


def _load_sheets(xlsx_path):
    from openpyxl import load_workbook
    wb = load_workbook(xlsx_path)
    out = {}
    for name in wb.sheetnames:
        ws = wb[name]
        # openpyxl reads a blank cell back as None; a blank in the report reads
        # as "" to a user, so normalize for stable assertions.
        out[name] = [[("" if c.value is None else c.value) for c in row]
                     for row in ws.iter_rows()]
    return out


def _has_openpyxl() -> bool:
    try:
        import openpyxl  # noqa: F401
        return True
    except ImportError:
        return False


_SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <status state="up"/>
  <address addr="1.1.1.1" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="80"><state state="open"/>
     <service name="http" method="table" conf="3"/></port>
   <port protocol="tcp" portid="443"><state state="open"/>
     <service name="https" product="nginx" version="1.18" tunnel="ssl" method="probe" conf="10">
       <cpe>cpe:/a:nginx:nginx:1.18</cpe></service></port>
   <port protocol="tcp" portid="22"><state state="closed"/>
     <service name="ssh"/></port>
  </ports>
 </host>
 <runstats><finished timestr="Mon Jan 1 00:00:00 2026" elapsed="3725.00"/></runstats>
</nmaprun>
"""

# Two hostnames on one IP, a default-port and a non-default-port web service,
# plus a non-web port -- exercises per-vhost expansion and the URL join keys.
_WEB_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <status state="up"/>
  <address addr="1.1.1.1" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="443"><state state="open"/>
     <service name="https" product="nginx" tunnel="ssl" method="probe" conf="10"/></port>
   <port protocol="tcp" portid="8443"><state state="open"/>
     <service name="https" tunnel="ssl"/></port>
   <port protocol="tcp" portid="22"><state state="open"/>
     <service name="ssh"/></port>
  </ports>
 </host>
 <runstats><finished timestr="Mon Jan 1 00:00:00 2026" elapsed="10.00"/></runstats>
</nmaprun>
"""

_UDP_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <status state="up"/>
  <address addr="1.1.1.1" addrtype="ipv4"/>
  <ports>
   <port protocol="udp" portid="53"><state state="open"/>
     <service name="domain"/></port>
  </ports>
 </host>
 <runstats><finished timestr="Mon Jan 1 00:00:00 2026" elapsed="5.00"/></runstats>
</nmaprun>
"""


# --- relocated from test_port_scan.py, retargeted at the new builder ---------
# These exercise the plain (no-web) path by passing web_results=None, which is
# the shape of the UDP sheet and preserves the original Hosts/Services/Summary
# assertions.

def test_service_columns_and_masscan_delta():
    if not _has_openpyxl():
        print("SKIP test_service_columns_and_masscan_delta (openpyxl absent)")
        return
    xml = _write("nmap_results.xml", _SAMPLE_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    # masscan saw 8080 that nmap never confirmed -> it's the unconfirmed delta.
    rpt._write_report(xlsx, xml, {"1.1.1.1": ["a.example.com"]}, _LOG,
                      masscan_tcp={"1.1.1.1": [80, 443, 8080]}, web_results=None)
    sheets = _load_sheets(xlsx)

    svc_hdr = sheets["Services"][0]
    assert svc_hdr == ["IP Address", "Hostname", "Port", "Protocol", "Service",
                       "Version", "Encrypted", "Detection", "CPE", "Extra Info"], svc_hdr
    # Only the two open ports are listed; the closed 22 is dropped.
    svc_rows = {r[2]: r for r in sheets["Services"][1:]}
    assert set(svc_rows) == {"443", "80"}, svc_rows
    assert svc_rows["443"][svc_hdr.index("Encrypted")] == "Yes"
    assert svc_rows["443"][svc_hdr.index("Detection")] == "probe (10/10)"
    assert svc_rows["443"][svc_hdr.index("CPE")] == "cpe:/a:nginx:nginx:1.18"
    assert svc_rows["80"][svc_hdr.index("Encrypted")] == ""
    assert svc_rows["80"][svc_hdr.index("Detection")] == "table (3/10)"

    host_hdr = sheets["Hosts"][0]
    assert host_hdr == ["IP Address", "Hostname", "Open Ports", "Unconfirmed (masscan)"], host_hdr
    host_row = sheets["Hosts"][1]
    assert host_row[host_hdr.index("Open Ports")] == 2, host_row
    assert host_row[host_hdr.index("Unconfirmed (masscan)")] == "8080", host_row

    summary = {r[0]: r[1] for r in sheets["Summary"][1:]}
    assert summary["Total Open Ports"] == 2, summary
    assert summary["Unconfirmed Ports (masscan-only)"] == 1, summary
    assert summary["Scan Duration"] == "1h 2m 5s", summary


def test_omits_delta_without_masscan():
    if not _has_openpyxl():
        print("SKIP test_omits_delta_without_masscan (openpyxl absent)")
        return
    xml = _write("nmap_results.xml", _SAMPLE_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    # No masscan map -> no delta columns (fallback-scan shape).
    rpt._write_report(xlsx, xml, {}, _LOG, masscan_tcp=None, web_results=None)
    sheets = _load_sheets(xlsx)
    assert sheets["Hosts"][0] == ["IP Address", "Hostname", "Open Ports"], sheets["Hosts"][0]
    assert all(r[0] != "Unconfirmed Ports (masscan-only)" for r in sheets["Summary"]), sheets["Summary"]
    assert "Encrypted" in sheets["Services"][0]


# --- web enrichment ----------------------------------------------------------

def test_web_columns_per_vhost():
    if not _has_openpyxl():
        print("SKIP test_web_columns_per_vhost (openpyxl absent)")
        return
    xml = _write("nmap_results.xml", _WEB_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    ip_map = {"1.1.1.1": ["a.example.com", "b.example.com"]}
    web = {
        "https://a.example.com": {
            "status": 200, "title": "Home A", "technologies": "PHP, nginx",
            "final_url": "", "server": "nginx", "failed": "", "failed_reason": "",
        },
        "https://b.example.com": {
            "status": 302, "title": "", "technologies": "",
            "final_url": "https://b.example.com/login", "server": "",
            "failed": "", "failed_reason": "",
        },
        "https://a.example.com:8443": {
            "status": 200, "title": "Admin", "technologies": "",
            "final_url": "", "server": "", "failed": "", "failed_reason": "",
        },
        # b.example.com:8443 intentionally absent -> that row's web cells blank.
    }
    rpt._write_report(xlsx, xml, ip_map, _LOG, masscan_tcp=None,
                      web_results=web, fallback_ports=[80, 443, 8080, 8443])
    sheets = _load_sheets(xlsx)

    hdr = sheets["Services"][0]
    for col in rpt._WEB_HEADERS:
        assert col in hdr, (col, hdr)

    rows = sheets["Services"][1:]
    by_url = {r[hdr.index("URL")]: r for r in rows if r[hdr.index("URL")]}
    # 443 -> a,b ; 8443 -> a,b ; 22 (ssh) -> one non-web row with no URL.
    assert set(by_url) == {
        "https://a.example.com", "https://b.example.com",
        "https://a.example.com:8443", "https://b.example.com:8443",
    }, set(by_url)

    a = by_url["https://a.example.com"]
    assert a[hdr.index("Hostname")] == "a.example.com", a
    assert a[hdr.index("Status")] == 200
    assert a[hdr.index("Title")] == "Home A"
    assert a[hdr.index("Technologies")] == "PHP, nginx"
    assert a[hdr.index("Final URL")] == ""

    b = by_url["https://b.example.com"]
    assert b[hdr.index("Final URL")] == "https://b.example.com/login", b
    assert b[hdr.index("Status")] == 302

    # Probed vhost with no gowitness row -> present, web cells blank.
    b8443 = by_url["https://b.example.com:8443"]
    assert b8443[hdr.index("Status")] == "" and b8443[hdr.index("Title")] == "", b8443

    # Non-web port: single row, joined hostnames, blank web cells, no URL.
    ssh = [r for r in rows if r[hdr.index("Port")] == "22"]
    assert len(ssh) == 1, ssh
    assert ssh[0][hdr.index("Hostname")] == "a.example.com, b.example.com"
    assert ssh[0][hdr.index("URL")] == "" and ssh[0][hdr.index("Server")] == ""

    # Port counted once despite two vhost rows.
    host_hdr = sheets["Hosts"][0]
    assert sheets["Hosts"][1][host_hdr.index("Open Ports")] == 3


def test_bare_ip_web_row():
    if not _has_openpyxl():
        print("SKIP test_bare_ip_web_row (openpyxl absent)")
        return
    xml = _write("nmap_results.xml", _WEB_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    # No hostnames for the IP -> gowitness probed the bare IP; row keyed on it.
    web = {"https://1.1.1.1": {"status": 200, "title": "T", "technologies": "",
                               "final_url": "", "server": "", "failed": "",
                               "failed_reason": ""}}
    rpt._write_report(xlsx, xml, {}, _LOG, web_results=web,
                      fallback_ports=[443, 8443])
    sheets = _load_sheets(xlsx)
    hdr = sheets["Services"][0]
    row = [r for r in sheets["Services"][1:]
           if r[hdr.index("URL")] == "https://1.1.1.1"]
    assert len(row) == 1, row
    assert row[0][hdr.index("Hostname")] == "1.1.1.1"
    assert row[0][hdr.index("Status")] == 200


def test_blank_web_columns_when_db_absent():
    if not _has_openpyxl():
        print("SKIP test_blank_web_columns_when_db_absent (openpyxl absent)")
        return
    xml = _write("nmap_results.xml", _WEB_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    # Empty dict (s8 did not run): web columns present but blank.
    rpt._write_report(xlsx, xml, {"1.1.1.1": ["a.example.com"]}, _LOG,
                      web_results={}, fallback_ports=[443, 8443])
    sheets = _load_sheets(xlsx)
    hdr = sheets["Services"][0]
    assert "Status" in hdr and "Technologies" in hdr
    for r in sheets["Services"][1:]:
        assert r[hdr.index("Status")] == "" and r[hdr.index("Technologies")] == ""


def test_udp_services_sheet():
    if not _has_openpyxl():
        print("SKIP test_udp_services_sheet (openpyxl absent)")
        return
    tcp = _write("nmap_results.xml", _WEB_NMAP_XML)
    udp = str(Path(tcp).parent / "nmap_udp_results.xml")
    Path(udp).write_text(_UDP_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    rpt._write_report(xlsx, tcp, {}, _LOG, web_results={}, fallback_ports=[443, 8443],
                      udp_xml=udp, masscan_udp={"1.1.1.1": [53]})
    sheets = _load_sheets(xlsx)
    assert "Services" in sheets and "UDP Services" in sheets, list(sheets)
    # UDP sheet is the plain inventory -- no web columns.
    assert "Status" not in sheets["UDP Services"][0], sheets["UDP Services"][0]
    udp_rows = {r[2]: r for r in sheets["UDP Services"][1:]}
    assert "53" in udp_rows, udp_rows


# --- _load_web_results (SQLite) ----------------------------------------------

def _make_db(rows, techs=None, headers=None, tech_table=True):
    """rows: list of (id, url, final_url, response_code, title, failed, failed_reason)."""
    path = _tmp("gowitness.sqlite3")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE results (id INTEGER PRIMARY KEY, url TEXT, final_url TEXT, "
                 "response_code INTEGER, title TEXT, failed INTEGER, failed_reason TEXT)")
    if tech_table:
        conn.execute("CREATE TABLE technologies (id INTEGER PRIMARY KEY, result_id INTEGER, value TEXT)")
    conn.execute("CREATE TABLE headers (id INTEGER PRIMARY KEY, result_id INTEGER, key TEXT, value TEXT)")
    conn.executemany("INSERT INTO results VALUES (?,?,?,?,?,?,?)", rows)
    if techs and tech_table:
        conn.executemany("INSERT INTO technologies (result_id, value) VALUES (?,?)", techs)
    if headers:
        conn.executemany("INSERT INTO headers (result_id, key, value) VALUES (?,?,?)", headers)
    conn.commit()
    conn.close()
    return path


def test_load_web_results_dedup_and_children():
    db = _make_db(
        rows=[
            (1, "https://x", "", 200, "old", 0, ""),
            (2, "https://x", "", 200, "new", 0, ""),       # same url, newer id wins
            (3, "https://y", "https://y/login", 302, "", 0, ""),  # redirect
            (4, "https://z", "", 0, "", 1, "timeout"),     # failed probe
        ],
        techs=[(2, "Apache"), (2, "PHP")],
        headers=[(2, "Server", "nginx/1.18"), (2, "Content-Type", "text/html")],
    )
    res = rpt._load_web_results(db, _LOG)
    assert set(res) == {"https://x", "https://y", "https://z"}, set(res)

    x = res["https://x"]
    assert x["title"] == "new", x               # dedup kept MAX(id)
    assert x["technologies"] == "Apache, PHP", x  # sorted + joined
    assert x["server"] == "nginx/1.18", x
    assert x["final_url"] == "" and x["status"] == 200

    assert res["https://y"]["final_url"] == "https://y/login"
    assert res["https://y"]["status"] == 302

    z = res["https://z"]
    assert z["failed"] == "Yes" and z["failed_reason"] == "timeout", z
    assert z["status"] == ""  # response_code 0 -> blank


def test_load_web_results_no_technologies_table():
    db = _make_db(rows=[(1, "https://x", "", 200, "T", 0, "")], tech_table=False)
    res = rpt._load_web_results(db, _LOG)
    assert res["https://x"]["technologies"] == ""
    assert res["https://x"]["title"] == "T"


def test_load_web_results_empty_and_missing():
    empty = _make_db(rows=[])
    assert rpt._load_web_results(empty, _LOG) == {}
    missing = _tmp("nope.sqlite3")
    assert rpt._load_web_results(missing, _LOG) == {}  # read-only open fails -> {}


# --- stage 9 extras: DNS Checks + Dorks sheets -------------------------------

_SAMPLE_DNS_CHECKS = [
    {
        "domain": "good.example.com",
        "spf": {"has_spf": True, "spf_record": "v=spf1 -all", "issues": []},
        "dmarc": {"has_dmarc": True, "dmarc_record": "v=DMARC1; p=reject", "issues": []},
        "dkim": {"has_dkim": True, "selectors_found": ["google", "selector1"], "issues": []},
        "total_issues": 0,
        "all_issues": [],
    },
    {
        "domain": "bad.example.com",
        "spf": {"has_spf": False, "spf_record": None, "issues": ["No SPF record found"]},
        "dmarc": {"has_dmarc": False, "dmarc_record": None, "issues": ["No DMARC record found"]},
        "dkim": {"has_dkim": False, "selectors_found": [], "issues": ["No DKIM records found"]},
        "total_issues": 3,
        "all_issues": ["No SPF record found", "No DMARC record found", "No DKIM records found"],
    },
]


def test_dns_checks_sheet():
    if not _has_openpyxl():
        print("SKIP test_dns_checks_sheet (openpyxl absent)")
        return
    xml = _write("nmap_results.xml", _SAMPLE_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    rpt._write_report(xlsx, xml, {}, _LOG, masscan_tcp=None, web_results=None,
                      dns_checks=_SAMPLE_DNS_CHECKS)
    sheets = _load_sheets(xlsx)
    assert "DNS Checks" in sheets, list(sheets)
    hdr = sheets["DNS Checks"][0]
    assert hdr == rpt._DNS_HEADERS, hdr
    rows = {r[hdr.index("Domain")]: r for r in sheets["DNS Checks"][1:]}
    assert set(rows) == {"good.example.com", "bad.example.com"}, set(rows)

    good = rows["good.example.com"]
    assert good[hdr.index("SPF")] == "Yes" and good[hdr.index("DMARC")] == "Yes"
    assert good[hdr.index("DKIM")] == "Yes"
    assert good[hdr.index("Issues")] == 0
    assert good[hdr.index("DKIM Selectors Found")] == "google, selector1"
    assert good[hdr.index("DMARC Record")] == "v=DMARC1; p=reject"

    bad = rows["bad.example.com"]
    assert bad[hdr.index("SPF")] == "No" and bad[hdr.index("Issues")] == 3, bad
    assert "No SPF record found" in bad[hdr.index("Findings")], bad
    assert bad[hdr.index("SPF Record")] == "", bad  # None -> blank


def test_dorks_sheet():
    if not _has_openpyxl():
        print("SKIP test_dorks_sheet (openpyxl absent)")
        return
    xml = _write("nmap_results.xml", _SAMPLE_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    dorks = ["site:example.com filetype:pdf", 'site:example.com inurl:admin OR inurl:login']
    rpt._write_report(xlsx, xml, {}, _LOG, masscan_tcp=None, web_results=None,
                      dorks=dorks)
    sheets = _load_sheets(xlsx)
    assert "Dorks" in sheets, list(sheets)
    assert sheets["Dorks"][0] == ["Google Dork Query"], sheets["Dorks"][0]
    vals = [r[0] for r in sheets["Dorks"][1:]]
    assert vals == dorks, vals


def test_extras_sheets_omitted_when_empty():
    if not _has_openpyxl():
        print("SKIP test_extras_sheets_omitted_when_empty (openpyxl absent)")
        return
    xml = _write("nmap_results.xml", _SAMPLE_NMAP_XML)
    xlsx = _tmp("report.xlsx")
    # Default (no s9 data) -> neither extras sheet is created.
    rpt._write_report(xlsx, xml, {}, _LOG, masscan_tcp=None, web_results=None)
    sheets = _load_sheets(xlsx)
    assert "DNS Checks" not in sheets and "Dorks" not in sheets, list(sheets)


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
