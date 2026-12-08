#!/usr/bin/env python3
"""
Stage 10: Report
Builds the single unified Excel report (runs/<date>/report.xlsx) from stage 7's
nmap XML + masscan JSON and stage 8's gowitness SQLite. Runs after all scan
stages so the port inventory and the web analysis land in one workbook: the
Services sheet carries each web service's HTTP status / title / technologies
(etc.) next to the port row, one row per probed URL (vhost).

Stage 7 no longer writes a workbook of its own -- it emits the nmap XML and the
masscan open-port JSONs this stage consumes. To refresh the report after
re-running an upstream stage, re-run with `--only s10_report`.
"""
import argparse
import sqlite3
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib.config import load_config, get_run_dir, get_stage_dir
from lib.logging_setup import setup_logging
from lib.utils import load_json, clean_stage_dir, read_lines
# Web-service detection and URL construction are shared with stage 8 so the
# URLs this stage rebuilds (the join keys into the gowitness db) match exactly
# the URLs stage 8 probed. Keep that logic in s8 and import it here.
from stages.s8_web_analysis import _is_web_service, _is_ssl, _build_url

# Default fallback port list, mirrored from stage 8's config default, used when
# nmap could not fingerprint a service (so the report agrees with what s8 probed).
_DEFAULT_FALLBACK_PORTS = [80, 443, 8080, 8443, 8000, 8888, 9443]

# Web columns appended to the Services sheet when web results are in play.
_WEB_HEADERS = ["URL", "Status", "Title", "Technologies", "Final URL",
                "Server", "Failed", "Failed Reason"]
_BLANK_WEB = [""] * len(_WEB_HEADERS)

# Stage 9 (extras) sheets: DNS email-auth posture and Google dork queries.
_DNS_HEADERS = ["Domain", "SPF", "DMARC", "DKIM", "Issues", "Findings",
                "SPF Record", "DMARC Record", "DKIM Selectors Found"]


def _load_web_results(db_path, logger) -> dict:
    """Read gowitness's SQLite into {url: {status, title, technologies, ...}}.

    Opened read-only. Degrades gracefully: a missing db, missing tables, or an
    unexpected schema yields {} or blank fields rather than raising -- the report
    is still built, just without (some) web columns populated. Keyed on the
    requested `results.url`, which is the exact string stage 8 passed to
    gowitness, so the report joins on it directly.
    """
    results: dict[str, dict] = {}
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.Error as e:
        logger.warning(f"Could not open gowitness db {db_path}: {e}")
        return {}

    try:
        conn.row_factory = sqlite3.Row
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "results" not in tables:
            logger.warning("gowitness db has no 'results' table; no web data")
            return {}

        # Group detected technologies per result (one-to-many child table).
        tech_by_id: dict[int, list[str]] = {}
        if "technologies" in tables:
            try:
                for r in conn.execute("SELECT result_id, value FROM technologies"):
                    if r["value"]:
                        tech_by_id.setdefault(r["result_id"], []).append(r["value"])
            except sqlite3.Error as e:
                logger.warning(f"Could not read technologies table: {e}")

        # Keep the Server response header per result (case-insensitive key).
        server_by_id: dict[int, str] = {}
        if "headers" in tables:
            try:
                for r in conn.execute("SELECT result_id, key, value FROM headers"):
                    if (r["key"] or "").lower() == "server" and r["value"]:
                        server_by_id.setdefault(r["result_id"], r["value"])
            except sqlite3.Error as e:
                logger.warning(f"Could not read headers table: {e}")

        # Select defensively: the result columns we want may vary by gowitness
        # build, so substitute NULL for any that are absent.
        cols = {r[1] for r in conn.execute("PRAGMA table_info(results)")}

        def c(name):
            return name if name in cols else "NULL"

        # gowitness appends a row per probe (no upsert); keep the latest per URL.
        sel = (
            f"SELECT id, url, {c('final_url')} AS final_url, "
            f"{c('response_code')} AS response_code, {c('title')} AS title, "
            f"{c('failed')} AS failed, {c('failed_reason')} AS failed_reason "
            "FROM results WHERE id IN (SELECT MAX(id) FROM results GROUP BY url)"
        )
        for r in conn.execute(sel):
            url = r["url"]
            if not url:
                continue
            rid = r["id"]
            code = r["response_code"] or 0
            final_url = r["final_url"] or ""
            results[url] = {
                "status": code if code else "",
                "title": r["title"] or "",
                "technologies": ", ".join(sorted(tech_by_id.get(rid, []))),
                # Only surface the final URL when a redirect actually changed it.
                "final_url": final_url if final_url and final_url != url else "",
                "server": server_by_id.get(rid, ""),
                "failed": "Yes" if r["failed"] else "",
                "failed_reason": r["failed_reason"] or "",
            }
    except sqlite3.Error as e:
        logger.warning(f"Error reading gowitness db: {e}")
    finally:
        conn.close()

    return results


def _parse_service(service_elem):
    """Pull the service fields the Services sheet shows out of an nmap <service>."""
    service_name = product = version = extra = encrypted = detection = cpe_str = ""
    if service_elem is not None:
        service_name = service_elem.get("name", "")
        product = service_elem.get("product", "")
        version = service_elem.get("version", "")
        extra = service_elem.get("extrainfo", "")
        # nmap marks TLS/opportunistic-TLS services with tunnel="ssl".
        if service_elem.get("tunnel", "") == "ssl":
            encrypted = "Yes"
        # method="probe" = actively fingerprinted; "table" = guessed from the
        # port number. conf is nmap's 0-10 confidence.
        method = service_elem.get("method", "")
        conf = service_elem.get("conf", "")
        if method:
            detection = f"{method} ({conf}/10)" if conf else method
        # CPE platform strings -- the join key to CVE data.
        cpe_str = "; ".join(c.text for c in service_elem.findall("cpe") if c.text)
    version_str = " ".join(filter(None, [product, version])).strip()
    return service_name, version_str, encrypted, detection, cpe_str, extra


def _add_protocol_sheets(wb, xml_path, ip_hostname_map, logger, *,
                         masscan_ports=None, web_results=None, fallback_ports=None,
                         hosts_title=None, services_title="Services",
                         summary_title=None):
    """Append this protocol's sheets to `wb` from a merged nmap XML.

    hosts_title / summary_title are optional (UDP gets only a Services sheet).
    When web_results is not None the Services sheet gains the web columns and web
    ports expand to one row per probed URL (vhost); otherwise it is the plain
    port inventory (one row per IP+port). masscan_ports (when provided) drives
    the masscan-vs-nmap "Unconfirmed" delta.
    """
    tree = ET.parse(xml_path)
    root = tree.getroot()

    show_unconfirmed = masscan_ports is not None
    masscan_ports = masscan_ports or {}
    web_enabled = web_results is not None
    web_results = web_results or {}
    fallback_ports = fallback_ports or []

    ws_hosts = None
    if hosts_title:
        ws_hosts = wb.create_sheet(hosts_title)
        host_headers = ["IP Address", "Hostname", "Open Ports"]
        if show_unconfirmed:
            host_headers.append("Unconfirmed (masscan)")
        ws_hosts.append(host_headers)

    ws_services = wb.create_sheet(services_title)
    svc_headers = ["IP Address", "Hostname", "Port", "Protocol", "Service", "Version",
                   "Encrypted", "Detection", "CPE", "Extra Info"]
    if web_enabled:
        svc_headers += _WEB_HEADERS
    ws_services.append(svc_headers)

    hosts_up = 0
    total_ports = 0
    total_unconfirmed = 0

    for host in root.findall(".//host"):
        addr_elem = host.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = host.find("address")
        ip = addr_elem.get("addr", "N/A") if addr_elem is not None else "N/A"

        # The full set of names for this IP (copy -- never mutate the map), plus
        # nmap's own detected name. This mirrors stage 8's target derivation so
        # the per-vhost URLs match what gowitness probed.
        names = list(ip_hostname_map.get(ip, []))
        hostname_elem = host.find(".//hostname")
        nmap_hostname = hostname_elem.get("name", "") if hostname_elem is not None else ""
        if nmap_hostname and nmap_hostname not in names:
            names.append(nmap_hostname)
        joined = ", ".join(names) if names else nmap_hostname

        status_elem = host.find("status")
        state = status_elem.get("state", "unknown") if status_elem is not None else "unknown"
        if state == "up":
            hosts_up += 1

        open_ports = []
        confirmed_portids = set()
        for port in host.findall(".//port"):
            port_state_elem = port.find("state")
            port_state = port_state_elem.get("state", "") if port_state_elem is not None else ""
            if "open" not in port_state:
                continue

            portid = port.get("portid", "")
            protocol = port.get("protocol", "")
            service_elem = port.find("service")
            service_name, version_str, encrypted, detection, cpe_str, extra = \
                _parse_service(service_elem)

            base = [ip, portid, protocol, service_name, version_str,
                    encrypted, detection, cpe_str, extra]
            portid_int = int(portid) if portid.isdigit() else 0

            if web_enabled and _is_web_service(service_elem, portid_int, fallback_ports):
                # One row per vhost, each carrying that URL's web data.
                scheme = "https" if _is_ssl(service_elem, portid_int) else "http"
                for host_t in (names or [ip]):
                    url = _build_url(scheme, host_t, portid_int)
                    info = web_results.get(url, {})
                    ws_services.append(
                        [ip, host_t] + base[1:] + [
                            url, info.get("status", ""), info.get("title", ""),
                            info.get("technologies", ""), info.get("final_url", ""),
                            info.get("server", ""), info.get("failed", ""),
                            info.get("failed_reason", ""),
                        ]
                    )
            else:
                row = [ip, joined] + base[1:]
                if web_enabled:
                    row += _BLANK_WEB
                ws_services.append(row)

            # Count the open port once regardless of how many vhost rows it made.
            open_ports.append(f"{portid}/{protocol}")
            if portid.isdigit():
                confirmed_portids.add(int(portid))
            total_ports += 1

        if ws_hosts is not None:
            host_row = [ip, joined, len(open_ports)]
            if show_unconfirmed:
                # Ports masscan reported open that nmap could not confirm -- a
                # rate-limiting / tarpit / flaky-host signal, not a service.
                unconfirmed = sorted(set(masscan_ports.get(ip, [])) - confirmed_portids)
                total_unconfirmed += len(unconfirmed)
                host_row.append(", ".join(str(p) for p in unconfirmed))
            ws_hosts.append(host_row)

    if summary_title:
        ws_summary = wb.create_sheet(summary_title)
        scan_info = root.find(".//runstats/finished")
        scan_time = scan_info.get("timestr", "N/A") if scan_info is not None else "N/A"
        elapsed = scan_info.get("elapsed", "N/A") if scan_info is not None else "N/A"
        try:
            total_seconds = int(round(float(elapsed)))
            hours, remainder = divmod(total_seconds, 3600)
            minutes, seconds = divmod(remainder, 60)
            parts = []
            if hours:
                parts.append(f"{hours}h")
            if minutes:
                parts.append(f"{minutes}m")
            parts.append(f"{seconds}s")
            scan_duration = " ".join(parts)
        except (ValueError, TypeError):
            scan_duration = elapsed

        summary_data = [
            ["Metric", "Value"],
            ["Total Hosts Scanned", len(root.findall(".//host"))],
            ["Hosts Up", hosts_up],
            ["Total Open Ports", total_ports],
        ]
        if show_unconfirmed:
            summary_data.append(["Unconfirmed Ports (masscan-only)", total_unconfirmed])
        summary_data += [
            ["Scan Date", scan_time],
            ["Scan Duration", scan_duration],
        ]
        for row in summary_data:
            ws_summary.append(row)

    logger.info(f"  {services_title}: {total_ports} open ports, {hosts_up} host(s) up")
    return total_ports


def _add_dns_checks_sheet(wb, dns_checks, logger):
    """Append stage 9's SPF/DMARC/DKIM posture as a 'DNS Checks' sheet.

    `dns_checks` is the list parsed from s9's dns_security.json. Each entry nests
    spf/dmarc/dkim sub-dicts (see stages/s9_extras.py::_check_dns_security). Degrades
    to blank cells for any missing field rather than raising.
    """
    ws = wb.create_sheet("DNS Checks")
    ws.append(_DNS_HEADERS)

    with_issues = 0
    for entry in dns_checks:
        if not isinstance(entry, dict):
            continue
        spf = entry.get("spf") or {}
        dmarc = entry.get("dmarc") or {}
        dkim = entry.get("dkim") or {}
        total = entry.get("total_issues", 0) or 0
        if total:
            with_issues += 1
        ws.append([
            entry.get("domain", ""),
            "Yes" if spf.get("has_spf") else "No",
            "Yes" if dmarc.get("has_dmarc") else "No",
            "Yes" if dkim.get("has_dkim") else "No",
            total,
            "; ".join(entry.get("all_issues") or []),
            spf.get("spf_record") or "",
            dmarc.get("dmarc_record") or "",
            ", ".join(dkim.get("selectors_found") or []),
        ])

    logger.info(f"  DNS Checks: {max(ws.max_row - 1, 0)} domain(s), "
                f"{with_issues} with findings")


def _add_dorks_sheet(wb, dorks, logger):
    """Append stage 9's generated Google dork queries as a 'Dorks' sheet."""
    ws = wb.create_sheet("Dorks")
    ws.append(["Google Dork Query"])
    for query in dorks:
        if query:
            ws.append([query])
    logger.info(f"  Dorks: {max(ws.max_row - 1, 0)} query(ies)")


def _write_report(xlsx_path, tcp_xml, ip_hostname_map, logger, *,
                  masscan_tcp=None, web_results=None, fallback_ports=None,
                  udp_xml=None, masscan_udp=None, dns_checks=None, dorks=None):
    """Build the unified workbook: TCP Hosts/Services/Summary (+ web), then a
    UDP Services sheet when a UDP scan ran, then stage 9's 'DNS Checks' and
    'Dorks' sheets when present. web_results None omits web columns."""
    from openpyxl import Workbook
    from openpyxl.styles import Font
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    default = wb.active  # the auto-created blank "Sheet"; removed after we add ours

    if tcp_xml and Path(tcp_xml).exists():
        _add_protocol_sheets(
            wb, tcp_xml, ip_hostname_map, logger,
            masscan_ports=masscan_tcp, web_results=web_results,
            fallback_ports=fallback_ports,
            hosts_title="Hosts", services_title="Services", summary_title="Summary",
        )

    if udp_xml and Path(udp_xml).exists():
        # UDP has no web analysis (gowitness probes TCP web ports); plain inventory.
        _add_protocol_sheets(
            wb, udp_xml, ip_hostname_map, logger,
            masscan_ports=masscan_udp, web_results=None, fallback_ports=None,
            hosts_title=None, services_title="UDP Services", summary_title=None,
        )

    # Stage 9 extras: fold the DNS email-auth posture and dork queries into the
    # same workbook so the report is the single deliverable. Each is added only
    # when s9 produced it (empty/absent -> no sheet).
    if dns_checks:
        _add_dns_checks_sheet(wb, dns_checks, logger)
    if dorks:
        _add_dorks_sheet(wb, dorks, logger)

    if len(wb.worksheets) > 1:
        wb.remove(default)

    bold = Font(bold=True)
    for ws in wb.worksheets:
        for cell in ws[1]:
            cell.font = bold
        ws.freeze_panes = "A2"
        for col_idx in range(1, ws.max_column + 1):
            max_len = 0
            for row in ws.iter_rows(min_col=col_idx, max_col=col_idx):
                for cell in row:
                    if cell.value:
                        max_len = max(max_len, len(str(cell.value)))
            ws.column_dimensions[get_column_letter(col_idx)].width = min(max_len + 2, 50)

    wb.save(xlsx_path)
    logger.info(f"Report saved: {xlsx_path}")


def run(run_dir: Path, config: dict) -> bool:
    logger = setup_logging(run_dir, "s10_report")
    stage_dir = get_stage_dir(run_dir, "s10_report")
    clean_stage_dir(stage_dir, logger=logger)

    s7_dir = run_dir / "s7_portscan"
    tcp_xml = s7_dir / "nmap_results.xml"
    udp_xml = s7_dir / "nmap_udp_results.xml"
    if not tcp_xml.exists() and not udp_xml.exists():
        logger.warning("No nmap results found (run stage 7 first); nothing to report")
        return True

    try:
        import openpyxl  # noqa: F401
    except ImportError:
        logger.error("openpyxl not installed; cannot build report (pip install openpyxl)")
        return False

    def _load_if(path):
        return load_json(path) if path.exists() else None

    ip_hostname_map = _load_if(s7_dir / "ip_hostname_map.json") or {}
    masscan_tcp = _load_if(s7_dir / "masscan_tcp_open_ports.json")
    masscan_udp = _load_if(s7_dir / "masscan_udp_open_ports.json")

    web_cfg = config.get("web_analysis", {})
    fallback_ports = web_cfg.get("http_fallback_ports", _DEFAULT_FALLBACK_PORTS)

    # web_results is {} (not None) when s8 did not run, so the Services sheet
    # still carries the web columns -- just blank -- keeping one report shape.
    db_file = run_dir / "s8_web" / "gowitness.sqlite3"
    if db_file.exists():
        web_results = _load_web_results(db_file, logger)
        logger.info(f"Loaded {len(web_results)} web result(s) from gowitness db")
    else:
        web_results = {}
        logger.info("No gowitness db found; web columns will be blank")

    # Stage 9 extras (optional): DNS email-auth posture + generated dork queries.
    s9_dir = run_dir / "s9_extras"
    dns_checks = _load_if(s9_dir / "dns_security.json") or []
    dorks_file = s9_dir / "dorks.txt"
    dorks = read_lines(dorks_file) if dorks_file.exists() else []
    if dns_checks or dorks:
        logger.info(f"Loaded stage 9 extras: {len(dns_checks)} DNS check(s), "
                    f"{len(dorks)} dork(s)")
    else:
        logger.info("No stage 9 extras found; DNS Checks / Dorks sheets omitted")

    report_path = run_dir / "report.xlsx"
    _write_report(
        str(report_path), str(tcp_xml) if tcp_xml.exists() else None,
        ip_hostname_map, logger,
        masscan_tcp=masscan_tcp, web_results=web_results, fallback_ports=fallback_ports,
        udp_xml=str(udp_xml) if udp_xml.exists() else None, masscan_udp=masscan_udp,
        dns_checks=dns_checks, dorks=dorks,
    )
    return True


def main():
    parser = argparse.ArgumentParser(description="Stage 10: Report")
    parser.add_argument("--config", default=None)
    parser.add_argument("--run-dir", default=None)
    parser.add_argument("--date", default=None)
    args = parser.parse_args()

    config = load_config(args.config)
    run_dir = Path(args.run_dir) if args.run_dir else get_run_dir(config, args.date)
    success = run(run_dir, config)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
