#!/usr/bin/env python3
"""
Stage 7: Port Scanning
masscan for alive host discovery, nmap for service fingerprinting,
XML-to-Excel conversion.
"""
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib.config import load_config, get_run_dir, get_stage_dir
from lib.logging_setup import setup_logging
from lib.utils import (
    read_lines,
    write_lines,
    run_command,
    deduplicate_domains,
    filter_excluded,
    save_json,
    has_underscore_label,
    clean_stage_dir,
    PRESERVED_ON_AUTOCLEAN,
)


def _resolve_one(host: str) -> tuple[str, list[str]]:
    """Resolve a single hostname to its IPv4 address(es). Returns (host, ips).

    dig is bounded with +time=2 +tries=1 so one unresponsive resolver can't
    stall for ~15s (its default 5s x 3 tries); the 5s subprocess timeout is a
    backstop, and run_command turns any timeout into an empty result rather
    than an exception.
    """
    result = run_command(
        ["dig", "+short", "+time=2", "+tries=1", "A", host],
        timeout=5,
    )
    ips: list[str] = []
    if result.returncode == 0:
        for line in result.stdout.strip().split("\n"):
            ip = line.strip()
            if ip and not ip.endswith(".") and "." in ip:
                ips.append(ip)
    return host, ips


def _resolve_to_ips(
    hostnames: list[str], logger, max_workers: int = 100
) -> tuple[dict[str, list[str]], list[str]]:
    """Resolve hostnames to IPv4 addresses concurrently.

    Returns (ip_to_hostnames, unresolved): the map preserves every hostname
    that resolved, grouped by IP; unresolved lists names that returned no
    usable A record (NXDOMAIN, CNAME-only chains with no address, etc.).

    Resolution is parallelized across a thread pool -- each lookup is an
    I/O-blocked dig subprocess, so threads scale well and 18k names drop from
    hours (serial) to minutes. Input is already deduplicated upstream, so
    hostnames are appended without a per-IP membership scan (which would go
    quadratic when a wildcard record maps thousands of names to one IP).
    """
    ip_to_hostnames: dict[str, list[str]] = {}
    unresolved: list[str] = []
    workers = max(1, min(max_workers, len(hostnames))) if hostnames else 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for host, ips in pool.map(_resolve_one, hostnames):
            if ips:
                for ip in ips:
                    ip_to_hostnames.setdefault(ip, []).append(host)
            else:
                unresolved.append(host)
    return ip_to_hostnames, unresolved


def _resolution_gate(
    all_hostnames: list[str],
    stage_dir: Path,
    logger,
    exclusion_patterns: "list[str] | None" = None,
) -> dict[str, list[str]]:
    """Phase 0 of stage 7: turn a candidate hostname list into scan targets.

    Three passes, each recorded rather than silently dropped:
      1. Drop hostnames matching the curated exclusion patterns (third-party
         CDN / DNS-edge / name-server infra -- the same cleanup.excluded_domain_
         patterns list s3-s5 use). Applied here too because s6 subdomains flow
         straight into the scan without passing through the s5 cleanup filter,
         so NS records (e.g. *.ns.cloudflare.com) would otherwise reach the
         report ungated.
      2. Filter out underscore/service labels (_dmarc, _acme-challenge,
         _sip._tcp, and the _wildcard CT-log artifact) -- none are hosts.
      3. Resolve the remainder to IPv4; names with no A record are set aside.

    Returns ip_to_hostnames for the names that resolved. The full audit (what
    was filtered, what failed to resolve) is written to resolution_gate.json.
    """
    exclusion_patterns = exclusion_patterns or []
    if exclusion_patterns:
        candidates, excluded = filter_excluded(all_hostnames, exclusion_patterns)
        if excluded:
            logger.info(
                f"Resolution gate: filtered {len(excluded)} hostnames matching "
                f"exclusion patterns (CDN / DNS-edge / name-server infra)"
            )
    else:
        candidates, excluded = list(all_hostnames), []

    scannable: list[str] = []
    service_labels: list[str] = []
    for host in candidates:
        (service_labels if has_underscore_label(host) else scannable).append(host)

    if service_labels:
        logger.info(
            f"Resolution gate: filtered {len(service_labels)} underscore/service "
            f"labels (e.g. _dmarc, _acme-challenge, _wildcard) -- not hosts"
        )

    logger.info(f"Resolution gate: resolving {len(scannable)} candidate hostnames...")
    ip_to_hostnames, unresolved = _resolve_to_ips(scannable, logger)
    logger.info(
        f"Resolution gate: {len(ip_to_hostnames)} unique IPs resolved; "
        f"{len(unresolved)} names did not resolve"
    )

    save_json(stage_dir / "resolution_gate.json", {
        "input_hostnames": len(all_hostnames),
        "filtered_excluded_patterns": sorted(excluded),
        "filtered_service_labels": sorted(service_labels),
        "resolved_ip_count": len(ip_to_hostnames),
        "unresolved_hostnames": sorted(unresolved),
    })
    return ip_to_hostnames


def _reuse_resolution(stage_dir: Path, scan_config: dict, logger) -> "dict[str, list[str]] | None":
    """Return a prior run's resolution-gate map (ip -> hostnames), or None.

    ip_hostname_map.json is written only after the gate has resolved every
    candidate -- resolution is a single blocking pass, so the file never exists
    half-written -- making its presence a reliable "gate completed" signal.
    Governed by the same port_scan.reuse_masscan switch as the sweep: the map
    and the masscan results are a matched pair (the sweep targeted exactly these
    IPs), so a resumed run must reuse both or neither.
    """
    if not scan_config.get("reuse_masscan", True):
        return None
    map_file = stage_dir / "ip_hostname_map.json"
    if not map_file.exists():
        return None
    try:
        with open(map_file) as f:
            cached = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    if not cached:
        return None
    logger.info(
        f"Reusing resolution-gate results for {len(cached)} IPs from a prior run "
        f"(ip_hostname_map.json) -- skipping DNS re-resolution"
    )
    return cached


# Curated high-signal UDP ports: the ports masscan ships payloads for and that
# reveal real external services. Used when port_scan.udp_ports is unset. UDP is
# never swept as a range -- see _masscan_udp_port_args.
DEFAULT_UDP_PORTS = [
    53, 67, 69, 111, 123, 137, 138, 161, 500, 514,
    520, 623, 1434, 1900, 4500, 5060, 5353, 11211,
]


def _masscan_port_args(config: dict) -> tuple[list[str], str]:
    """masscan's port-selection args + a short label, per scan_mode.

    full      -> every TCP port (-p1-65535): nothing on a high port is missed.
    top-ports -> the top N ports only (fast).
    """
    scan_config = config.get("port_scan", {})
    if scan_config.get("scan_mode", "full") == "top-ports":
        top = scan_config.get("masscan_top_ports", 1000)
        return [f"--top-ports={top}"], f"top-{top}"
    return ["-p", "1-65535"], "all-65535"


def _udp_ports(config: dict) -> list[int]:
    """The curated UDP port list from config (port_scan.udp_ports), or the
    default. An explicit list by design -- UDP is never swept as a range."""
    ports = config.get("port_scan", {}).get("udp_ports") or DEFAULT_UDP_PORTS
    return [int(p) for p in ports]


def _masscan_udp_port_args(config: dict) -> tuple[list[str], str]:
    """masscan's UDP port-selection args + a short label. Always the curated
    list (U:53,U:123,...), never a range: a full UDP sweep is slow, ICMP-rate-
    limited, and mostly open|filtered noise."""
    ports = _udp_ports(config)
    spec = ",".join(f"U:{p}" for p in ports)
    return ["-p", spec], f"udp-{len(ports)}"


def _parse_masscan(output_file: str, logger, proto: str = "tcp") -> dict[str, list[int]]:
    """Parse masscan -oJ into {ip: [open ports]} (sorted) for the given proto.

    Only ports whose masscan record matches `proto` ("tcp"/"udp") are kept, so a
    mixed-proto output file (should one ever occur) parses cleanly per protocol
    and the TCP and UDP sweeps never cross-contaminate. {} on any error.
    """
    ip_ports: dict[str, set[int]] = {}
    try:
        with open(output_file) as f:
            content = f.read().strip()
    except FileNotFoundError:
        return {}
    # Normalise masscan -oJ, tolerating a file an interrupted scan left without
    # its closing bracket (and the trailing "," between records).
    content = content.rstrip().rstrip(",").rstrip()
    if not content:
        return {}
    if not content.startswith("["):
        content = "[" + content
    if not content.endswith("]"):
        content = content + "]"
    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        logger.warning(f"Error parsing masscan output: {e}")
        return {}
    for entry in data:
        ip = entry.get("ip", "")
        if not ip:
            continue
        for p in entry.get("ports", []):
            if p.get("status") == "open" and p.get("proto") == proto:
                try:
                    ip_ports.setdefault(ip, set()).add(int(p["port"]))
                except (KeyError, ValueError):
                    continue
    return {ip: sorted(ports) for ip, ports in ip_ports.items()}


def _masscan_done_marker(output_file: str) -> Path:
    """Sibling marker file signalling a masscan sweep ran to completion."""
    return Path(output_file).with_suffix(".done")


def _mark_masscan_done(output_file: str) -> None:
    """Touch the .done marker -- called only once a sweep has finished, so the
    marker's presence (not merely the output file's) proves the scan completed
    rather than being killed mid-run with a partial file on disk."""
    try:
        _masscan_done_marker(output_file).write_text("")
    except OSError:
        pass


def _reuse_masscan(output_file: str, scan_config: dict, logger, proto: str = "tcp") -> "dict[str, list[int]] | None":
    """Return cached masscan results when a prior sweep completed, else None.

    Lets a re-run that failed in a later phase (e.g. the nmap service scan) skip
    straight past the multi-hour masscan. Reuse requires port_scan.reuse_masscan
    (default true), the raw output file, and its .done marker -- a scan killed
    mid-sweep leaves the file but no marker, so it is re-run rather than reused
    with missing hosts. An empty-but-complete result isn't taken via this fast
    path (there would be nothing to service-scan anyway), so it falls through to
    a fresh scan.
    """
    if not scan_config.get("reuse_masscan", True):
        return None
    out = Path(output_file)
    if not (out.exists() and _masscan_done_marker(output_file).exists()):
        return None
    cached = _parse_masscan(output_file, logger, proto=proto)
    if not cached:
        return None
    total = sum(len(v) for v in cached.values())
    logger.info(
        f"Reusing existing masscan results ({len(cached)} hosts, {total} open "
        f"ports) from a completed sweep in {out.name} -- delete it (or set "
        f"port_scan.reuse_masscan=false) to force a fresh scan"
    )
    return cached


def _run_masscan(targets_file: str, output_file: str, config: dict, logger, protocol: str = "tcp") -> "dict[str, list[int]] | None":
    """Run masscan for `protocol` ("tcp"/"udp"); return {ip: [open ports]}.

    masscan's own open-port results ARE the host discovery -- a host appears iff
    it has an open port, so there is no separate liveness step to miss a
    high-port-only host. Returns {} when the scan ran but found nothing, and
    None only when masscan is unavailable or failed with no salvageable output
    (so the caller can fall back to a direct nmap scan). Partial output from an
    interrupted multi-day scan is kept rather than discarded. A completed sweep
    from an earlier run is reused when present (see _reuse_masscan), so a re-run
    that failed later (e.g. in the nmap phase) skips the long scan.

    The TCP and UDP sweeps are separate invocations with separate output files,
    .done markers, rates, and timeouts, so each reuses/re-runs independently.
    """
    scan_config = config.get("port_scan", {})
    is_udp = protocol == "udp"
    retries = scan_config.get("masscan_retries", 1)
    # Optional fixed source port (TCP only). When set, pair it with a firewall
    # rule that drops inbound traffic to this port so the kernel never sees
    # masscan's SYN-ACKs and never answers them with a RST (masscan captures them
    # via pcap regardless). Leave unset to let masscan pick its own port.
    source_port = scan_config.get("masscan_source_port")
    if is_udp:
        # UDP: curated list, lower rate (high UDP rates trigger ICMP-unreachable
        # floods and provider drops), and a bounded timeout -- the list is small.
        rate = scan_config.get("masscan_udp_rate", 5000)
        port_args, label = _masscan_udp_port_args(config)
        timeout = scan_config.get("masscan_udp_timeout", 1800)
        mode = "udp"
    else:
        rate = scan_config.get("masscan_rate", 40000)
        mode = scan_config.get("scan_mode", "full")
        port_args, label = _masscan_port_args(config)
        # A full scan runs for days -- default to no timeout there; top-ports
        # keeps a bound. masscan_timeout overrides either (null = no timeout).
        default_timeout = None if mode == "full" else 1800
        timeout = scan_config.get("masscan_timeout", default_timeout)

    # Reuse a prior completed sweep instead of repeating the multi-hour scan
    # (checked before the masscan-availability test, so a re-run can finish the
    # nmap phase even on a box without masscan).
    cached = _reuse_masscan(output_file, scan_config, logger, proto=protocol)
    if cached is not None:
        return cached

    if not shutil.which("masscan"):
        logger.warning("masscan not installed -- cannot run the port sweep")
        return None

    # Not reusing: drop any stale output/marker so masscan writes a clean file
    # (-oJ appends to an existing file) and no old completion marker survives.
    _masscan_done_marker(output_file).unlink(missing_ok=True)
    Path(output_file).unlink(missing_ok=True)

    cmd = [
        "sudo", "-n", "masscan",
        "-iL", targets_file,
        *port_args,
        f"--rate={rate}",
        f"--retries={retries}",
        "-oJ", output_file,
        "--open",
    ]
    if source_port and not is_udp:
        cmd.append(f"--source-port={source_port}")

    logger.info(
        f"Running masscan ({protocol} mode={mode}/{label}, rate={rate}, "
        f"retries={retries}, source-port={source_port or 'auto'}, "
        f"timeout={'none' if timeout is None else str(timeout) + 's'})..."
    )
    result = run_command(cmd, timeout=timeout, logger=logger)

    if result.returncode != 0:
        logger.warning(
            f"masscan exited non-zero ({result.returncode}). If this is a sudo "
            f"error, configure passwordless sudo for masscan (sudo -n is used so "
            f"the scan never blocks on a password prompt)."
        )
        if result.stderr:
            logger.warning(f"masscan stderr: {result.stderr[:500]}")

    ip_ports = _parse_masscan(output_file, logger, proto=protocol)

    if not ip_ports:
        # Nothing parsed: treat a clean exit as "legitimately empty", a non-zero
        # exit as a real failure the caller should fall back from.
        if result.returncode != 0:
            return None
        _mark_masscan_done(output_file)
        return {}

    if result.returncode != 0:
        logger.warning(
            f"Using partial masscan results ({len(ip_ports)} hosts) despite the "
            f"non-zero exit."
        )

    total_ports = sum(len(v) for v in ip_ports.values())
    logger.info(
        f"masscan found {len(ip_ports)} hosts with open {protocol} ports "
        f"({total_ports} open ports total)"
    )
    _mark_masscan_done(output_file)
    return ip_ports


def _merge_nmap_xml(xml_paths: list[Path], logger) -> "ET.ElementTree | None":
    """Merge per-batch nmap XML into one tree for the Excel step.

    The first parseable batch supplies the <nmaprun> root; <host> elements from
    every other batch are appended onto it and the runstats elapsed time is
    summed. Batches that can't be parsed (e.g. one killed on timeout before it
    flushed valid XML) are skipped with a warning. Returns None if nothing
    parsed.
    """
    base_tree = None
    base_root = None
    total_elapsed = 0.0

    for path in xml_paths:
        try:
            tree = ET.parse(str(path))
        except (ET.ParseError, FileNotFoundError) as e:
            logger.warning(f"Skipping unparseable nmap XML {path.name}: {e}")
            continue
        root = tree.getroot()
        if base_root is None:
            base_tree, base_root = tree, root
        else:
            for host in root.findall("host"):
                base_root.append(host)
        finished = root.find("runstats/finished")
        if finished is not None:
            try:
                total_elapsed += float(finished.get("elapsed", "0") or 0)
            except ValueError:
                pass

    if base_root is None:
        return None

    finished = base_root.find("runstats/finished")
    if finished is not None:
        finished.set("elapsed", f"{total_elapsed:.2f}")
    return base_tree


def _run_nmap_jobs(
    jobs: list[tuple[list[str], list[str]]],
    output_dir: Path,
    config: dict,
    logger,
    known_up: bool,
    protocol: str = "tcp",
    out_prefix: str = "nmap",
):
    """Run nmap for a set of (targets, port_args) jobs and merge the XML.

    Each job scans its targets on its own ports, so a host is service-probed
    only on the ports masscan actually found open -- no re-discovery. known_up
    adds -Pn (skip host discovery) because masscan already proved the hosts
    have open ports; skipping it avoids dropping a host that ignores pings.
    Large jobs are sharded by nmap_batch_size so one stuck batch can't take the
    whole scan down (failed batches are logged, skipped, and the rest reported).

    protocol ("tcp"/"udp") selects the nmap option string (nmap_options vs
    nmap_udp_options) and whether the scan runs under sudo -- a UDP scan (-sU)
    needs raw sockets, whereas the TCP service scan (connect/-sV) does not.
    out_prefix namespaces every output file so the TCP and UDP runs don't
    collide (nmap_results* vs nmap_udp_results*).
    """
    scan_config = config.get("port_scan", {})
    is_udp = protocol == "udp"
    if is_udp:
        options = scan_config.get(
            "nmap_udp_options",
            "-sU -sV --open --version-intensity 5 --host-timeout 120s -n",
        )
    else:
        options = scan_config.get(
            "nmap_options", "-sV --open --version-intensity 7 --host-timeout 90s -n"
        )
    timing = scan_config.get("nmap_timing", "-T4")
    max_parallel = scan_config.get("nmap_max_parallelism", 50)
    batch_size = scan_config.get("nmap_batch_size", 256)
    batch_timeout = scan_config.get("nmap_timeout", 3600)

    # -sU needs raw sockets -> run nmap under passwordless sudo (same setup
    # masscan uses). The TCP -sV scan does not, so it stays unprivileged.
    nmap_cmd = ["sudo", "-n", "nmap"] if is_udp else ["nmap"]

    base_args = options.split() + timing.split()
    if known_up:
        base_args.append("-Pn")
    base_args.append(f"--max-parallelism={max_parallel}")

    # Flatten jobs into batches, sharding any job whose target list is large.
    batches: list[tuple[list[str], list[str]]] = []
    for targets, port_args in jobs:
        for i in range(0, len(targets), batch_size):
            batches.append((targets[i:i + batch_size], port_args))

    if not batches:
        logger.warning("No nmap targets to scan")
        return False

    total_targets = sum(len(t) for t, _ in jobs)
    logger.info(
        f"Running nmap {protocol} service scan: {total_targets} host(s) in "
        f"{len(jobs)} port-set group(s) sharded into {len(batches)} batch(es) "
        f"(per-batch timeout {batch_timeout}s)"
    )

    batch_xmls: list[Path] = []
    for idx, (targets, port_args) in enumerate(batches, 1):
        batch_file = output_dir / f"{out_prefix}_batch_{idx}.txt"
        write_lines(batch_file, targets)
        xml_out = output_dir / f"{out_prefix}_results_{idx}.xml"

        cmd = nmap_cmd + ["-iL", str(batch_file)] + base_args + port_args
        cmd += ["-oX", str(xml_out),
                "-oN", str(output_dir / f"{out_prefix}_results_{idx}.nmap"),
                "-oG", str(output_dir / f"{out_prefix}_results_{idx}.gnmap")]

        logger.info(f"nmap batch {idx}/{len(batches)} ({len(targets)} host(s))...")
        logger.debug(f"nmap command: {' '.join(cmd)}")
        result = run_command(cmd, timeout=batch_timeout, logger=logger)
        if result.returncode != 0:
            logger.warning(
                f"nmap batch {idx}/{len(batches)} did not finish cleanly "
                f"(exit {result.returncode}); continuing with remaining batches"
            )
        if xml_out.exists():
            batch_xmls.append(xml_out)

    merged = _merge_nmap_xml(batch_xmls, logger)
    if merged is None:
        logger.error(f"nmap {protocol} scan produced no parseable output for any batch")
        return False

    merged.write(str(output_dir / f"{out_prefix}_results.xml"))
    logger.info(
        f"nmap {protocol} scan completed "
        f"({len(batch_xmls)}/{len(batches)} batches produced output)"
    )
    return True


def _nmap_xml_to_excel(xml_path: str, xlsx_path: str, ip_hostname_map: dict[str, list[str]], logger,
                       masscan_ports: "dict[str, list[int]] | None" = None):
    from openpyxl import Workbook
    from openpyxl.styles import Font, Alignment
    from openpyxl.utils import get_column_letter

    tree = ET.parse(xml_path)
    root = tree.getroot()

    wb = Workbook()

    # Sheet 1: Hosts
    ws_hosts = wb.active
    ws_hosts.title = "Hosts"
    # The masscan-vs-nmap delta columns only make sense when a masscan sweep
    # fed the scan (the fallback path does discovery in nmap itself).
    show_unconfirmed = masscan_ports is not None
    masscan_ports = masscan_ports or {}

    host_headers = ["IP Address", "Hostname", "Open Ports"]
    if show_unconfirmed:
        host_headers.append("Unconfirmed (masscan)")
    ws_hosts.append(host_headers)

    # Sheet 2: Services
    ws_services = wb.create_sheet("Services")
    svc_headers = ["IP Address", "Hostname", "Port", "Protocol", "Service", "Version",
                   "Encrypted", "Detection", "CPE", "Extra Info"]
    ws_services.append(svc_headers)

    # Sheet 3: Summary
    ws_summary = wb.create_sheet("Summary")

    hosts_up = 0
    total_ports = 0
    total_unconfirmed = 0

    for host in root.findall(".//host"):
        addr_elem = host.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = host.find("address")
        ip = addr_elem.get("addr", "N/A") if addr_elem is not None else "N/A"

        hostnames_from_map = ip_hostname_map.get(ip, [])
        hostname_elem = host.find(".//hostname")
        nmap_hostname = hostname_elem.get("name", "") if hostname_elem is not None else ""
        if nmap_hostname and nmap_hostname not in hostnames_from_map:
            hostnames_from_map.append(nmap_hostname)
        hostname = ", ".join(hostnames_from_map) if hostnames_from_map else nmap_hostname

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
            service_name = ""
            product = ""
            version = ""
            extra = ""
            encrypted = ""
            detection = ""
            cpe_str = ""
            if service_elem is not None:
                service_name = service_elem.get("name", "")
                product = service_elem.get("product", "")
                version = service_elem.get("version", "")
                extra = service_elem.get("extrainfo", "")
                # nmap marks TLS/opportunistic-TLS services with tunnel="ssl".
                if service_elem.get("tunnel", "") == "ssl":
                    encrypted = "Yes"
                # method="probe" = actively fingerprinted; "table" = guessed from
                # the port number. conf is nmap's 0-10 confidence.
                method = service_elem.get("method", "")
                conf = service_elem.get("conf", "")
                if method:
                    detection = f"{method} ({conf}/10)" if conf else method
                # CPE platform strings -- the join key to CVE data.
                cpe_str = "; ".join(c.text for c in service_elem.findall("cpe") if c.text)

            version_str = " ".join(filter(None, [product, version])).strip()

            ws_services.append([ip, hostname, portid, protocol, service_name, version_str,
                                encrypted, detection, cpe_str, extra])
            open_ports.append(f"{portid}/{protocol}")
            if portid.isdigit():
                confirmed_portids.add(int(portid))
            total_ports += 1

        host_row = [ip, hostname, len(open_ports)]
        if show_unconfirmed:
            # Ports masscan reported open that nmap could not confirm -- a
            # rate-limiting / tarpit / flaky-host signal, not a service.
            unconfirmed = sorted(set(masscan_ports.get(ip, [])) - confirmed_portids)
            total_unconfirmed += len(unconfirmed)
            host_row.append(", ".join(str(p) for p in unconfirmed))
        ws_hosts.append(host_row)

    # Summary sheet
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

    # Formatting
    bold = Font(bold=True)
    for ws in [ws_hosts, ws_services, ws_summary]:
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
    logger.info(f"Excel report saved: {xlsx_path}")
    logger.info(f"  Hosts: {hosts_up} up, Services: {total_ports} open ports")


def _scan_protocol(
    protocol: str,
    targets_file: Path,
    ip_to_hostnames: dict[str, list[str]],
    resolved_ips: list[str],
    cidr_ranges: list[str],
    stage_dir: Path,
    config: dict,
    logger,
) -> bool:
    """Run one protocol's sweep (masscan) -> service scan (nmap) -> Excel.

    TCP and UDP share the Phase-0 resolution gate (same targets_file and
    ip_to_hostnames) but are otherwise independent: separate masscan output,
    separate nmap outputs, and separate workbooks (port_scan_results.xlsx for
    TCP, udp_scan_results.xlsx for UDP), so enabling UDP never touches the TCP
    report. Returns False only on a real failure; a legitimately empty sweep
    returns True (nothing to scan is not an error).
    """
    scan_cfg = config.get("port_scan", {})
    is_udp = protocol == "udp"
    tag = "udp" if is_udp else "tcp"
    masscan_output = stage_dir / (f"masscan_{tag}_output.json" if is_udp else "masscan_output.json")
    out_prefix = "nmap_udp" if is_udp else "nmap"
    xlsx_file = stage_dir / ("udp_scan_results.xlsx" if is_udp else "port_scan_results.xlsx")

    # Phase 1: masscan port sweep. Its open-ports-per-host IS the discovery --
    # any host with an open port is found, so there is no separate liveness step
    # that could miss a high-port-only host.
    ip_ports = _run_masscan(str(targets_file), str(masscan_output), config, logger, protocol=protocol)

    cap = int(scan_cfg.get("max_open_ports_per_host", 500))

    if ip_ports is not None:
        if not ip_ports:
            logger.warning(f"No hosts with open {protocol} ports found")
            return True

        # Hosts reporting an implausible number of open ports are almost always a
        # firewall/LB/tarpit faking open; feeding thousands of ports to nmap -sV
        # would hang. Record and skip them for the service scan.
        filtered = {ip: p for ip, p in ip_ports.items() if len(p) > cap}
        scannable = {ip: p for ip, p in ip_ports.items() if len(p) <= cap}
        if filtered:
            save_json(stage_dir / f"filtered_hosts_{tag}.json",
                      {ip: len(p) for ip, p in sorted(filtered.items())})
            logger.warning(
                f"{len(filtered)} {protocol} host(s) exceeded "
                f"max_open_ports_per_host={cap} (likely filtered/all-open); "
                f"skipped for service scan -- see filtered_hosts_{tag}.json"
            )

        save_json(stage_dir / f"masscan_{tag}_open_ports.json",
                  dict(sorted(ip_ports.items())))
        write_lines(stage_dir / f"masscan_{tag}_alive.txt", sorted(scannable.keys()))

        # Group hosts by their exact open-port set, so each distinct set is one
        # nmap job (the common {80,443} collapses to a single invocation) while
        # each host is still probed only on the ports it actually has open. The
        # representative hostname per IP lets nmap record the name natively; the
        # full hostname list per IP stays in ip_hostname_map for the report.
        groups: dict[tuple[int, ...], list[str]] = {}
        named = 0
        for ip, ports in scannable.items():
            names = sorted(ip_to_hostnames.get(ip, []))
            if names:
                named += 1
            groups.setdefault(tuple(ports), []).append(names[0] if names else ip)

        # UDP nmap ports are U:-prefixed to match the -sU scan explicitly.
        pfx = "U:" if is_udp else ""
        jobs = [
            (targets, ["-p", ",".join(f"{pfx}{p}" for p in ports)])
            for ports, targets in groups.items()
        ]
        logger.info(
            f"Service-scanning {len(scannable)} {protocol} host(s), grouped into "
            f"{len(jobs)} distinct port-set(s); {named} scanned by hostname"
        )
        success = _run_nmap_jobs(jobs, stage_dir, config, logger, known_up=True,
                                 protocol=protocol, out_prefix=out_prefix)
    else:
        # Fallback: no masscan -> nmap does discovery + service itself. Much
        # slower, host discovery left on to avoid fully scanning dead space.
        # masscan is strongly recommended here.
        if is_udp:
            port_args = ["-p", ",".join(f"U:{p}" for p in _udp_ports(config))]
            mode = "udp"
        else:
            mode = scan_cfg.get("scan_mode", "full")
            port_args = (["--top-ports", str(scan_cfg.get("nmap_top_ports", 1000))]
                         if mode == "top-ports" else ["-p-"])
        logger.warning(
            f"Falling back to a direct nmap {protocol} scan without masscan "
            f"(mode={mode}); this is slow. Install masscan / fix passwordless "
            f"sudo for speed."
        )
        fb_targets = [sorted(ip_to_hostnames.get(ip, [ip]))[0] for ip in resolved_ips]
        fb_targets += cidr_ranges
        success = _run_nmap_jobs([(fb_targets, port_args)], stage_dir, config, logger,
                                 known_up=False, protocol=protocol, out_prefix=out_prefix)

    if not success:
        return False

    # Phase 3: Convert to Excel
    xml_path = stage_dir / f"{out_prefix}_results.xml"
    if xml_path.exists():
        _nmap_xml_to_excel(str(xml_path), str(xlsx_file), ip_to_hostnames, logger,
                           masscan_ports=ip_ports)
    else:
        logger.error(f"nmap {protocol} XML output not found")
        return False

    return True


def run(run_dir: Path, config: dict) -> bool:
    logger = setup_logging(run_dir, "s7_portscan")
    stage_dir = get_stage_dir(run_dir, "s7_portscan")

    # Port scanning has no human-review gate; whenever this stage is invoked it
    # re-scans. Clear regenerated artifacts first so stale batch/scan files from
    # a previous (possibly larger) run can't be merged into the new report. A
    # completed masscan sweep (masscan_output.json + its .done marker) and the
    # resolution-gate map it was based on (ip_hostname_map.json, plus the
    # resolution_gate.json audit) are preserved so a re-run after a later-phase
    # failure reuses them instead of repeating the multi-hour scan and the DNS
    # resolution; --force (wipe_stage_dir) still clears them.
    clean_stage_dir(
        stage_dir,
        preserve=PRESERVED_ON_AUTOCLEAN + (
            "masscan_output.*", "masscan_udp_output.*",
            "ip_hostname_map.json", "resolution_gate.json",
        ),
        logger=logger,
    )

    # Gather targets: subdomains + IP ranges
    subdomains_file = run_dir / "s6_subdomains" / "subdomains.txt"
    ip_ranges_file = run_dir / "s2_asn" / "ip_ranges.txt"

    subdomains = read_lines(subdomains_file) if subdomains_file.exists() else []
    ip_ranges = read_lines(ip_ranges_file) if ip_ranges_file.exists() else []

    # Also include the final domain list
    domains_file = run_dir / "s5_cleanup" / "domains_final.txt"
    domains = read_lines(domains_file) if domains_file.exists() else []

    all_hostnames = deduplicate_domains(subdomains + domains)

    if not all_hostnames and not ip_ranges:
        logger.warning("No targets for port scanning")
        return True

    # Phase 0: resolution gate -- filter non-host labels, resolve the rest,
    # and record what was dropped. Preserves every resolved hostname per IP. A
    # prior run's completed map is reused (matched pair with the masscan sweep),
    # so a resumed run skips re-resolving thousands of names.
    scan_cfg = config.get("port_scan", {})
    exclusion_patterns = config.get("cleanup", {}).get("excluded_domain_patterns", [])
    ip_to_hostnames = _reuse_resolution(stage_dir, scan_cfg, logger)
    if ip_to_hostnames is None:
        ip_to_hostnames = _resolution_gate(
            all_hostnames, stage_dir, logger, exclusion_patterns
        )
        # Save the mapping for stage 8 (gowitness needs hostnames for proper HTTP
        # Host headers) and for reuse on a later resumed run.
        save_json(stage_dir / "ip_hostname_map.json", ip_to_hostnames)

    # Combine resolved IPs with the IP ranges. masscan accepts both individual
    # IPs and CIDR notation in its target file, so ranges are passed as-is
    # rather than expanded to individual hosts -- a single /16 would otherwise
    # become 65k lines (and larger ranges, millions), blowing up memory and the
    # target file for no benefit. masscan deduplicates overlaps itself.
    resolved_ips = sorted(ip_to_hostnames.keys())
    cidr_ranges = sorted(set(ip_ranges))
    scan_targets = resolved_ips + cidr_ranges
    logger.info(
        f"Scan targets: {len(resolved_ips)} resolved IPs + "
        f"{len(cidr_ranges)} CIDR ranges"
    )

    targets_file = stage_dir / "scan_targets.txt"
    write_lines(targets_file, scan_targets)

    # Phases 1-3 per protocol. TCP always runs and writes port_scan_results.xlsx.
    # UDP is opt-in (port_scan.scan_udp): a SEPARATE masscan sweep over a curated
    # port list that compiles to its own udp_scan_results.xlsx, reusing the same
    # resolution gate so there is no second DNS pass. The two are independent, so
    # UDP runs even when TCP found nothing, and its outcome is combined below.
    tcp_ok = _scan_protocol(
        "tcp", targets_file, ip_to_hostnames, resolved_ips, cidr_ranges,
        stage_dir, config, logger,
    )

    udp_ok = True
    if scan_cfg.get("scan_udp", False):
        logger.info("UDP scanning enabled (scan_udp) -- running separate UDP sweep")
        udp_ok = _scan_protocol(
            "udp", targets_file, ip_to_hostnames, resolved_ips, cidr_ranges,
            stage_dir, config, logger,
        )

    return tcp_ok and udp_ok


def main():
    parser = argparse.ArgumentParser(description="Stage 7: Port Scanning")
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
