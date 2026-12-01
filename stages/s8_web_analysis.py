#!/usr/bin/env python3
"""
Stage 8: Web Analysis
Parses nmap XML for web services and runs gowitness for screenshotting.
"""
import argparse
import os
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib.config import load_config, get_run_dir, get_stage_dir
from lib.logging_setup import setup_logging
from lib.utils import read_lines, write_lines, run_command, load_json, clean_stage_dir, PRESERVED_ON_AUTOCLEAN


def _is_web_service(service_elem, portid: int, fallback_ports: list[int]) -> bool:
    if service_elem is not None:
        name = service_elem.get("name", "").lower()
        product = service_elem.get("product", "").lower()
        # nmap identified the service -- trust it
        if "http" in name:
            return True
        if any(kw in product for kw in ("apache", "nginx", "iis", "lighttpd", "tomcat", "openresty")):
            return True
        # nmap identified a non-http service on this port -- skip it
        if name and "http" not in name:
            return False
    # nmap couldn't fingerprint the service -- fall back to the port list
    return portid in fallback_ports


def _is_ssl(service_elem, portid: int) -> bool:
    if service_elem is not None:
        tunnel = service_elem.get("tunnel", "").lower()
        name = service_elem.get("name", "").lower()
        if "ssl" in tunnel or "tls" in tunnel or "https" in name:
            return True
    return False


def _build_url(scheme: str, host: str, port: int) -> str:
    """Compose a probe URL, omitting the port for the scheme's default (80/443).

    Shared with stage 10, which rebuilds these exact URLs as the keys to join
    gowitness results back onto port rows -- keep the two in sync.
    """
    port = int(port)
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def _extract_web_targets(nmap_xml: str, fallback_ports: list[int], ip_hostname_map: dict[str, list[str]], logger) -> list[str]:
    tree = ET.parse(nmap_xml)
    root = tree.getroot()

    urls = []

    for host in root.findall(".//host"):
        addr_elem = host.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = host.find("address")
        ip = addr_elem.get("addr", "") if addr_elem is not None else ""

        # Build target list: all known hostnames for this IP, plus nmap's own detection
        targets = list(ip_hostname_map.get(ip, []))
        hostname_elem = host.find(".//hostname")
        nmap_hostname = hostname_elem.get("name", "") if hostname_elem is not None else ""
        if nmap_hostname and nmap_hostname not in targets:
            targets.append(nmap_hostname)
        if not targets:
            targets = [ip]

        for port in host.findall(".//port"):
            state_elem = port.find("state")
            if state_elem is None or "open" not in state_elem.get("state", ""):
                continue

            portid = int(port.get("portid", 0))
            service_elem = port.find("service")

            if not _is_web_service(service_elem, portid, fallback_ports):
                continue

            scheme = "https" if _is_ssl(service_elem, portid) else "http"
            for target in targets:
                urls.append(_build_url(scheme, target, portid))

    return sorted(set(urls))


def _chunk(items: list[str], size: int) -> list[list[str]]:
    """Split a list into fixed-size chunks (the last may be shorter)."""
    size = max(1, size)
    return [items[i:i + size] for i in range(0, len(items), size)]


def _reclaim_chrome_tmp(chrome_tmp: Path, logger) -> int:
    """Delete the per-launch browser profiles gowitness/chromedp leaves behind.

    chromedp spins up a fresh user-data-dir per launch (gowitness-v3-chromedp-*),
    each full of tiny cache/cookie files. Left to pile up across chunks these
    exhaust *inodes* on whatever filesystem backs the temp dir long before they
    use any real space -- on EC2 a 1M-inode tmpfs /tmp hit 100% inodes and every
    Chromium launch then died with "No space left on device (28)" binding its
    singleton socket. We point TMPDIR at this dir (on the roomy run volume) and
    clear it after each chunk. Nothing else runs between chunks and we own the
    dir, so wiping it wholesale is safe. Returns the count removed.
    """
    if not chrome_tmp.exists():
        return 0
    removed = 0
    for entry in chrome_tmp.iterdir():
        try:
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry, ignore_errors=True)
            else:
                entry.unlink()
            removed += 1
        except OSError:
            pass
    if removed and logger:
        logger.debug(f"Reclaimed {removed} gowitness temp dir(s) from {chrome_tmp.name}/")
    return removed


def run(run_dir: Path, config: dict) -> bool:
    logger = setup_logging(run_dir, "s8_web")
    stage_dir = get_stage_dir(run_dir, "s8_web")

    db_file = stage_dir / "gowitness.sqlite3"
    screenshots_dir = stage_dir / "screenshots"
    chunks_dir = stage_dir / "chunks"
    done_marker = stage_dir / "gowitness.done"
    # Private TMPDIR for the browser gowitness drives, kept on the run volume
    # instead of the system /tmp (often a small tmpfs). chromedp's per-launch
    # profile dirs would otherwise exhaust /tmp's inodes; see
    # _reclaim_chrome_tmp. Not in the clean_stage_dir preserve list, so a re-run
    # also starts by wiping any profiles stranded from a killed scan.
    chrome_tmp = stage_dir / "chrome-tmp"

    # The whole-stage .done marker -- not the mere presence of the db -- proves a
    # clean finish. gowitness writes the db incrementally, so a scan killed
    # mid-run leaves a partial db; gating on db existence would mark such a run
    # "completed" and block any resume (see chunk loop below).
    if done_marker.exists():
        logger.info("Web analysis already completed (gowitness.done marker present)")
        return True

    # Clear regenerated outputs before a re-run, but preserve the incremental db,
    # the screenshots, and the per-chunk .done markers so a run killed/timed out
    # mid-scan resumes only its unfinished chunks instead of rescanning from zero.
    # --force (wipe_stage_dir) still clears them for a clean slate.
    clean_stage_dir(
        stage_dir,
        preserve=PRESERVED_ON_AUTOCLEAN + ("gowitness.sqlite3", "screenshots", "chunks"),
        logger=logger,
    )

    nmap_xml = run_dir / "s7_portscan" / "nmap_results.xml"
    if not nmap_xml.exists():
        logger.error(f"Missing input: {nmap_xml}. Run stage 7 first.")
        return False

    if not shutil.which("gowitness"):
        logger.error("gowitness not installed. Run setup.sh or install manually.")
        return False

    web_config = config.get("web_analysis", {})
    http_ports = web_config.get("http_fallback_ports", [80, 443, 8080, 8443, 8000, 8888, 9443])
    threads = web_config.get("gowitness_threads", 10)
    timeout = web_config.get("gowitness_timeout", 15)
    chunk_size = web_config.get("gowitness_chunk_size", 1000)
    # Explicit Chrome binary for gowitness. Prefer a non-snap Chrome/Chromium:
    # a snap browser runs in its own mount namespace with a private /tmp, so it
    # ignores the TMPDIR we set below and dumps its per-launch profiles back onto
    # the system tmpfs (which exhausts its inodes). Empty = let gowitness
    # auto-detect (fine when no snap browser is installed).
    chrome_path = str(web_config.get("gowitness_chrome_path", "") or "").strip()
    # Per-chunk wrapper timeout. Each gowitness invocation handles up to
    # chunk_size URLs; the default leaves margin over the worst case
    # (chunk_size / threads * timeout). A chunk that overruns is dropped without
    # its .done marker and retried on the next re-run, so this bounds a single
    # invocation rather than capping the whole (possibly multi-hour) scan.
    scan_timeout = web_config.get("gowitness_scan_timeout", 2400)

    # Load IP-to-hostname mapping from stage 7 so URLs use real domain names
    ip_hostname_map_file = run_dir / "s7_portscan" / "ip_hostname_map.json"
    ip_hostname_map = load_json(ip_hostname_map_file) if ip_hostname_map_file.exists() else {}

    urls = _extract_web_targets(str(nmap_xml), http_ports, ip_hostname_map, logger)
    logger.info(f"Found {len(urls)} web targets from nmap results")

    if not urls:
        logger.warning("No web targets found")
        done_marker.write_text("")
        return True

    targets_file = stage_dir / "web_targets.txt"
    write_lines(targets_file, urls)

    screenshots_dir.mkdir(exist_ok=True)
    chunks_dir.mkdir(exist_ok=True)
    chrome_tmp.mkdir(exist_ok=True)
    # Reclaim any profiles left behind by a scan killed mid-chunk before starting.
    _reclaim_chrome_tmp(chrome_tmp, logger)
    scan_env = {**os.environ, "TMPDIR": str(chrome_tmp)}

    if chrome_path:
        if Path(chrome_path).exists():
            logger.info(f"Using Chrome binary: {chrome_path}")
        else:
            # Don't hard-fail: gowitness may still auto-detect a working browser.
            logger.warning(
                f"Configured gowitness_chrome_path '{chrome_path}' not found; "
                f"falling back to gowitness auto-detection (may pick a snap browser)"
            )

    # _extract_web_targets returns a sorted list, so chunking is deterministic
    # across re-runs: chunk i always holds the same URLs, which is what makes the
    # per-chunk .done markers a valid resume key for the same run dir.
    chunks = _chunk(urls, chunk_size)
    logger.info(
        f"Scanning in {len(chunks)} chunk(s) of up to {chunk_size} "
        f"({threads} threads, {timeout}s/target, {scan_timeout}s/chunk)"
    )

    failed_chunks = 0
    for i, chunk_urls in enumerate(chunks):
        chunk_file = chunks_dir / f"chunk_{i:04d}.txt"
        chunk_done = chunks_dir / f"chunk_{i:04d}.done"

        if chunk_done.exists():
            logger.info(f"Chunk {i + 1}/{len(chunks)}: already done, skipping")
            continue

        write_lines(chunk_file, chunk_urls)
        cmd = [
            "gowitness", "scan", "file",
            "--file", str(chunk_file),
            "--write-db",
            "--write-db-uri", f"sqlite://{db_file}",
            "--screenshot-path", str(screenshots_dir),
            "--threads", str(threads),
            "--timeout", str(timeout),
        ]
        if chrome_path and Path(chrome_path).exists():
            cmd += ["--chrome-path", chrome_path]
        logger.info(f"Chunk {i + 1}/{len(chunks)}: {len(chunk_urls)} targets...")
        result = run_command(cmd, timeout=scan_timeout, logger=logger, env=scan_env)

        # Clear the browser profiles this chunk created before the next one runs,
        # so inode use stays flat across a long multi-chunk scan. Done regardless
        # of exit status -- a timed-out/killed chunk leaves the most behind.
        _reclaim_chrome_tmp(chrome_tmp, logger)

        if result.returncode == 0:
            chunk_done.write_text("")
        else:
            failed_chunks += 1
            logger.warning(f"Chunk {i + 1}/{len(chunks)} exited with code {result.returncode}")
            if result.stderr:
                logger.warning(f"stderr: {result.stderr[:500]}")

    if not db_file.exists():
        logger.error("gowitness did not produce a database")
        return False

    logger.info(f"gowitness database: {db_file}")
    logger.info(f"Screenshots: {screenshots_dir}")
    logger.info("")
    logger.info("To browse results, run:")
    logger.info(f"  gowitness report server --db-uri sqlite://{db_file} --screenshot-path {screenshots_dir}")

    if failed_chunks:
        logger.error(
            f"{failed_chunks}/{len(chunks)} chunk(s) did not finish (timeout/error); "
            f"re-run with the same --date to resume the unfinished chunks"
        )
        return False

    done_marker.write_text("")
    return True


def main():
    parser = argparse.ArgumentParser(description="Stage 8: Web Analysis")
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
