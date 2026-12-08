#!/usr/bin/env python3
"""
Stage 5: Cleanup
Merges domains from stages 3+4 and seeds, deduplicates, then removes excluded,
dead-zone (DNS-liveness), and parked domains before writing domains_final.txt.
"""
import argparse
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lib.config import load_config, get_run_dir, get_stage_dir, resolve_seed_path
from lib.logging_setup import setup_logging
from lib.utils import (
    read_lines, write_lines, save_json,
    deduplicate_domains, filter_excluded,
    clean_stage_dir, run_command,
)
from lib.scope import Scope


def _dig(domain: str, rtype: str, timeout: int, _run=run_command) -> tuple[str, list[str]]:
    """Query one record type, returning (rcode, answers).

    rcode is dig's response status (NOERROR / NXDOMAIN / SERVFAIL / ...), or
    "TIMEOUT" when no server could be reached. We read the rcode from dig's
    comments rather than trusting an empty `+short`, so a genuine NXDOMAIN
    (zone absent) is distinguishable from a transient resolver failure.
    """
    result = _run(
        ["dig", f"+time={timeout}", "+tries=2", "+noall", "+comments", "+answer",
         rtype, domain],
        timeout=max(timeout * 3, 5),
    )
    out = (result.stdout or "")
    if result.returncode != 0 or not out.strip() or "no servers could be reached" in out:
        return "TIMEOUT", []
    rcode = "TIMEOUT"
    answers: list[str] = []
    for line in out.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith(";"):
            # Comment line; pull the rcode out of ";; ->>HEADER<<- ... status: NOERROR, ..."
            if "status:" in s:
                try:
                    rcode = s.split("status:", 1)[1].split(",", 1)[0].strip()
                except IndexError:
                    pass
            continue
        # An answer record: "<name> <ttl> IN <TYPE> <value>".
        answers.append(s)
    return rcode, answers


def _check_dns_liveness(domain: str, timeout: int, _dig=_dig) -> dict:
    """Decide whether a domain's DNS zone exists at all.

    Live if it has any NS, A, or MX record. Dead only when every query returns a
    clean empty/NXDOMAIN answer (the zone is absent). If no query could be
    resolved (all timed out / SERVFAIL), the domain is kept (resolved=False) --
    we never drop on resolver flakiness.
    """
    has = {"NS": False, "A": False, "MX": False}
    resolved = False
    for rtype in ("NS", "A", "MX"):
        rcode, answers = _dig(domain, rtype, timeout)
        if rcode != "TIMEOUT":
            resolved = True
        if answers:
            has[rtype] = True
        # A present NS alone proves the zone exists; stop early.
        if has["NS"]:
            break
    live = has["NS"] or has["A"] or has["MX"]
    return {
        "domain": domain,
        "has_ns": has["NS"],
        "has_a": has["A"],
        "has_mx": has["MX"],
        "resolved": resolved,
        # Keep when live, or when we could not resolve anything (flaky) -- only a
        # cleanly-resolved zone with no records is treated as dead.
        "live": live or not resolved,
    }


def _check_parking(domain: str, indicators: list[str], timeout: int) -> dict:
    result = {
        "domain": domain,
        "parked": False,
        "reason": None,
        "http_status": None,
        "error": None,
    }

    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            resp = requests.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                verify=False,
                headers={"User-Agent": "Mozilla/5.0 (compatible; auto-scout/1.0)"},
            )
            result["http_status"] = resp.status_code
            body = resp.text.lower()

            for indicator in indicators:
                if indicator.lower() in body:
                    result["parked"] = True
                    result["reason"] = indicator
                    return result

            return result

        except requests.RequestException:
            continue

    result["error"] = "unreachable"
    return result


def run(run_dir: Path, config: dict) -> bool:
    logger = setup_logging(run_dir, "s5_cleanup")
    stage_dir = get_stage_dir(run_dir, "s5_cleanup")

    final_file = stage_dir / "domains_final.txt"
    if final_file.exists():
        existing = read_lines(final_file)
        if existing:
            logger.info(f"Cleanup already completed ({len(existing)} domains in {final_file.name})")
            return True

    # Clear regenerated outputs from a prior run before rebuilding.
    clean_stage_dir(stage_dir, logger=logger)

    # Collect domains from all sources
    sources = {}

    seed_domains = read_lines(resolve_seed_path(config, "domains"))
    sources["seeds"] = seed_domains

    rdns_file = run_dir / "s3_rdns" / "domains_approved.txt"
    if rdns_file.exists():
        sources["reverse_dns"] = read_lines(rdns_file)
    else:
        logger.warning("No reverse DNS approved domains found")
        sources["reverse_dns"] = []

    rwhois_file = run_dir / "s4_rwhois" / "domains_approved.txt"
    if rwhois_file.exists():
        sources["reverse_whois"] = read_lines(rwhois_file)
    else:
        logger.warning("No reverse WHOIS approved domains found")
        sources["reverse_whois"] = []

    for source, domains in sources.items():
        logger.info(f"Source {source}: {len(domains)} domains")

    # Merge and deduplicate
    all_domains = []
    for domains in sources.values():
        all_domains.extend(domains)

    write_lines(stage_dir / "all_domains_raw.txt", all_domains)

    all_domains = deduplicate_domains(all_domains)
    logger.info(f"After deduplication: {len(all_domains)} unique domains")

    # Apply regex exclusion patterns (cleanup: Akamai/CloudFront junk, etc.)
    exclusion_patterns = config.get("cleanup", {}).get("excluded_domain_patterns", [])
    if exclusion_patterns:
        all_domains, removed = filter_excluded(all_domains, exclusion_patterns)
        logger.info(f"Removed {len(removed)} domains matching exclusion patterns")
        if removed:
            write_lines(stage_dir / "excluded_domains.txt", removed)

    # Remove out-of-scope domains. s5 is the only place seed domains get scope-
    # checked, and the backstop for anything approved upstream before a seed was
    # marked out of scope.
    scope = Scope(config)
    all_domains, removed_oos = scope.filter_domains(all_domains)
    scope.record(stage_dir, "domains", "post", removed_oos, logger)

    write_lines(stage_dir / "domains_deduped.txt", all_domains)

    cleanup_config = config.get("cleanup", {})

    # DNS-liveness filter: drop apexes whose zone does not exist (no NS/A/MX from
    # an authoritative answer). These NXDOMAIN-class dead typo/defensive
    # registrations otherwise each cost a full bbot scan in stage 6 for zero
    # yield. Seed domains are never dropped, and a domain we could not resolve
    # (resolver timeout/SERVFAIL) is kept -- we only drop cleanly-dead zones.
    # Runs before the parking check so the HTTP probe only hits live zones.
    if cleanup_config.get("dns_liveness_check", True) and all_domains:
        dns_timeout = cleanup_config.get("dns_liveness_timeout", 3)
        dns_threads = cleanup_config.get("dns_liveness_threads", 40)
        seed_set = {d.strip().lower().rstrip(".") for d in seed_domains if d.strip()}

        logger.info(f"Checking DNS liveness of {len(all_domains)} domains "
                    f"({dns_threads} threads)...")
        liveness = []
        with ThreadPoolExecutor(max_workers=dns_threads) as pool:
            futures = {
                pool.submit(_check_dns_liveness, domain, dns_timeout): domain
                for domain in all_domains
            }
            done = 0
            for future in as_completed(futures):
                done += 1
                liveness.append(future.result())
                if done % 500 == 0:
                    logger.info(f"DNS liveness progress: {done}/{len(all_domains)}")

        dead = {
            r["domain"] for r in liveness
            if not r["live"] and r["domain"].strip().lower().rstrip(".") not in seed_set
        }
        if dead:
            save_json(stage_dir / "dead_domains.json",
                      sorted((r for r in liveness if r["domain"] in dead),
                             key=lambda r: r["domain"]))
            write_lines(stage_dir / "dead_domains.txt", sorted(dead))
            all_domains = [d for d in all_domains if d not in dead]
        logger.info(f"Dead (non-existent) zones dropped: {len(dead)}; "
                    f"{len(all_domains)} live domains remain")

    # Parking page detection
    indicators = cleanup_config.get("parking_indicators", [])
    timeout = cleanup_config.get("parking_check_timeout", 5)
    threads = cleanup_config.get("parking_check_threads", 20)

    if indicators and all_domains:
        logger.info(f"Checking {len(all_domains)} domains for parking pages ({threads} threads)...")

        # Suppress InsecureRequestWarning for parking checks
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        parking_results = []
        parked_domains = set()

        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = {
                pool.submit(_check_parking, domain, indicators, timeout): domain
                for domain in all_domains
            }
            done = 0
            for future in as_completed(futures):
                done += 1
                result = future.result()
                parking_results.append(result)
                if result["parked"]:
                    parked_domains.add(result["domain"])
                if done % 100 == 0:
                    logger.info(f"Parking check progress: {done}/{len(all_domains)}")

        save_json(stage_dir / "parking_check.json", parking_results)
        if parked_domains:
            write_lines(stage_dir / "parked_domains.txt", sorted(parked_domains))
        logger.info(f"Parked domains detected: {len(parked_domains)}")

        all_domains = [d for d in all_domains if d not in parked_domains]

    write_lines(final_file, all_domains)
    logger.info(f"Final domain list: {len(all_domains)} domains written to {final_file.name}")

    return True


def main():
    parser = argparse.ArgumentParser(description="Stage 5: Cleanup")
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
