# Improvements backlog

Running checklist of fixes/enhancements identified from the `runs/2026-12-01`
run review (Example / TD Ameritrade / Forge / SharesPost target set). Ordered
roughly by impact. Check items off as they land.

## Correctness / missing output

- [ ] **s9_extras output absent from the report, and the stage skips silently.**
  - `s10_report.py` has no reference to s9 at all, so DNS-security and dork output
    never reach `report.xlsx` even when s9 runs. **(fix in progress — adding two sheets)**
  - This run produced no s9 output files at all. Likely cause: the run-host
    `config.yaml` had `extras.dns_security`/`extras.google_dorks` disabled (the
    run's config is not saved into the run dir, so it can't be confirmed). The
    stage returns `True` and logs nothing when both branches are skipped — make it
    log explicitly when a check is disabled/skipped so an empty stage is visible.
  - Persist the effective config into the run dir (e.g. `config_used.yaml`) for
    reproducibility — right now a finished run can't be audited against its config.

## Runtime (the two multi-day stages — ~96% of wall clock)

- [x] **s6 subdomains (~81.5 h) — dead-zone pre-filter landed.** s5 now runs a
  DNS-liveness check (`cleanup.dns_liveness_check`) and drops apexes whose zone
  doesn't exist (no NS/A/MX from a clean answer), auditing them to
  `dead_domains.json`. On the 2026-12-01 data ~42% of the HTTP-unreachable bulk
  were such dead zones. Seeds and resolver-flaky domains are always kept.
- [ ] **s6 subdomains — provenance tiering (follow-up, the bigger cut).** The
  liveness filter keeps delegated-but-empty defensive regs (e.g. `cryptoexample.xyz`),
  which still cost a full API-backed bbot scan for ~zero yield. Preserve s3/s4
  provenance through s5's merge and run a deep API `subdomain-enum` for seeds +
  reverse-DNS domains, a fast DNS-only pass for the reverse-WHOIS bulk.
- [ ] **s7 masscan (~41.5 h of s7's 43.7 h).** `scan_mode: full` sweeps all 65,535
  ports over ~42k IPs (58 CIDRs) + 3,726 resolved IPs at `masscan_rate: 40000`,
  `retries=1`. Almost all real findings are 80/443 (+ a WebLogic cluster on
  7001/7002/7012/7016). Options: raise the rate (config notes bandwidth isn't the
  limiter), use `top-ports` mode for the broad CIDR sweep, or full-range only on
  resolved hosts.

## Scope hygiene (CDN / edge leaking into results)

- [ ] **Cloudflare / Akamai edge treated as target hosts.** 53 hosts show the
  Cloudflare alt-port fingerprint (2052/2053/2082/2083/2086/2087/2095/2096/8880);
  web stage returned 484× HTTP 530 + 520/521 (Cloudflare origin-unreachable) and
  1,844× 403. Add detection/filtering for CDN-fronted IPs.
- [x] **`akadns.net` / `akamaihd.net` exclusions — already in current config.**
  Both are in `config.example.yaml` `cleanup.excluded_domain_patterns` now; the
  2026-12-01 run used an older config, which is why they leaked in that report.
  No code change needed — just re-run with current config.
- [ ] **Public-suffix bug in s6 registered-domain extraction.** `com.cn` is grouped
  as an apex with 49 subdomains in `subdomains_by_domain.json` — the extractor is
  taking the PSL suffix instead of the real registrable domain for `*.com.cn`.

## Robustness / review

- [ ] **bbot batch timeout silently drops subdomains.** Batch 261 timed out at 120 m
  (`WARNING` only); its subdomains were lost with no retry. Add a retry-once and
  surface an "N batches incomplete" count in the run summary.
- [ ] **Review gates were pass-through.** s3/s4 `*_review.txt` were byte-identical
  to `*_approved.txt` — nothing trimmed by hand, so the defensive-registration bulk
  flowed straight into the expensive stages (root cause of the s6/s7 cost above).
- [ ] **Services sheet readability (25,913 rows).** Per-vhost fan-out plus nmap
  mislabels the app-server ports (7001/7002/7012/7016 show as `freeciv`,
  `afs3-prserver`, `talon-engine`, `spg` — almost certainly Oracle WebLogic). Add a
  note/targeted probe so consumers aren't misled.
</content>
</invoke>
