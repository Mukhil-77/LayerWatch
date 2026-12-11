# Testing and detection coverage

Run: `cd backend && pip install -r requirements-dev.txt && pytest` → **174 passed** (≈70 s) in the build environment
(Linux, Python 3.12, running as root so the live-capture test ran; it skips itself without `CAP_NET_RAW`).

| File | Tests | Covers |
|---|---|---|
| `test_core.py` | 8 | Community ID vectors, parsing, credential redaction, entropy, scoring bands, display filter, Suricata-rule import |
| `test_detectors.py` | 26 | every detector with a positive fixture **and** a benign control, dedupe, suppress, thresholds |
| `test_rules_and_sources.py` | 13 | YAML rules, hot reload, PCAP replay end-to-end, EVE/Zeek tailer (rotation, truncation, partial lines, permissions), Security Onion + Elastic adapters, fallback, notifications |
| `test_api.py` | 15 | auth, rate limit, RBAC, alert workflow, CSV safety, packet filter/detail, carved PCAP, upload validation, replay, settings, active response, reports/PDF, WebSocket + back-pressure |
| `test_detectors_more.py` | 17 | L2/L3 and lateral detectors, JA3 vs the spec algorithm, passive OS guess, and the four detectors that previously had no test |
| `test_features.py` | 11 | rolling PCAP, scheduler boundaries and run-once logic, SMTP (fake server), history rollups, saved queries, schedules API, notify test, **full demo story regression** |
| `test_hardening.py` | 13 | the audit's regression tests: crash-proof parsing, bounded memory, storm control, XSS sanitising, CSP, CSV, login, retention |
| `test_accuracy.py` | 64 | pins the measured accuracy: every plain attack detected, hardened evasions caught, documented limits still hold, benign scenarios quiet or silenced by one setting |
| `test_vercel.py` | 22 | the Vercel analyzer **as packaged**: real analysis, pcapng, tuning overrides (and their validation), limits, corrupt/truncated captures, access token, response safety, nothing left on disk, determinism |
| `test_misc.py` | 6 | password hashing, WAL, block-plan validation, no-shell execution, Isolation Forest, supervised trainer |
| `test_live.py` | 1 | **real capture** on `lo`: genuine TCP/HTTP traffic is captured, parsed and raises SQLi + scanner alerts, with no loopback duplicates |

Also run by hand (not part of pytest): `tests/e2e_browser.py` plus the Stage-C browser run (time range, saved queries, schedules and PDF download, rolling-PCAP toggle, thresholds, notification test, ML card, host OS) drives the real UI in Chromium against a running demo
server (login, roles, every page, real loopback capture started from the Capture page, display filter, packet detail,
alert status change, CSV download). It found and I fixed: severity donut painting a solid ring when a severity had 0 alerts,
truncated capture columns, hard-coded alert counts, a role check case bug (the server had already returned 403).

Benign control: `test_benign_background_traffic_raises_no_alerts` replays ~3,000 packets of normal simulator traffic
(HTTPS, DNS, HTTP, ICMP, ARP, SMB) and requires **zero alerts**.

## Detection coverage matrix

| Threat | Detector | MITRE | Test | Result |
|---|---|---|---|---|
| SYN / NULL / FIN / Xmas port scan (vertical) | Port scan | T1046 | `test_vertical_port_scan`, `test_null_fin_xmas_scans`, `test_port_scan_is_one_incident_not_thousands` | pass |
| Host sweep (TCP) | Port scan | T1046 | `test_host_sweep` | pass |
| SSH / RDP / FTP brute force | Brute force | T1110 | `test_ssh_brute_force`, `test_other_services_brute_force`, `test_smb_needs_more_attempts_than_ssh` | pass |
| HTTP login brute force | Brute force | T1110 | `test_http_login_brute_force` | pass |
| SYN flood | DoS / flood | T1498 | `test_syn_flood` (+ asserts it is not called a scan) | pass |
| UDP flood, ICMP flood, Land, DNS amplification | DoS / flood | T1498, T1498.002 | `test_udp_icmp_floods_land_amplification` | pass |
| Smurf-style ICMP reply flood | DoS / flood | T1498.001 | `test_smurf_reply_flood` | pass |
| DNS tunnelling / DGA-like, TXT volume | DNS anomaly | T1071.004 | `test_dns_tunnelling`, `test_normal_dns_is_quiet` | pass |
| Beaconing (regular intervals, low jitter) | Beaconing | T1071 | `test_beaconing`, `test_human_browsing_is_not_beaconing` | pass |
| Large outbound transfer | Exfiltration | T1048 | `test_exfiltration`, `test_small_upload_is_quiet` | pass |
| ARP spoofing (IP→MAC change) | ARP anomaly | T1557.002 | `test_arp_spoofing` | pass |
| Gratuitous-ARP burst, ARP sweep | ARP anomaly | T1557.002 / T1046 | `test_arp_sweep_and_gratuitous_burst` | pass |
| Cleartext credentials (FTP; HTTP Basic parsed) | Cleartext credentials | T1040 | `test_cleartext_credentials_and_no_secret_in_alert`, `test_credentials_are_redacted_before_storage` | pass (FTP alert); HTTP Basic alert seen in browser E2E only |
| SQLi, XSS, traversal/LFI, command injection, Log4Shell, web shell, scanner UA (incl. URL-encoded) | Web attack | T1190, T1059, T1505.003, T1595 | `test_web_attacks`, `test_encoded_sqli_and_scanner_ua`, `test_clean_web_traffic_is_quiet` | pass |
| Deprecated TLS (SSL3/1.0/1.1) | TLS weakness | T1573 | `test_weak_tls` | pass |
| Blocklisted IP / domain | Threat intel | T1071 | `test_threat_intel_ip_and_domain` | pass |
| Signature matches (YAML + imported Suricata subset), enable/disable, hot reload | Signature | per rule | `test_yaml_signature_fires_and_toggles`, `test_rule_hot_reload_and_import`, `test_suricata_rule_import_subset` | pass |
| Invalid TCP flags, excessive IP fragmentation | Packet anomaly | T1595 | `test_invalid_flags_and_fragmentation_flood` | pass |
| Overlapping fragments (Teardrop-style) | Packet anomaly | T1498 | `test_teardrop_overlapping_fragments`, `test_clean_fragments_do_not_alert` | pass |
| Very low TTL from an external host | Packet anomaly | n/a | `test_low_ttl_external` | pass |
| NXDOMAIN spike | DNS NXDOMAIN spike | T1568 | `test_nxdomain_spike` | pass |
| Rogue DHCP server, DHCP starvation | DHCP abuse | T1557 | `test_rogue_dhcp_server_learns_first`, `test_dhcp_trusted_server_setting_and_starvation` | pass |
| MAC flooding | MAC flooding | T1557 | `test_mac_flooding` | pass |
| Double-tagged VLAN frames | VLAN hopping | T1599 | `test_vlan_hopping_double_tag` | pass |
| Reserved / multicast source addresses | Bogon source | T1090 | `test_bogon_source` (DHCP 0.0.0.0 stays quiet) | pass |
| New admin-port host pairs after learning | Lateral movement | T1021 | `test_lateral_movement_after_learning` | pass |
| JA3 fingerprint on a blocklist | JA3 blocklist | T1573 | `test_ja3_fingerprint_matches_spec_algorithm_and_blocklist`, `test_unlisted_ja3_is_quiet` | pass (spec algorithm; **not** checked against real-world captures) |
| Entire demo story (21 staged detections) | all | various | `test_demo_story_fires_every_staged_detection` | pass |
| Passive OS guess | Hosts | n/a | `test_passive_os_guess_from_ttl` | pass |
| Unusual flow vs learned baseline | ML anomaly (Isolation Forest) | n/a | `test_isolation_forest_flags_outliers_and_explains` | pass (synthetic flows) |
| Port scan → brute force → DNS tunnel → web attacks replayed from one PCAP | pipeline | T1046/T1110/T1071.004/T1190 | `test_pcap_replay_end_to_end` | pass |
| Suricata alert + Zeek conn correlate by Community ID | adapters | n/a | `test_map_eve_alert_flow_and_zeek` | pass (synthetic records) |

## Not implemented / not verified (nothing below is claimed as covered)

**Not implemented:** self-signed/expired certificate and SNI-mismatch checks (SNI is parsed and used for intel and JA3 context
only); Tor/proxy/VPN detection; cryptomining beyond one Stratum signature; IP-spoofing detection beyond reserved/bogon
sources (no ingress-direction knowledge); a runtime supervised classifier (the trainer `ml/train.py` exists and was run only on
a synthetic CSV, **not** on CIC-IDS2017/UNSW-NB15, so the Analytics card says "No supervised model trained yet" until you run
it); the full Wireshark display-filter language (a whitelisted subset is supported); real OS fingerprinting (the Hosts column
is a coarse TTL guess); report schedules other than hourly/daily/weekly/monthly at a fixed UTC hour; a Telegram settings form
(the backend supports it, the UI exposes e-mail, Slack and webhook).

**Not verified:** Docker image and compose (not built here); a real SMTP server (verified with a fake `smtplib.SMTP`; STARTTLS,
login from `LW_SMTP_PASS` and the attachment are asserted); Slack/webhook delivery against real services (mocked HTTP);
Windows/Npcap/Scapy capture path and BPF filters; HTTPS flags; Security Onion adapters against a real Security Onion 3 box
(verified only on synthetic EVE/Zeek files built from the public formats) and the Elasticsearch field mapping; the abuse.ch /
Emerging Threats feed URLs in `scripts/update_intel.py` (no internet access in the build environment); GeoLite2/DB-IP lookups
(only the built-in demo table was exercised); JA3 against real browser captures; cross-browser behaviour (Chromium only) and
accessibility beyond basic labels; load with many simultaneous WebSocket clients; the UI was not pixel-diffed against your
reference screenshots (you asked for inspiration, not replication).

**Performance (measured, this environment only):** ≈10,000 packets/s on one core for a benign mix with parse + flow
tracking + all 20 detectors and no WebSocket clients (it was ≈17,000 with 13 detectors). Live capture adds queue overhead; real-link behaviour will differ.

**Heuristics have false positives.** Connection-count brute-force and volume thresholds depend on your network; the
thresholds are editable in Settings → Detection (applied immediately) and per-incident suppress rules exist.

## Security Onion checks to run on the real box
`curl testmynids.org/uid/index.html` from a monitored host → expect a Suricata alert; run `nmap -sS` and `hydra` **only
between lab VMs you own**; confirm the alert's Community ID also appears on the matching Zeek `conn` flow in Hunt.

## Audit and accuracy

See `docs/AUDIT.md` (findings, fixes, accepted risks) and `docs/ACCURACY.md` (how detection works, measured results, limits).
Additional checks run by hand and recorded there: 300,000-frame mutation fuzz (0 uncaught exceptions), 400,000-packet hostile-cardinality
memory test (plateau ~370 MB), 10-thread API hammer against a live pipeline (4,248/4,248 requests OK after the fix), browser XSS campaigns in
mock and live mode (`tests/e2e_xss.py`, `tests/e2e_xss_live.py`: 0 scripts executed), and a full UI walk under the CSP (0 violations).
Run the accuracy evaluation any time: `cd backend && python eval/evaluate.py`.

## Vercel edition

Verified: function imports and runs in a clean venv with only the 4 deploy requirements; `tests/test_vercel.py`; `tests/e2e_vercel.py`
against `deploy/vercel_local.py` (emulates static serving, the `/api/*` rewrite and the `vercel.json` headers). **Not verified: an actual Vercel
deployment.** See `docs/VERCEL.md`.
