# Backend and frontend audit

Method: static analysis (ruff, Bandit), 300,000-frame mutation fuzzing, a hostile-cardinality memory test (400,000 packets),
a 10-thread API hammer against a live server while the pipeline ingested fast demo traffic, a browser XSS campaign (every API
string replaced by a script payload, every page/tab/drawer exercised), and a labelled accuracy evaluation. Each finding below was
reproduced first, then fixed, and has a regression test (`tests/test_hardening.py`, `tests/test_accuracy.py`).

| # | Severity | Finding (reproduced) | Fix | Regression test |
|---|---|---|---|---|
| 1 | **High** | **Stored XSS.** A hostile DNS label reached `alert.dst`; the dashboard rendered it as HTML (script in the analyst's/admin's session). Further leaks found in Hosts, packet list, Sensors/Analytics (live data), hex dump | Server sanitises every alert text field and evidence; frontend escapes all dynamic values **and** neutralises every API/WebSocket string at the boundary; CSP pins the single inline script by SHA-256 | `test_alert_text_is_sanitised_server_side`, `e2e_xss.py`, `e2e_xss_live.py`, `test_security_headers_and_script_pinned_csp` |
| 2 | **High** | **Single packet stops live capture.** A DHCP option 53 with zero length raised `IndexError`; the exception escaped the capture loop and the hub fell back to demo traffic | Parser fixed; `parse_frame` can never raise; `ingest_frame` isolates failures | `test_zero_length_dhcp_option_does_not_crash`, `test_fuzzed_frames_never_raise_or_stop_ingest` |
| 3 | **High** | **Unbounded memory.** Attacker-controlled addresses/MACs/names grew host table, alert index and a dozen detector tables without limit (1.2 GB after 400k packets, still climbing). Raw-frame ring could hold >1 GB of jumbo frames | Hard caps on every table, scan targets cannot flood the host inventory, alert-storm control, 2048-byte snaplen for the raw ring, SQLite retention. Same test now plateaus at ~370 MB | `test_attacker_controlled_cardinality_is_bounded`, `test_scan_cannot_flood_host_inventory`, `test_alert_storm_is_rate_limited_and_summarised`, `test_raw_frame_ring_uses_a_snaplen`, `test_alert_retention_prunes_old_rows_and_caps_table` |
| 4 | Medium | **Race condition.** API handlers ran in worker threads while ingestion mutated shared tables: 7 of 4,354 requests failed with HTTP 500 ("deque mutated during iteration") | All handlers run on the event-loop thread; same hammer: 4,248 / 4,248 succeeded | hammer run (documented in TESTING.md) |
| 5 | Medium | CSV export neutralised formulas only in the name column | All text columns | `test_csv_neutralises_formulas_in_every_text_column` |
| 6 | Medium | Rule import: bad hex or invalid/oversized regex returned HTTP 500; unbounded regex length (ReDoS surface) | Bad rules skipped and counted; regex length capped | `test_rule_import_skips_bad_rules_instead_of_failing` |
| 7 | Low | Login timing revealed which usernames exist | Unknown users pay for one PBKDF2 check | `test_login_does_equal_work_for_unknown_users` |
| 8 | Low | Webhook/Slack URLs accepted any scheme (SSRF-adjacent) | http/https only | `test_webhook_urls_must_be_http` |
| 9 | Low | Missing security headers | CSP, nosniff, DENY framing, no-referrer, no-store for the API | `test_security_headers_and_script_pinned_csp` |
| 10 | Quality | Beacon incident names embedded changing numbers, so one beacon produced 3 alerts; naive flash-crowd and DNS-amplification logic; cheap web evasions | See `docs/ACCURACY.md` | `tests/test_accuracy.py` |

Static analysis: no real defects. SHA-1 (Community ID) and MD5 (JA3) are mandated by those specs and are flagged `usedforsecurity=False`;
the one string-built SQL statement was rewritten; unused imports removed. The active-response `subprocess` calls are intentional,
argument-list only (no shell) and validated.

## Known, accepted risks (not fixed)

- **JWT in the WebSocket query string** (`/ws?token=`) can appear in proxy access logs. Use a reverse proxy that does not log query strings,
  or accept the 8-hour token lifetime. Tokens are kept in memory only (never `localStorage`/cookies), so there is no CSRF surface.
- **Login rate-limit is per client address.** Behind a reverse proxy every client shares the proxy's address; configure the proxy to
  limit logins, or extend the limiter to trust `X-Forwarded-For` for your proxy only.
- **Imported/YAML rules are admin-controlled regexes** run against attacker-controlled payloads (<= 1,024 bytes). A pathological admin-supplied
  pattern could be slow. Only admins can import.
- **PBKDF2-HMAC-SHA256, 200k iterations** for passwords (acceptable; argon2/scrypt would be stronger).
- **`/docs` (OpenAPI UI) is served without authentication**; it exposes the API shape, not data.
- **No TLS in the app itself.** Use a TLS reverse proxy; the `--ssl-cert/--ssl-key` flags exist but were not tested.
- **Captured payload is kept in memory** (20,000 packets, 2,048 bytes each) and in carved/rolling PCAPs on disk; credentials are masked
  before storage, but other sensitive payload data is not. Protect the host and `data/` accordingly.
