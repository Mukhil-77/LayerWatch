# Viva cheat-sheet

**What is it?** A NIDS with its own capture/detection engine that also reads Suricata/Zeek from Security Onion, one UI over both.

**Why Community ID?** One hash of the 5-tuple, identical in Suricata, Zeek and LayerWatch, so alerts/flows/packets correlate across tools. Tested against the published vectors.

**How does detection work?** Layered: signatures (YAML + Suricata subset), behavioural sliding-window detectors (scan, brute force, floods, DNS tunnelling, beaconing, exfiltration, ARP), threat intel, and an Isolation Forest on flows. Each maps to MITRE ATT&CK.

**How is severity decided?** `base × asset criticality × intel × (0.5+0.5·confidence)`, capped at 100 → bands. A critical asset can escalate a High rule to Critical (shown in the alert's evidence).

**Why not 5,000 alerts for a port scan?** Findings merge into one incident per (detector, src, dst, name) in a 300 s window; the count grows. Resolved incidents reopen as new ones.

**How do you detect beaconing?** Per (src, dst, port) new-connection timestamps; mean interval and coefficient of variation; alert when jitter < 12% over ≥ 8 events. Human browsing (irregular) does not fire (tested).

**What else covers the network layer?** DHCP rogue-server/starvation, MAC flooding, double-tagged VLAN frames, bogon sources, overlapping IP fragments (Teardrop-style), ARP spoofing, and lateral movement (a baseline of internal admin-port pairs learned in the first 120 s; later new pairs alert). JA3 is computed per the Salesforce algorithm and matched against your blocklist.

**How do you detect DNS tunnelling?** Shannon entropy and length of the leftmost label, repeated against one parent domain in 60 s, plus TXT/NULL volume.

**False positives?** Yes, heuristics have them: SMB needs 5× the connection count of SSH, the benign mix must raise zero alerts (tested), thresholds are editable live, and incidents can be suppressed or marked False positive.

**Security of the tool itself?** Credentials masked before storage; payload escaped in the UI; no `eval` in the display filter; no shell in active response (off by default, dry-run, never-block list, audit-logged); JWT + roles + login rate limit; capture isolated in its own process; the demo never transmits packets.

**What happens without privileges / without Security Onion?** The source fails with a clear reason and LayerWatch falls back to demo traffic (tested).

**Performance?** ~10k pps/core measured here for benign traffic; the UI feed is sampled and the sampled/dropped counts are displayed. For real links use Suricata/Zeek (Security Onion mode).

**What is not done?** See `docs/TESTING.md → Not implemented`. Be upfront: certificate-validity checks, Tor/VPN detection, supervised ML on a real dataset (trainer exists, not run on CIC-IDS2017), and that SMTP/Docker/Windows/live Security Onion were not available to test.

**Demo script (3 min):** `python run.py --demo` → Overview fills → Alerts: open the SSH brute-force incident (evidence, score, download carved PCAP) → Live capture: filter `ip.addr==185.220.101.4`, follow stream → Analytics (MITRE, map, Sankey) → Hunt `T1071` → Rules toggle → Settings → Detection slider.

**How accurate is it?** On 34 plain attack scenarios 34 are detected (median 1 s); 8 of 15 deliberately evasive variants are caught (it was 0 before hardening). Out of the box 8 of 18 benign look-alike scenarios (backups, heartbeats, CI, scanners, NAT) raise a medium-or-higher alert; after one trusted-source/suppress entry each, 0. Say plainly: real-world precision and recall are unmeasured; the method to measure them is in `docs/ACCURACY.md`.

**What did you do to make it secure?** I audited it: fuzzing found a one-packet crash of live capture (fixed); hostile traffic could exhaust memory (all state bounded, alert-storm control, retention); a hostile DNS name caused stored XSS in the dashboard (server sanitising + output escaping + boundary neutralising + script-hash CSP); an API race caused 500s (handlers on the event loop). Each has a regression test (`docs/AUDIT.md`).

**What can an attacker still do?** Evade thresholds (slow, small, distributed), hide in TLS, split payloads across TCP segments (no stream reassembly), and cause alerts on look-alike benign automation until tuned. See `docs/ACCURACY.md`.
