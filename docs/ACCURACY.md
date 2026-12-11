# How the analysis works, and how accurate it is

## How a packet becomes an alert

1. **Capture / ingest.** Frames come from a live interface (separate process), a PCAP, the demo simulator, or Suricata/Zeek logs.
   Credentials are masked in the raw bytes *before* anything else sees them.
2. **Parse** (`parse.py`, dpkt). Ethernet/VLAN, IPv4/IPv6, TCP/UDP/ICMP/ARP, then DNS, HTTP (request line, headers, body), TLS
   ClientHello (version, SNI, JA3), DHCP. Every packet gets a **Community ID**. Parsing never raises: hostile input yields "no packet".
3. **Flow and host tracking.** Packets are grouped into flows by Community ID (state, bytes, duration); internal hosts are inventoried.
4. **Detectors** (20, `detect/`). Each keeps sliding windows over *packet time* and returns *findings*. Four kinds:
   - **Signatures:** YAML rules and imported Suricata rules (content / pcre / flags / ports).
   - **Threshold and rate:** scans, brute force, floods, NXDOMAIN spikes, MAC flooding, DHCP starvation.
   - **Statistical:** DNS-label entropy, beacon timing regularity (coefficient of variation), exfiltration volume.
   - **Stateful / baseline:** ARP IP-to-MAC table, rogue DHCP server, lateral-movement pairs learned in the first 120 s, TCP
     handshake completion (flash crowd vs half-open flood), DNS question/answer matching (unsolicited amplification).
   - **Intel:** IP / domain / JA3 blocklists.
5. **Incident building** (`hub.finding`). Findings merge into one incident per (detector, source, destination, name) within 300 s,
   so a 5,000-packet scan is one incident. New incidents per detector are rate-limited (alert-storm control).
6. **Scoring.** `score = base(severity) x asset criticality x intel x (0.5 + 0.5 x confidence)`, banded Critical >= 85, High >= 65,
   Medium >= 40, Low >= 20. A critical asset can raise a High rule to Critical; the factors are stored in the alert evidence.
7. **ML (optional).** An Isolation Forest learns this sensor's normal flows and flags unusual ones with their top contributing features.
   It has **no measured accuracy**: it is unvalidated on real traffic. A supervised trainer exists but has not been run on CIC-IDS2017.

## What "accurate" means here, and what was measured

Accuracy of an IDS cannot be stated as one number: it depends on your network. `backend/eval/evaluate.py` measures how these
detectors behave on **67 labelled synthetic scenarios**: 49 attacks (plain and deliberately evasive) and 18 benign
look-alikes (backups, polling agents, CI jobs, scanners, NAT gateways...). The scenarios are built by me with the same frame builders
as the tests. **They show behaviour on known patterns; they are not a measurement of real-world detection or false-positive rates.**
`tests/test_accuracy.py` pins these results so this document cannot drift from the code.

| Measure | Result |
|---|---|
| Plain attacks detected | **34 / 34** |
| Evasive variants detected | **8 / 15** (0 / 15 before hardening) |
| Benign look-alikes raising a medium-or-higher alert, default settings | **8 / 18** |
| Same scenarios after adding one trusted-source or suppress rule per known-good system | **0 / 18** |
| Normal mixed traffic, 5 min (HTTPS, DNS, HTTP, ICMP, ARP, SMB) | 0 alerts |
| Median / worst time to detect (packet time) | 1.0 s / 708 s (low-and-slow brute force needs ~12 min of evidence) |

**Read this honestly.** The benign set is *adversarial on purpose*: it is full of things that look like attacks, so the 8 / 18 is not a
base rate for ordinary traffic (the plain normal-traffic scenarios are quiet). But it does show that **out of the box the behavioural
detectors will alert on legitimate automation**: polling agents look like beacons, backups look like exfiltration, CI looks like brute
force, scanners look like scanners, a NAT gateway looks like a scanner. Expect to spend your first days reviewing alerts and adding
trusted sources or suppress rules (Settings -> Network -> Trusted sources; per-incident suppress). Precision on a real network is unknown
until you measure it (see the end of this page).

### Attack scenarios

| ID | Scenario | Kind | Result | Time to detect |
|---|---|---|---|---|
| R1 | SYN scan, 1000 ports in 10 s | plain | **detected** | 0.3 s |
| R2 | SYN scan, 5 ports/s for 40 s | plain | **detected** | 5.8 s |
| R3 | slow scan, 1 port / 5 s | evasive | **detected** | 495.0 s |
| R4 | short scan, 25 ports only | evasive | missed | - |
| R5 | host sweep, 100 hosts on 445 | plain | **detected** | 1.0 s |
| R6 | distributed scan, 40 sources x 5 ports | evasive | missed | - |
| R7 | NULL scan, 400 ports | plain | **detected** | 0.3 s |
| C1 | SSH brute force, 40 attempts in 16 s | plain | **detected** | 3.6 s |
| C2 | low-and-slow SSH, 1 attempt / 12 s for 20 min | evasive | **detected** | 708.0 s |
| C3 | distributed SSH, 30 sources x 3 | evasive | **detected** | 7.8 s |
| C4 | FTP brute force, 25 attempts | plain | **detected** | 4.5 s |
| C5 | RDP brute force, 30 attempts | plain | **detected** | 9.0 s |
| C6 | HTTP login brute force, 30 POSTs | plain | **detected** | 9.0 s |
| D1 | SYN flood, 3000 spoofed SYNs in 6 s | plain | **detected** | 0.6 s |
| D2 | SYN flood at 100 SYN/s | plain | **detected** | 3.0 s |
| D3 | slow SYN flood, 40 SYN/s | evasive | missed | - |
| D4 | UDP flood, 800 pkts | plain | **detected** | 1.0 s |
| D5 | ICMP flood, 400 echo requests | plain | **detected** | 0.4 s |
| D6 | DNS amplification, 60 large responses | plain | **detected** | 1.5 s |
| N1 | DNS tunnel, 30-char base32 labels | plain | **detected** | 2.0 s |
| N2 | DNS tunnel, 12-char labels | evasive | **detected** | 29.5 s |
| N3 | DNS tunnel, dictionary-word labels | evasive | missed | - |
| N4 | DGA, 40 NXDOMAIN answers in 40 s | plain | **detected** | 19.0 s |
| E1 | beacon every 30 s +-1 s, 20 events | plain | **detected** | 210.7 s |
| E2 | beacon every 60 s with 40% jitter | evasive | missed | - |
| E3 | exfiltration, 40 MB in 60 s | plain | **detected** | 41.3 s |
| E4 | slow exfiltration, 15 MB over 4 min | evasive | missed | - |
| W1 | SQLi, plain | plain | **detected** | 0.0 s |
| W2 | SQLi, URL-encoded | plain | **detected** | 0.0 s |
| W3 | SQLi, double URL-encoded | evasive | **detected** | 0.0 s |
| W4 | SQLi, comment-padded keywords | evasive | **detected** | 0.0 s |
| W5 | SQLi, mixed case | plain | **detected** | 0.0 s |
| W6 | XSS | plain | **detected** | 0.0 s |
| W7 | path traversal, encoded slashes | plain | **detected** | 0.0 s |
| W8 | path traversal, double-encoded | evasive | **detected** | 0.0 s |
| W9 | Log4Shell plain | plain | **detected** | 0.0 s |
| W10 | Log4Shell obfuscated | plain | **detected** | 0.0 s |
| W11 | SQLi in POST body | plain | **detected** | 0.0 s |
| W12 | SQLi in a Referer header | evasive | **detected** | 0.0 s |
| W13 | SQLi inside TLS (encrypted) | evasive | missed | - |
| L1 | ARP spoofing | plain | **detected** | 5.0 s |
| L2 | rogue DHCP server | plain | **detected** | 5.0 s |
| L3 | VLAN double tagging | plain | **detected** | 0.0 s |
| L4 | MAC flooding, 300 MACs in 3 s | plain | **detected** | 2.0 s |
| L5 | Teardrop-style fragments | plain | **detected** | 0.1 s |
| L6 | DHCP starvation, 50 MACs | plain | **detected** | 2.9 s |
| O1 | cleartext FTP login | plain | **detected** | 0.0 s |
| O3 | legacy device negotiating TLS 1.0 (policy finding) | plain | **detected** | 0.0 s |
| O2 | lateral movement, new RDP pair after baseline | plain | **detected** | 201.0 s |

### Benign scenarios

| ID | Benign scenario | Default settings | After one trusted/suppress entry |
|---|---|---|---|
| B1 | 5 min of normal mixed traffic (HTTPS, DNS, HTTP, ICMP, ARP, SMB) | quiet | quiet |
| B2 | NTP polling every 64 s | quiet | quiet |
| B3 | software-update check every 300 s +-1 s (HTTPS) | **alerts**: Beaconing: periodic outbound connections | quiet |
| B4 | monitoring-agent heartbeat every 30 s +-0.5 s | **alerts**: Beaconing: periodic outbound connections | quiet |
| B5 | authorised cloud backup, 300 MB upload | **alerts**: Large outbound transfer to external host | quiet |
| B6 | CI pipeline: 15 SSH logins / min to one build host | **alerts**: SSH brute force | quiet |
| B7 | Ansible: one SSH connection to each of 40 hosts | **alerts**: SYN host sweep | quiet |
| B8 | web browsing: 400 normal HTTP GETs | quiet | quiet |
| B9 | 300 normal DNS lookups + 6 typo NXDOMAIN | quiet | quiet |
| B10 | HA failover: gateway IP moves to a new MAC once | **alerts**: ARP spoofing: 10.0.0.1 changed MAC | quiet |
| B11 | 500 MB inbound download from a CDN | quiet | quiet |
| B12 | file-server use: 40 SMB connections / min | quiet | quiet |
| B13 | 20 DHCP clients renew within 10 s | quiet | quiet |
| B14 | busy resolver client: 35 large DNSSEC answers in 10 s | quiet | quiet |
| B15 | flash crowd: 400 real clients open :80 in 5 s | low-severity note: High SYN rate with completed handshakes (flash crowd or conn | note only |
| B16 | busy NAT gateway: connects to 200 hosts in 10 s | **alerts**: SYN host sweep | quiet |
| B17 | authorised internal vulnerability scan, 3000 ports | **alerts**: SYN port scan | quiet |
| B19 | stable internal admin pairs after baseline | quiet | quiet |

## Why the misses happen (these are limits, not bugs)

- **Thresholds are the trade-off.** A scan of 25 ports (threshold 30), a 40 SYN/s flood (threshold 300 per 5 s), a 15 MB exfiltration
  (threshold 20 MB) or a beacon with 40 % jitter (limit 12 %) is below the line by definition. Lowering a threshold catches it and
  raises false positives; the thresholds are editable in Settings -> Detection and apply immediately.
- **Distributed attacks** split across many sources look like normal clients to any per-source rule. Brute force has a distributed
  tier; scans do not.
- **Encrypted traffic is invisible.** SQL injection inside TLS is not seen (no TLS interception). Only metadata (SNI, JA3, sizes, timing) is.
- **Low-entropy DNS tunnels** (dictionary words) pass an entropy test; only the unique-subdomain rate can catch them, and only above 60 per minute.
- **Heuristics lag.** Slow scans and low-and-slow brute force are caught only after enough evidence accumulates (minutes).
- **Signatures only know what they were given.** The 7 shipped YAML rules are examples; in Security Onion mode Suricata's ET Open rules do the signature work.
- **Web detection is regex-based**, after URL-decoding (three rounds), comment stripping, and header scanning. A determined attacker
  can still obfuscate past a regex (e.g. unusual encodings, fragmentation across TCP segments: payloads are matched per packet, not reassembled).
- **No TCP stream reassembly.** An attack string split across two packets is not matched.
- **IPv6 hosts are never treated as internal** (HOME_NET is IPv4).

## What hardening changed (from this evaluation)

Beacon incident names no longer embed changing statistics (one beacon was creating three duplicate alerts). SYN-flood now compares
handshake completion, so a flash crowd is a low-severity note and a half-open flood stays Critical. DNS amplification counts only
*unsolicited* large answers. New tiers: slow port scan, low-and-slow and distributed brute force, unique-subdomain DNS tunnel rate.
Web attacks are matched after repeated URL-decoding and comment stripping and in all headers, not just the URL.
Trusted-source support for NAT gateways, proxies and authorised scanners.

## Measure it on your own data

1. Collect labelled traffic: a quiet baseline week from *your* network (should alert on nothing you consider normal) and attack PCAPs
   (CIC-IDS2017 / malware-traffic-analysis.net / your own lab replays).
2. Replay with `python run.py --pcap file.pcap` or `app.sources.pcap.ingest_pcap(hub, path)` and compare the alerts with the labels.
3. Report per-detector precision and recall, and alerts per day on the baseline. Tune thresholds and trusted sources, then re-measure.
4. For the ML card: `python -m app.ml.train flows.csv` on a CICFlowMeter-style CSV fills a real confusion matrix, ROC curve and metrics.

Re-run this page's evaluation any time: `cd backend && python eval/evaluate.py` (writes `eval/results.json`).
