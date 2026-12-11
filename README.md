# LayerWatch NIDS

A web-based network intrusion detection system: live packet capture, live flows, layered threat detection, alert
management and analytics. It runs **standalone** (its own capture and detection engine, Linux/Windows) or on top of
**Security Onion** (Suricata + Zeek logs), behind one UI that does not know which source is active.

> Monitor only networks you own or are authorised to monitor. LayerWatch contains no attack tooling; the demo
> simulator builds synthetic frames in memory and never transmits a packet.

## Run it in 60 seconds (no privileges)

```bash
cd backend
pip install -r requirements.txt
python run.py --demo            # open http://127.0.0.1:8000   (logins admin / analyst / viewer, password: demo)
```

Docker: `cp .env.example .env && docker compose up --build` (not tested in the build environment; see TESTING.md).

Within ~15 s the demo plays a staged story on repeat: **port scan → SSH brute force → web attacks → DNS tunnelling →
beaconing → large exfiltration → cleartext credentials → ARP spoofing → SYN flood**, and every page fills with data.

## Modes

| Mode | Command | Needs |
|---|---|---|
| Demo | `python run.py --demo` | nothing |
| PCAP replay | `python run.py --pcap capture.pcap` (or upload in the PCAPs page) | nothing |
| Live capture | `python run.py --mode live --iface eth0 [--bpf "not port 22"]` | Linux: root or `CAP_NET_RAW`. Windows: Npcap + `pip install scapy` + Administrator |
| Security Onion | `python run.py --mode securityonion` | read access to `/nsm`, see `docs/SECURITY_ONION.md` |
| Elasticsearch | `LW_ES_URL=... python run.py --mode elastic` | SOC/Elastic credentials (best effort, verify field names) |

Linux without root: `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))`.
If a source cannot start (no privilege, no interface, no Security Onion) LayerWatch **falls back to demo traffic and
shows the reason** instead of failing. Capture runs in its own process; the API runs unprivileged logic only.

Switch source from the UI (Settings → Network, admin only) or `POST /api/source`.

## What is in the box

- **Backend** (`backend/app`): FastAPI + asyncio, JWT auth with roles (admin/analyst/viewer) and an audit log,
  WebSocket feed batched every 200 ms with sampling and drop counters, SQLite (WAL) for alerts/comments/audit/rollups,
  OpenAPI docs at `/docs`.
- **Detection**: 20 detectors (signatures, scans, brute force, floods, DNS tunnelling/DGA, NXDOMAIN spikes, beaconing,
  exfiltration, ARP, DHCP abuse, MAC flooding, VLAN hopping, bogon sources, Teardrop-style fragments, lateral movement,
  cleartext credentials, web attacks, TLS, JA3 blocklist, packet anomalies, threat intel) + an Isolation Forest flow
  anomaly detector with per-alert top features. Every detector has a name, a MITRE technique, severity logic, thresholds you can edit in
  Settings, and a test. See `docs/TESTING.md` for exactly what is and is not covered.
- **Alert scoring** (`app/scoring.py`): `base(severity) × asset criticality × threat-intel × (0.5 + 0.5 × confidence)`,
  capped at 100, banded into Critical ≥ 85, High ≥ 65, Medium ≥ 40, Low ≥ 20. Incidents are aggregated: a 5,000-probe scan
  is one incident, not 5,000 alerts.
- **Community ID v1** on every packet/flow, verified against the published test vectors, so Suricata alerts, Zeek
  conns and standalone packets correlate.
- **Safety**: credentials are masked *before* storage (FTP/POP3/IMAP `PASS`, HTTP `Authorization`, `password=`); packet
  payload is escaped before display; display filters use a whitelist parser (no `eval`); CSV export neutralises
  formula injection; uploads are extension- and size-checked with sanitised names; login is rate-limited;
  active response is **off by default**, dry-run first, never-block list, no shell.
- **Frontend** (`frontend/index.html`, served by the API): a single-file app. Opened by itself it runs on built-in
  sample data; served by the API it uses live data.

## Layout

```
backend/app/        main.py (API)  hub.py (pipeline)  parse.py  frames.py  community_id.py  scoring.py
  detect/           behaviour.py  rules.py (YAML + Suricata subset)  intel.py
  sources/          simulator.py  pcap.py  live.py  securityonion.py  elastic.py
  rolling.py (rolling PCAP)  scheduler.py (scheduled PDF reports)  notify.py (webhook/Slack/Telegram/SMTP)
  ml/               anomaly.py (Isolation Forest)  train.py (supervised, CICIDS-style CSV)
backend/tests/      174 tests     backend/rules/default.yml     backend/scripts/update_intel.py
frontend/index.html docs/        Dockerfile  docker-compose.yml  .env.example
```

## Deploy on Vercel

Vercel cannot run the live sensor (no packet capture, WebSockets or background jobs), so the Vercel package is the **dashboard plus a
stateless analyzer**: upload a `.pcap`/`.pcapng` (up to 4 MB) and the same detection engine returns real alerts, flows, hosts, hunt and
analytics. Build and deploy:

```bash
python deploy/make_vercel.py          # writes ./vercel (also shipped pre-built as layerwatch-vercel.zip)
cd vercel && npx vercel --prod
```
Set `LW_ANALYZE_TOKEN` in Vercel so strangers cannot use your function. To show **live** data instead, run the full backend elsewhere (Docker/VPS)
and build with `--api https://your-sensor` (set `LW_CORS_ORIGINS` on the backend). Full guide, limits and what was/was not tested: `docs/VERCEL.md`.
Try it locally first: `python deploy/vercel_local.py vercel 8130`.

## Operations features

- **Time range** on Overview uses real per-minute rollups (`GET /api/history`); **Hunt** saved queries persist per user;
  **Reports** has a real scheduler (hourly/daily/weekly/monthly, UTC) that writes PDFs to `data/reports/` and e-mails them when
  SMTP is configured; **Rolling PCAP** (Settings → Network, off by default) rotates by size/time and keeps the newest N files;
  **Notifications** (Settings → Notifications): SMTP e-mail, Slack, generic webhook, a test button, and an optional sound for
  Critical alerts in the browser. The SMTP password is read only from `LW_SMTP_PASS`.
- **Detection settings** list every detector with an on/off switch and every threshold as an editable value (applied immediately).
- **Hosts** shows a coarse passive OS guess from the initial TTL (Unix 64, Windows 128, network gear 255); it is a hint, not fingerprinting.

## Default users and secrets

Demo mode seeds `admin`, `analyst`, `viewer` with `LW_DEMO_PASSWORD` (default `demo`). In every other mode passwords come
from `LW_ADMIN_PASSWORD` etc., or are generated and printed once in the log. The JWT key is generated into
`data/secret.key` (mode 0600). Bind address defaults to `127.0.0.1`; for remote use put a TLS reverse proxy in front or
pass `--ssl-cert/--ssl-key` (HTTPS flags exist but were not tested).

## Quality, security and accuracy: read these

- `docs/ACCURACY.md`: how the analysis works and **measured** detection results: 34/34 plain attacks, 8/15 deliberately evasive variants,
  and, out of the box, 8 of 18 benign look-alike scenarios (backups, polling agents, CI jobs, scanners, NAT gateways) raise a
  medium-or-higher alert until you add trusted sources or suppress rules (0/18 after one entry each). Real-world precision/recall is
  **unknown until measured on your traffic**; the page says how.
- `docs/AUDIT.md`: the security/robustness audit: a stored-XSS hole, a one-packet capture crash, unbounded memory growth, an API race
  and six smaller issues were found, fixed and pinned with regression tests.

## Known limits (read before the viva)

See `docs/TESTING.md → Not implemented / not verified`. Highlights: no certificate-validity checks (self-signed/expired) or Tor/VPN detection;
 the supervised classifier has not been run on a real dataset; real SMTP, Docker, Windows capture and a live Security Onion box were not available to test.
Also: single-process Python is measured at ~10k pps on one
core for benign traffic with all 20 detectors (your machine will differ); beyond a few thousand pps on real links use
Suricata/Zeek in Security Onion mode. Standalone detection is heuristic and will produce false positives on unusual
networks; tune thresholds in Settings. Report schedules use fixed UTC hours.

## Defaults chosen (recorded as requested)

Ring buffer 20,000 packets; flow idle timeout 180 s; incident dedupe window 300 s; WebSocket batch 200 ms, max 150 packets
per batch (excess sampled and counted); JWT lifetime 8 h; SQLite instead of DuckDB; detectors work on packet time so PCAP
replay behaves like live traffic at any speed.
