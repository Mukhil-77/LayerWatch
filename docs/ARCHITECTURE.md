# Architecture

```mermaid
flowchart LR
  subgraph Sources[Adapters - one interface]
    L[LiveInterfaceSource\nseparate process] --> H
    P[PcapReplaySource] --> H
    S[SimulatorSource demo] --> H
    E[SuricataEve + ZeekLog] --> H
    ES[ElasticsearchSource optional] --> H
  end
  H[Hub: parse -> flow table -> detectors -> alerts] --> DB[(SQLite WAL)]
  H --> WS[WebSocket batches 200 ms\nsampling + drop counters]
  H --> API[FastAPI REST + JWT + roles + audit]
  API --> UI[Browser UI]
  WS --> UI
```

**Hot path.** Raw frames → `redact()` (masks credentials) → `parse_frame()` (dpkt, Community ID) → flow/host update →
each enabled detector (sliding windows over *packet time*) → `Hub.finding()` (suppress, dedupe into incidents, score) →
store + broadcast. Detectors run on packet time so a replayed PCAP behaves like live traffic at any playback speed.

**Source interface.** `Source.run(hub)` and `status()`. Raw sources call `hub.ingest_frame(ts, bytes)`; Security Onion
and Elastic sources call `hub.push(Alert | Flow | event)` so their records go through the same scoring, dedupe, storage
and UI. The UI never knows which source is active; Settings (or `POST /api/source`) switches it at runtime.

**Isolation.** Live capture runs in a separate `spawn`ed process feeding a bounded queue (drops counted). The
API/WebSocket layer cannot block it. On Linux without a BPF filter it uses an AF_PACKET socket (no libpcap); with a
filter, or on Windows/macOS, Scapy (Npcap/libpcap).

**Back-pressure.** Each WebSocket client has a bounded queue (100). When full, the oldest message is dropped and counted.
Packet batches over 150 are evenly sampled; skipped counts show in the Overview/Capture pages.

**Storage.** In-memory ring buffers (packets + raw frames, 20k) for recent data; SQLite WAL for alerts, comments, audit,
users and per-minute rollups. Mutable rules live in `data/rules.yml` (a copy of the shipped template).

**Scoring.** See `app/scoring.py` (documented formula). **Dedupe key:** `(detector, src, dst, name)` within 300 s;
a Resolved/False-positive incident does not swallow new activity.

**Background tasks.** One metrics loop (1 s: per-second series, per-minute rollups, store flush, notifications), one
WebSocket broadcast loop (200 ms), and a scheduler loop (30 s) that runs due report schedules (`scheduler.last_due`) and e-mails
the PDF when SMTP is configured. Optional rolling PCAP recording writes redacted frames with size/time rotation and retention.

**Resilience and safety properties.** `parse_frame` never raises and `ingest_frame` isolates failures, so one malformed packet cannot stop
capture. Every attacker-growable table is bounded (detector `bounded` tables, host/flow/event/alert caps, a 2 KB snaplen for the raw ring);
new incidents are rate-limited per detector (alert-storm control) and old alerts are pruned (`retention_days`). All API handlers run on the
event-loop thread, serialised with ingestion. Alert text is sanitised on the server, escaped on output and neutralised at the UI boundary, and a
Content-Security-Policy pins the single inline script by hash.
