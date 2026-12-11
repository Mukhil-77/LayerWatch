# Security Onion mode

Target: Security Onion 3.x (Oracle Linux 9). **Verify every path and API against docs.securityonion.net/en/3 on your
box before relying on it**; this guide records what LayerWatch expects, not what was verified on your installation.
LayerWatch's adapters were tested against synthetic EVE/Zeek files (see TESTING.md), not a live Security Onion.

| Data | Expected location | LayerWatch setting |
|---|---|---|
| Suricata EVE JSON | `/nsm/suricata/` (SO 3 may rotate timestamped `eve-*.json`) | `LW_EVE_GLOB=/nsm/suricata/eve*.json` |
| Zeek JSON logs | `/nsm/zeek/logs/current/` (`conn dns http ssl notice`) | `LW_ZEEK_DIR=/nsm/zeek/logs/current` |
| Suricata PCAP | `/nsm/suripcap/` | upload/replay through the PCAPs page, or mount read-only |

Security Onion enables Community ID in both Suricata and Zeek, so a Suricata alert, its Zeek `conn` record and
LayerWatch's own packets share one ID.

**Run LayerWatch on the sensor** (or mount `/nsm` read-only into the container: `docker compose --profile securityonion up`).
`python run.py --mode securityonion`. If `/nsm` is missing LayerWatch falls back to demo traffic and says why.

**Rotation, truncation, restarts.** The tailer tracks inode + offset per file, reads only complete lines, restarts a file
from 0 when its inode changes or it shrinks, picks up new rotated files from their start, and skips existing history at
startup (so it does not replay gigabytes). Unreadable files are reported in `GET /api/source` and never crash the source.

**Least-privilege read access** (do not run LayerWatch as root):
```bash
sudo useradd --system --shell /usr/sbin/nologin layerwatch
sudo setfacl    -m u:layerwatch:rx /nsm /nsm/suricata /nsm/zeek /nsm/zeek/logs /nsm/zeek/logs/current
sudo setfacl -R -m u:layerwatch:rX /nsm/suricata /nsm/zeek/logs
sudo setfacl -R -d -m u:layerwatch:rX /nsm/suricata /nsm/zeek/logs/current    # new/rotated files inherit access
```
Check with `sudo -u layerwatch head -c 200 /nsm/suricata/eve.json`. Some rotated Zeek directories are owned per day; the
default ACL covers `current`.

**Generate a test alert.** From a monitored host: `curl http://testmynids.org/uid/index.html` (triggers the
GPL ATTACK_RESPONSE "id check returned root" signature). Expect an alert with source *Suricata*.

**Elasticsearch / SOC API (optional).** `ElasticsearchSource` polls `LW_ES_INDEX` for alert documents and maps
`rule.name`, `source.ip`, `destination.ip`, `event.severity`, `network.community_id`, `threat.technique.id`.
Index names and field names differ between Security Onion releases. Treat this adapter as a starting point and adjust
`app/sources/elastic.py:map_es_hit` after inspecting a real document.

## Security Onion VM with a monitor interface (VirtualBox / VMware)
1. Give the VM **two NICs**: NIC 1 for management (NAT or host-only), NIC 2 as the sniffing interface.
2. VirtualBox: Settings → Network → Adapter 2 → *Promiscuous Mode: Allow All*, attached to a Host-only/Internal network that the lab VMs also use.
   VMware: set the vSwitch/port group to allow *Promiscuous mode*; on Workstation use a custom VMnet with the "Connect a host virtual adapter" option off.
3. In the SO installer choose NIC 2 as the monitor interface (Standalone install). Confirm with `ip -s link show` that RX counters grow.
4. Lab traffic: generate scans/brute force **only between VMs you own** (e.g. `nmap -sS`, `hydra` against a throw-away target).
