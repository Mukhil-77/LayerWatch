#!/usr/bin/env python3
"""Download public blocklists into data/intel/<feed>.txt (run from cron; the API reloads them on restart or POST /api/intel/reload).

Feeds (verify the URLs and their terms of use before relying on them):
  feodo   https://feodotracker.abuse.ch/downloads/ipblocklist.txt     (botnet C2 IPs)
  et      https://rules.emergingthreats.net/blockrules/compromised-ips.txt
Add your own list as data/intel/custom.txt (one IP or domain per line, # for comments).
"""
import sys
from pathlib import Path
import httpx

FEEDS = {"feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
         "et": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"}
OUT = Path(__file__).resolve().parents[2] / "data" / "intel"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    rc = 0
    for name, url in FEEDS.items():
        try:
            r = httpx.get(url, timeout=30, follow_redirects=True)
            r.raise_for_status()
            lines = [ln.strip() for ln in r.text.splitlines() if ln.strip() and not ln.startswith("#")]
            (OUT / f"{name}.txt").write_text("\n".join(lines) + "\n")
            print(f"{name}: {len(lines)} indicators")
        except Exception as e:
            print(f"{name}: failed ({e})", file=sys.stderr); rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
