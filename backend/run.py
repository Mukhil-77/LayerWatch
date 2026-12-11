#!/usr/bin/env python3
"""LayerWatch launcher.   python run.py --demo     (no privileges needed)

  python run.py --mode live --iface eth0          live capture (needs CAP_NET_RAW / root / Npcap)
  python run.py --mode pcap --pcap capture.pcap   replay a capture
  python run.py --mode securityonion              read Suricata EVE + Zeek logs from /nsm
"""
import argparse, os, shutil
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description="LayerWatch NIDS")
    ap.add_argument("--demo", action="store_true", help="synthetic traffic and staged incidents, no privileges")
    ap.add_argument("--mode", choices=["demo", "live", "pcap", "securityonion", "elastic"])
    ap.add_argument("--iface"); ap.add_argument("--bpf", default=""); ap.add_argument("--pcap"); ap.add_argument("--speed", type=float, default=1.0)
    ap.add_argument("--host", default=os.environ.get("LW_HOST", "127.0.0.1"), help="bind address (default: localhost only)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("LW_PORT", "8000")))
    ap.add_argument("--ssl-cert"); ap.add_argument("--ssl-key")
    a = ap.parse_args()
    mode = "demo" if a.demo else a.mode or os.environ.get("LW_MODE", "demo")
    os.environ["LW_MODE"] = mode
    if a.iface: os.environ["LW_IFACE"] = a.iface
    if a.bpf: os.environ["LW_BPF"] = a.bpf
    os.environ["LW_SPEED"] = str(a.speed)
    if mode == "live" and not os.environ.get("LW_IFACE"):
        ap.error("--iface is required for live capture")
    if a.pcap:
        mode = os.environ["LW_MODE"] = "pcap"
        data = Path(os.environ.get("LW_DATA_DIR", Path(__file__).resolve().parents[1] / "data")) / "pcaps"
        data.mkdir(parents=True, exist_ok=True)
        shutil.copy(a.pcap, data / Path(a.pcap).name)
        os.environ["LW_PCAP"] = Path(a.pcap).name
    import uvicorn
    kw = {"ssl_certfile": a.ssl_cert, "ssl_keyfile": a.ssl_key} if a.ssl_cert else {}
    print(f"LayerWatch ({mode}) on {'https' if kw else 'http'}://{a.host}:{a.port}")
    if mode == "demo":
        print("Demo logins: admin / analyst / viewer, password: demo")
    uvicorn.run("app.main:app", host=a.host, port=a.port, log_level="info", **kw)


if __name__ == "__main__":
    main()
