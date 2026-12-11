"""Optional active response. OFF by default; dry-run first; explicit confirmation; never-block list; audit-logged.
Commands are argument lists executed WITHOUT a shell, with the IP validated by `ipaddress`."""
import ipaddress, shutil, subprocess, sys


class ResponseError(Exception):
    pass


def plan_block(ip: str, never: list[str]) -> list[list[str]]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise ResponseError("Not a valid IP address")
    if str(addr) in {str(ipaddress.ip_address(n)) for n in never}:
        raise ResponseError(f"{ip} is on the never-block list")
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        raise ResponseError("Refusing to block a loopback, unspecified or multicast address")
    a = str(addr)
    if sys.platform.startswith("win"):
        return [["netsh", "advfirewall", "firewall", "add", "rule", f"name=LayerWatch block {a}", "dir=in", "action=block", f"remoteip={a}"]]
    if shutil.which("nft"):
        fam = "ip6" if addr.version == 6 else "ip"
        return [["nft", "add", "rule", "inet", "filter", "input", fam, "saddr", a, "drop"]]
    return [["iptables" if addr.version == 4 else "ip6tables", "-I", "INPUT", "-s", a, "-j", "DROP"]]


def execute(cmds: list[list[str]]) -> list[dict]:
    out = []
    for c in cmds:
        r = subprocess.run(c, capture_output=True, text=True, timeout=10, shell=False)
        out.append({"cmd": c, "rc": r.returncode, "stderr": r.stderr[-300:]})
    return out
