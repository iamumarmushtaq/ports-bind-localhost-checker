"""ports-bind-localhost-checker: find listening services bound to every interface instead of localhost."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import subprocess
import sys

__version__ = "0.1.0"

RISKY = {
    21: "FTP sends passwords in clear text",
    23: "Telnet sends everything in clear text",
    111: "rpcbind leaks RPC service details and is used for DDoS reflection",
    135: "Windows RPC endpoint mapper",
    139: "NetBIOS/SMB file sharing",
    445: "SMB file sharing, a common worm target",
    1433: "Microsoft SQL Server",
    1521: "Oracle database listener",
    2049: "NFS file shares",
    2375: "Docker API without TLS gives root on the host",
    2379: "etcd holds cluster secrets",
    3000: "dev server (Node, Grafana and others) not meant for the internet",
    3306: "MySQL/MariaDB database",
    3389: "Remote Desktop, a top brute-force target",
    5000: "dev server (Flask and others) not meant for the internet",
    5432: "PostgreSQL database",
    5601: "Kibana dashboard",
    5900: "VNC remote desktop, often weak passwords",
    5984: "CouchDB database",
    6379: "Redis often runs without a password",
    8000: "dev server (Django, http.server) not meant for the internet",
    8080: "dev or admin HTTP server, often unauthenticated",
    8086: "InfluxDB database",
    8888: "Jupyter notebook can run arbitrary code",
    9090: "Prometheus or admin console",
    9229: "Node.js inspector allows remote code execution",
    9200: "Elasticsearch REST API, often without auth",
    9300: "Elasticsearch cluster transport",
    10250: "Kubernetes kubelet API",
    11211: "Memcached has no auth and amplifies UDP DDoS",
    15672: "RabbitMQ management UI",
    27017: "MongoDB database",
}
DEFAULT_OK_UDP = {68: "DHCP client", 546: "DHCPv6 client", 5353: "mDNS / Bonjour discovery"}
PROTO = re.compile(r"^(tcp|udp|raw)(4|6|46)?$", re.I)
LISTEN_STATES = {"LISTEN", "LISTENING"}
UDP_STATES = {"UNCONN", ""}
WILDCARD = {"0.0.0.0", "::", "*", "::ffff:0.0.0.0", "0:0:0:0:0:0:0:0"}


def split_addr(token: str) -> tuple[str, str] | None:
    """Split 'host:port', '[v6]:port', 'host.port' (BSD/macOS) into (host, port)."""
    m = re.fullmatch(r"\[(.*)\]:(\d+|\*)", token)
    if m:
        return m.group(1), m.group(2)
    for sep in (":", "."):
        host, s, port = token.rpartition(sep)
        if s and (port.isdigit() or port == "*") and host:
            return host, port
    return None


def classify(host: str) -> str:
    """'all' for wildcard binds, 'loopback' for 127.0.0.0/8 and ::1, else 'address'."""
    host = host.split("%", 1)[0].strip("[]")
    if host in WILDCARD:
        return "all"
    if host == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "address"
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip.is_unspecified:
        return "all"
    return "loopback" if ip.is_loopback else "address"


def _process(tokens: list[str]) -> str:
    rest = " ".join(tokens)
    names = re.findall(r'\(\("([^"]+)"', rest) or re.findall(r'"([^"]+)",pid=', rest)
    if names:
        return ",".join(dict.fromkeys(names))
    for t in reversed(tokens):
        m = re.fullmatch(r"\d+/(.+)", t)
        if m:
            return m.group(1)
    if tokens and tokens[-1].isdigit():
        return f"pid {tokens[-1]}"
    return ""


def parse(text: str) -> tuple[str, list[dict]]:
    """Return (format, listening sockets) from saved ss or netstat output."""
    fmt = "unknown"
    if "Netid" in text or "users:((" in text or re.search(r"^\s*State\s+Recv-Q", text, re.M):
        fmt = "ss"
    elif re.search(r"^(tcp|udp)(4|46)\s", text, re.M):
        fmt = "netstat (macOS/BSD)"
    elif "PID/Program" in text or re.search(r"^(tcp|udp)6?\s+\d+\s+\d+\s+\S+:\S+", text, re.M):
        fmt = "netstat (Linux)"
    elif re.search(r"^\s*(TCP|UDP)\s+\S+:\S+\s+\S+", text, re.M):
        fmt = "netstat (Windows)"
    sockets = []
    for no, line in enumerate(text.splitlines(), 1):
        tokens = line.split()
        if not tokens:
            continue
        proto = ""
        if PROTO.match(tokens[0]):
            proto = tokens[0].lower()
        elif tokens[0] in ("LISTEN", "UNCONN"):
            proto = "tcp" if tokens[0] == "LISTEN" else "udp"
        else:
            continue
        addrs = [(i, split_addr(t)) for i, t in enumerate(tokens[1:], 1)]
        addrs = [(i, a) for i, a in addrs if a]
        if len(addrs) < 2:
            continue
        (li, (host, port)), (pi, (phost, pport)) = addrs[0], addrs[1]
        states = [t for t in tokens if t.isupper() and t.isalpha() and t not in ("TCP", "UDP")]
        state = states[0] if states else ""
        base = re.sub(r"\d+$", "", proto)
        if base == "tcp" and state not in LISTEN_STATES:
            continue
        if base == "udp":
            if state not in UDP_STATES or pport not in ("*", "0"):
                continue
        if port == "*":
            continue
        family = ("ipv6" if ":" in host or proto.endswith("6") else
                  "ipv4+ipv6" if host == "*" and not proto.endswith("4") or proto.endswith("46") else "ipv4")
        sockets.append({"line": no, "proto": base, "family": family, "host": host, "port": int(port),
                        "bind": classify(host), "process": _process(tokens[pi + 1:])})
    return fmt, sockets


def evaluate(sockets: list[dict], allow: set[int]) -> list[dict]:
    for s in sockets:
        s["risk"] = RISKY.get(s["port"], "")
        if s["bind"] == "all" and s["proto"] == "udp" and s["port"] in DEFAULT_OK_UDP and s["port"] not in allow:
            s["status"], s["risk"] = "allowed", DEFAULT_OK_UDP[s["port"]] + " (allowed by default)"
        elif s["bind"] == "all":
            s["status"] = "allowed" if s["port"] in allow else "EXPOSED"
        elif s["bind"] == "loopback":
            s["status"] = "local only"
        else:
            s["status"] = "one address"
    return sockets


def _ports(value: str) -> set[int]:
    out = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit() or not 0 < int(part) < 65536:
            raise argparse.ArgumentTypeError(f"not a port number: {part!r}")
        out.add(int(part))
    return out


def render(fmt: str, source: str, sockets: list[dict]) -> str:
    out = [f"{source}: {len(sockets)} listening sockets (format: {fmt})", ""]
    if not sockets:
        return "\n".join(out + ["  none found"])
    hw = max(len(s["host"]) for s in sockets)
    pw = max([len(s["process"]) for s in sockets] + [7])
    out.append(f"  {'STATUS':<11} {'PROTO':<5} {'ADDRESS':<{hw}}  {'PORT':>5}  {'PROCESS':<{pw}}  NOTE")
    order = {"EXPOSED": 0, "allowed": 1, "one address": 2, "local only": 3}
    for s in sorted(sockets, key=lambda s: (order[s["status"]], s["port"], s["family"])):
        mark = "!" if s["status"] == "EXPOSED" else " "
        note = s["risk"] if s["status"] in ("EXPOSED", "allowed") else ""
        if s["status"] == "EXPOSED" and not note:
            note = "reachable on every interface"
        out.append(f"{mark} {s['status']:<11} {s['proto']:<5} {s['host']:<{hw}}  {s['port']:>5}  "
                   f"{s['process'] or '-':<{pw}}  {note}".rstrip())
    exposed = sorted({s["port"] for s in sockets if s["status"] == "EXPOSED"})
    allowed = sorted({s["port"] for s in sockets if s["status"] == "allowed"})
    local = sorted({s["port"] for s in sockets if s["status"] == "local only"})
    out += ["", f"Exposed on all interfaces: {', '.join(map(str, exposed)) or 'none'}"
                f" | allowed: {', '.join(map(str, allowed)) or 'none'}"
                f" | local only: {', '.join(map(str, local)) or 'none'}"]
    if exposed:
        out.append("Fix: bind these to 127.0.0.1 / ::1, put them behind a firewall rule, or pass --allow if intended.")
    return "\n".join(out)


def live_output() -> str:
    """Run `ss -tulpn` on this machine only."""
    exe = shutil.which("ss")
    if not exe:
        raise OSError("`ss` was not found on this machine; save `netstat -an` output to a file instead")
    return subprocess.run([exe, "-tulpn"], capture_output=True, text=True, check=True, timeout=20).stdout


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ports-bind-localhost-checker", description=__doc__)
    p.add_argument("file", nargs="?", help="saved `ss -tulpn` or `netstat -an` output, or - for stdin")
    p.add_argument("--live", action="store_true", help="run `ss -tulpn` on this machine instead of reading a file")
    p.add_argument("--allow", type=_ports, action="append", default=[], metavar="PORT[,PORT]",
                   help="ports that are meant to be public, e.g. 22,80,443")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    if bool(a.file) == a.live:
        print("ports-bind-localhost-checker: give exactly one input: a file, - for stdin, or --live", file=sys.stderr)
        return 2
    try:
        if a.live:
            text, source = live_output(), "ss -tulpn (live)"
        elif a.file == "-":
            text, source = sys.stdin.read(), "stdin"
        else:
            with open(a.file, encoding="utf-8", errors="replace") as fh:
                text, source = fh.read(), a.file
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"ports-bind-localhost-checker: {exc}", file=sys.stderr)
        return 2
    allow = set().union(*a.allow) if a.allow else set()
    fmt, sockets = parse(text)
    evaluate(sockets, allow)
    if not sockets and fmt == "unknown":
        print("ports-bind-localhost-checker: no ss or netstat socket lines found in the input", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps({"source": source, "format": fmt, "allow": sorted(allow), "sockets": sockets}, indent=2))
    else:
        print(render(fmt, source, sockets))
    return 1 if any(s["status"] == "EXPOSED" for s in sockets) else 0


if __name__ == "__main__":
    raise SystemExit(main())
