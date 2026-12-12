"""Command-line front-end for the same four tools (works without Tkinter / a display)."""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time

from . import __version__, firewall, monitor, scanner, sniffer


def cmd_monitor(a) -> int:
    mon = monitor.BandwidthMonitor(a.iface)
    n = 0
    try:
        while a.count == 0 or n < a.count:
            time.sleep(a.interval)
            s = mon.sample()
            st = ", ".join(f"{k}={v}" for k, v in sorted(monitor.tcp_states().items()))
            print(f"{time.strftime('%H:%M:%S')}  up {monitor.human_rate(s['up_bps']):>11}  "
                  f"down {monitor.human_rate(s['down_bps']):>11}  pkts out/in {s['pkts_sent']}/{s['pkts_recv']} per s  "
                  f"total {monitor.human_size(s['total_sent'])} / {monitor.human_size(s['total_recv'])}"
                  + (f"  TCP[{st}]" if st else ""))
            n += 1
    except KeyboardInterrupt:
        pass
    return 0


def cmd_scan(a) -> int:
    try:
        ports = scanner.parse_ports(a.ports)
        res = scanner.scan(a.host, ports, a.timeout, a.threads,
                           on_open=None if a.json else lambda r: print(f"[OPEN] {r['port']:<6}{r['service']:<14}{r['banner']}"))
    except (ValueError, socket.gaierror) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"\n{len(res['open'])} open of {res['scanned']} ports on {res['ip']} in {res['elapsed']}s")
    return 0


def cmd_sniff(a) -> int:
    frames, seen, err = [], [0], []

    def on_packet(p):
        seen[0] += 1
        frames.append((p["ts"], p["raw"]))
        print(f"{p['time']} {p['proto']:<7}{p['src']} -> {p['dst']}  len={p['len']}  {p['info']}")

    s = sniffer.PacketSniffer(a.iface, on_packet, err.append, a.proto, a.contains or "")
    s.start()
    end = time.time() + a.duration if a.duration else None
    try:
        while s.is_alive() and (not a.count or seen[0] < a.count) and (end is None or time.time() < end):
            time.sleep(0.1)
    except KeyboardInterrupt:
        pass
    s.stop()
    s.join(2)
    if err:
        print(f"error: {err[0]}", file=sys.stderr)
        return 1
    if a.write:
        sniffer.write_pcap(a.write, frames)
        print(f"saved {len(frames)} packets to {a.write}", file=sys.stderr)
    return 0


def _parse_rule(text: str) -> firewall.Rule:
    """'BLOCK TCP 23 src=10.0.0.0/8 dst=...'  (port may be 'any')"""
    parts = text.split()
    if len(parts) < 2:
        raise ValueError(f"bad rule '{text}' (use: ACTION PROTO [PORT] [src=CIDR] [dst=CIDR])")
    kw = dict(p.split("=", 1) for p in parts[2:] if "=" in p)
    pos = [p for p in parts[2:] if "=" not in p]
    port = int(pos[0]) if pos and pos[0].lower() != "any" else None
    return firewall.Rule(parts[0], parts[1], port, kw.get("src"), kw.get("dst")).validate()


def cmd_firewall(a) -> int:
    try:
        if a.load:
            with open(a.load) as f:
                fw = firewall.FirewallSimulator.from_json(f.read())
        else:
            fw = firewall.FirewallSimulator([] if a.empty else None)
        if a.policy:
            fw.default_policy = a.policy
        for r in a.rule or []:
            fw.add(_parse_rule(r))
        for i, r in enumerate(fw.rules, 1):
            print(f"#{i}: {r.describe()}", file=sys.stderr)
        for t in a.test or []:
            src, dst, proto, port = t.split()
            print("\n".join(fw.send_packet(src, dst, proto, None if port == "any" else int(port))))
        out = {"iptables": fw.export_iptables, "nft": fw.export_nft}.get(a.export)
        if out:
            print(out(not a.no_baseline), end="")
        elif a.export == "json":
            print(fw.to_json())
        if a.save:
            with open(a.save, "w") as f:
                f.write(fw.to_json())
    except (ValueError, OSError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="main.py", description="All-in-One Network Toolkit (no args = GUI)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd")

    m = sub.add_parser("monitor", help="live bandwidth / TCP state monitor")
    m.add_argument("-i", "--iface")
    m.add_argument("-n", "--interval", type=float, default=1.0)
    m.add_argument("-c", "--count", type=int, default=0, help="samples, 0 = forever")
    m.set_defaults(fn=cmd_monitor)

    s = sub.add_parser("scan", help="TCP connect port scan (authorised targets only)")
    s.add_argument("host")
    s.add_argument("-p", "--ports", default="1-1024", help="e.g. 1-1024,8080 or 'top'")
    s.add_argument("-t", "--timeout", type=float, default=1.0)
    s.add_argument("--threads", type=int, default=200)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scan)

    k = sub.add_parser("sniff", help="packet sniffer (Linux, root)")
    k.add_argument("-i", "--iface")
    k.add_argument("--proto", choices=["TCP", "UDP", "ICMP", "ICMPv6", "ARP"])
    k.add_argument("--contains", help="text to look for in addresses / info")
    k.add_argument("-c", "--count", type=int, default=0)
    k.add_argument("-d", "--duration", type=float, default=0)
    k.add_argument("-w", "--write", metavar="FILE.pcap")
    k.set_defaults(fn=cmd_sniff)

    f = sub.add_parser("firewall", help="build / test / export firewall rules")
    f.add_argument("--load", metavar="rules.json")
    f.add_argument("--empty", action="store_true", help="start without the repo's default rules")
    f.add_argument("--policy", choices=["ALLOW", "BLOCK"], type=str.upper, help="default policy")
    f.add_argument("-r", "--rule", action="append", metavar="'ACTION PROTO [PORT] [src=CIDR] [dst=CIDR]'")
    f.add_argument("--test", action="append", metavar="'SRC DST PROTO PORT'", help="simulate a packet")
    f.add_argument("--export", choices=["iptables", "nft", "json"])
    f.add_argument("--no-baseline", action="store_true", help="omit loopback/established rules in exports")
    f.add_argument("--save", metavar="rules.json")
    f.set_defaults(fn=cmd_firewall)
    return p


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    return a.fn(a)
