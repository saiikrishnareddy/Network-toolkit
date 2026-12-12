"""Packet sniffer - from repo project 2 (Packet Sniffer).

Keeps the original header parsers (Ethernet / IPv4 / TCP / UDP) and adds
IPv6, ICMP, ARP, a stop switch, protocol filtering and pcap export.
Linux only (AF_PACKET) and needs root.
"""
from __future__ import annotations

import socket
import struct
import threading
import time

ETH_P_ALL = 3
TCP_FLAGS = [(0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U")]
IP_PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


def list_interfaces() -> list:
    try:
        return [n for _, n in socket.if_nameindex()]
    except (OSError, AttributeError):
        return []


# ---- header parsers (same structure as the original project) --------------------
def parse_ethernet_header(data: bytes):
    dest, src, proto = struct.unpack("!6s6sH", data[:14])
    return {"dest": dest.hex(":"), "src": src.hex(":"), "proto": proto}, data[14:]


def parse_ip_header(data: bytes):
    ihl = (data[0] & 0xF) * 4
    iph = struct.unpack("!BBHHHBBH4s4s", data[:20])
    return {"version": data[0] >> 4, "ttl": iph[5], "protocol": iph[6],
            "src": socket.inet_ntoa(iph[8]), "dst": socket.inet_ntoa(iph[9])}, data[ihl:]


def parse_ipv6_header(data: bytes):
    return {"version": 6, "protocol": data[6], "ttl": data[7],
            "src": socket.inet_ntop(socket.AF_INET6, data[8:24]),
            "dst": socket.inet_ntop(socket.AF_INET6, data[24:40])}, data[40:]


def parse_tcp_header(data: bytes):
    t = struct.unpack("!HHLLBBHHH", data[:20])
    flags = "".join(c for bit, c in TCP_FLAGS if t[5] & bit)
    return {"src_port": t[0], "dst_port": t[1], "seq": t[2], "ack": t[3], "flags": flags}


def parse_udp_header(data: bytes):
    u = struct.unpack("!HHHH", data[:8])
    return {"src_port": u[0], "dst_port": u[1], "length": u[2]}


def parse_packet(raw: bytes):
    """Raw frame -> dict for display/filtering, or None if too short/unsupported."""
    if len(raw) < 14:
        return None
    try:
        eth, payload = parse_ethernet_header(raw)
        pkt = {"time": time.strftime("%H:%M:%S"), "len": len(raw), "eth": eth, "ip": None,
               "l4": None, "proto": f"0x{eth['proto']:04x}", "src": eth["src"], "dst": eth["dest"],
               "info": "", "raw": raw}
        if eth["proto"] == 0x0806 and len(payload) >= 28:  # ARP
            op = struct.unpack("!H", payload[6:8])[0]
            pkt.update(proto="ARP", src=socket.inet_ntoa(payload[14:18]),
                       dst=socket.inet_ntoa(payload[24:28]),
                       info={1: "who-has", 2: "is-at"}.get(op, f"op {op}"))
            return pkt
        if eth["proto"] == 0x0800 and len(payload) >= 20:
            ip, payload = parse_ip_header(payload)
        elif eth["proto"] == 0x86DD and len(payload) >= 40:
            ip, payload = parse_ipv6_header(payload)
        else:
            return pkt
        pkt.update(ip=ip, src=ip["src"], dst=ip["dst"], proto=IP_PROTOS.get(ip["protocol"], f"IP/{ip['protocol']}"))
        if ip["protocol"] == 6 and len(payload) >= 20:
            l4 = pkt["l4"] = parse_tcp_header(payload)
            pkt["info"] = f"{l4['src_port']} -> {l4['dst_port']} [{l4['flags']}]"
        elif ip["protocol"] == 17 and len(payload) >= 8:
            l4 = pkt["l4"] = parse_udp_header(payload)
            pkt["info"] = f"{l4['src_port']} -> {l4['dst_port']} len={l4['length']}"
        elif ip["protocol"] in (1, 58) and payload:
            pkt["l4"] = {"type": payload[0]}
            pkt["info"] = f"type {payload[0]}"
        return pkt
    except (struct.error, IndexError):
        return None


def describe(pkt: dict) -> str:
    """Multi-line detail view, like the original GUI's per-packet block."""
    e = pkt["eth"]
    lines = [f"--- Ethernet ---", f"src: {e['src']} -> dst: {e['dest']} | type: {hex(e['proto'])}"]
    if pkt["ip"]:
        ip = pkt["ip"]
        lines += ["--- IP ---", f"IPv{ip['version']}: {ip['src']} -> {ip['dst']} | protocol: {ip['protocol']} | ttl: {ip['ttl']}"]
    if pkt["l4"]:
        lines += [f"--- {pkt['proto']} ---"] + [f"{k}: {v}" for k, v in pkt["l4"].items()]
    lines.append(f"length: {pkt['len']} bytes")
    return "\n".join(lines)


def matches(pkt: dict, proto: str | None = None, text: str = "") -> bool:
    if proto and proto != "ALL" and pkt["proto"].upper() != proto.upper():
        return False
    if text:
        t = text.lower()
        hay = f"{pkt['src']} {pkt['dst']} {pkt['info']}".lower()
        return t in hay
    return True


def write_pcap(path: str, frames: list) -> None:
    """frames: list of (timestamp, bytes). Opens in Wireshark."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, raw in frames:
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(raw), len(raw)) + raw)


class PacketSniffer(threading.Thread):
    """Background capture thread. Calls on_packet(pkt) / on_error(msg) from that thread."""

    def __init__(self, iface, on_packet, on_error=None, proto=None, text=""):
        super().__init__(daemon=True)
        self.iface, self.on_packet, self.on_error = iface or None, on_packet, on_error
        self.proto, self.text = proto, text
        self._stop_evt = threading.Event()

    def stop(self):
        self._stop_evt.set()

    def run(self):
        if not hasattr(socket, "AF_PACKET"):
            return self._fail("Packet sniffing needs Linux (AF_PACKET).")
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
            if self.iface:
                sock.bind((self.iface, 0))
        except PermissionError:
            return self._fail("Permission denied - run with sudo/root.")
        except OSError as e:
            return self._fail(f"Cannot open capture socket: {e}")
        sock.settimeout(0.5)
        try:
            while not self._stop_evt.is_set():
                try:
                    raw, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                pkt = parse_packet(raw)
                if pkt and matches(pkt, self.proto, self.text):
                    pkt["ts"] = time.time()
                    self.on_packet(pkt)
        finally:
            sock.close()

    def _fail(self, msg):
        if self.on_error:
            self.on_error(msg)
