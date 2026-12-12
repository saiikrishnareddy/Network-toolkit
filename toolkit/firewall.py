"""Firewall builder - from repo project 9 (Firewall Builder).

Keeps the original model (ordered rules, first match wins, default policy) and extends it with
source/destination CIDR matching, JSON save/load and *export* to iptables / nftables text.
Nothing here ever changes the live firewall - you review and apply exports yourself.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass

ACTIONS = ("ALLOW", "BLOCK")
PROTOCOLS = ("TCP", "UDP", "ICMP", "ANY")

# The default rule set from the original project
DEFAULT_RULES = [
    {"action": "ALLOW", "protocol": "TCP", "port": 22},    # Allow SSH
    {"action": "BLOCK", "protocol": "TCP", "port": 80},    # Block HTTP
    {"action": "ALLOW", "protocol": "TCP", "port": 443},   # Allow HTTPS
    {"action": "BLOCK", "protocol": "UDP", "port": 53},    # Block DNS over UDP
]


@dataclass
class Rule:
    action: str = "ALLOW"
    protocol: str = "TCP"
    port: int | None = None      # None = any port
    src: str | None = None       # CIDR or IP, None = any
    dst: str | None = None

    def validate(self) -> "Rule":
        self.action, self.protocol = self.action.upper(), self.protocol.upper()
        if self.action not in ACTIONS:
            raise ValueError(f"action must be one of {ACTIONS}")
        if self.protocol not in PROTOCOLS:
            raise ValueError(f"protocol must be one of {PROTOCOLS}")
        if self.port in ("", 0):
            self.port = None
        if self.port is not None:
            self.port = int(self.port)
            if not 1 <= self.port <= 65535:
                raise ValueError("port must be 1-65535")
            if self.protocol == "ICMP":
                raise ValueError("ICMP rules cannot have a port")
        for attr in ("src", "dst"):
            v = (getattr(self, attr) or "").strip()
            setattr(self, attr, str(ipaddress.ip_network(v, strict=False)) if v else None)
        return self

    def matches(self, src_ip: str, dst_ip: str, protocol: str, port: int | None) -> bool:
        if self.protocol != "ANY" and self.protocol != protocol:
            return False
        if self.port is not None and self.port != port:
            return False
        for net, ip in ((self.src, src_ip), (self.dst, dst_ip)):
            if net and ipaddress.ip_address(ip) not in ipaddress.ip_network(net):
                return False
        return True

    def describe(self) -> str:
        parts = [self.action, self.protocol, f"port {self.port}" if self.port else "any port"]
        if self.src:
            parts.append(f"from {self.src}")
        if self.dst:
            parts.append(f"to {self.dst}")
        return " ".join(parts)


class FirewallSimulator:
    def __init__(self, rules=None, default_policy: str = "ALLOW"):
        self.rules: list = [Rule(**r).validate() for r in (DEFAULT_RULES if rules is None else rules)]
        self.default_policy = default_policy.upper()

    # ---- rule editing ----------------------------------------------------------
    def add(self, rule: Rule, index: int | None = None) -> None:
        rule.validate()
        self.rules.insert(len(self.rules) if index is None else index, rule)

    def remove(self, index: int) -> None:
        del self.rules[index]

    def move(self, index: int, delta: int) -> int:
        new = max(0, min(len(self.rules) - 1, index + delta))
        self.rules.insert(new, self.rules.pop(index))
        return new

    # ---- simulation (original send_packet logic) ----------------------------------
    def evaluate(self, src_ip: str, dst_ip: str, protocol: str, port: int | None):
        """-> (action, rule_number or None). Rules are checked top-down, first match wins."""
        protocol = protocol.upper()
        for i, rule in enumerate(self.rules, 1):
            if rule.matches(src_ip, dst_ip, protocol, port):
                return rule.action, i
        return self.default_policy, None

    def send_packet(self, src_ip: str, dst_ip: str, protocol: str, port: int | None) -> list:
        """Returns the log lines the original UI printed."""
        protocol = protocol.upper()
        tag = f"{protocol}:{port}" if port else protocol
        pkt = f"Packet[{src_ip} -> {dst_ip}, {tag}]"
        action, n = self.evaluate(src_ip, dst_ip, protocol, port)
        out = [f"[CLIENT] Sending: {pkt}"]
        if n:
            out += [f"[FIREWALL] Rule #{n} matched: {self.rules[n-1].describe()}", f"[RESULT] {action}ED {pkt}\n"]
        else:
            out.append(f"[FIREWALL] No matching rule. DEFAULT {action} {pkt}\n")
        return out

    # ---- persistence -------------------------------------------------------------
    def to_json(self) -> str:
        return json.dumps({"default_policy": self.default_policy,
                           "rules": [asdict(r) for r in self.rules]}, indent=2)

    @classmethod
    def from_json(cls, text: str) -> "FirewallSimulator":
        d = json.loads(text)
        return cls(d.get("rules", []), d.get("default_policy", "ALLOW"))

    # ---- export to real firewall syntax ----------------------------------------
    def export_iptables(self, baseline: bool = True) -> str:
        t = {"ALLOW": "ACCEPT", "BLOCK": "DROP"}
        out = ["#!/bin/sh", "# Generated by Network Toolkit - review before running as root", "",
               f"iptables -P INPUT {t[self.default_policy]}", ""]
        if baseline:
            out += ["iptables -A INPUT -i lo -j ACCEPT",
                    "iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
        for r in self.rules:
            if ":" in ((r.src or "") + (r.dst or "")):
                out.append(f"# skipped IPv6 rule (use ip6tables/nft): {r.describe()}")
                continue
            protos = ["tcp", "udp"] if r.protocol == "ANY" and r.port else [r.protocol.lower()]
            for p in protos:
                cmd = ["iptables -A INPUT"]
                if r.src:
                    cmd.append(f"-s {r.src}")
                if r.dst:
                    cmd.append(f"-d {r.dst}")
                if p != "any":
                    cmd.append(f"-p {p}")
                if r.port:
                    cmd.append(f"--dport {r.port}")
                cmd.append(f"-j {t[r.action]}")
                out.append(" ".join(cmd))
        return "\n".join(out) + "\n"

    def export_nft(self, baseline: bool = True) -> str:
        t = {"ALLOW": "accept", "BLOCK": "drop"}
        out = ["# Generated by Network Toolkit - review before loading with: sudo nft -f <file>",
               "add table inet netoolkit", "delete table inet netoolkit", "table inet netoolkit {",
               "  chain input {",
               f"    type filter hook input priority 0; policy {t[self.default_policy]};"]
        if baseline:
            out += ["    iif lo accept", "    ct state established,related accept"]
        for r in self.rules:
            fam = "ip6" if ":" in ((r.src or "") + (r.dst or "")) else "ip"
            m = []
            if r.src:
                m.append(f"{fam} saddr {r.src}")
            if r.dst:
                m.append(f"{fam} daddr {r.dst}")
            if r.protocol == "ICMP":
                m.append("meta l4proto { icmp, ipv6-icmp }")
            elif r.protocol == "ANY":
                if r.port:
                    m.append(f"meta l4proto {{ tcp, udp }} th dport {r.port}")
            else:
                m.append(f"{r.protocol.lower()} dport {r.port}" if r.port else f"meta l4proto {r.protocol.lower()}")
            out.append("    " + " ".join(m + [t[r.action]]))
        out += ["  }", "}"]
        return "\n".join(out) + "\n"
