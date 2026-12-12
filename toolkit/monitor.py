"""Network monitor - from repo project 10 (Network Monitoring Tool).

Reads OS-level NIC counters (psutil if installed, /proc/net/dev as Linux fallback)
and turns them into per-second rates. No packet capture involved.
"""
from __future__ import annotations

import os
import time

try:
    import psutil
except ImportError:  # optional dependency
    psutil = None


def _read_counters() -> dict:
    """-> {iface: (bytes_sent, bytes_recv, packets_sent, packets_recv)}"""
    if psutil is not None:
        return {n: (c.bytes_sent, c.bytes_recv, c.packets_sent, c.packets_recv)
                for n, c in psutil.net_io_counters(pernic=True).items()}
    out = {}
    if os.path.exists("/proc/net/dev"):
        with open("/proc/net/dev") as f:
            for line in list(f)[2:]:
                name, data = line.split(":", 1)
                v = data.split()
                out[name.strip()] = (int(v[8]), int(v[0]), int(v[9]), int(v[1]))
    return out


def list_interfaces() -> list:
    return sorted(_read_counters())


def human_rate(n: float) -> str:
    for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB/s"


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


class BandwidthMonitor:
    """Call sample() periodically; it returns rates since the previous call."""

    def __init__(self, iface: str | None = None):
        self.iface = iface or None
        self._prev = self._totals()
        self._t = time.monotonic()

    def _totals(self) -> tuple:
        data = _read_counters()
        if self.iface:
            return data.get(self.iface, (0, 0, 0, 0))
        # "all interfaces" excludes loopback so traffic isn't double counted
        rows = [v for k, v in data.items() if k != "lo" and not k.startswith("Loopback")]
        return tuple(sum(col) for col in zip(*rows)) if rows else (0, 0, 0, 0)

    def sample(self) -> dict:
        now, cur = time.monotonic(), self._totals()
        dt = max(now - self._t, 1e-6)
        d = [max(c - p, 0) for c, p in zip(cur, self._prev)]  # clamp counter resets
        self._prev, self._t = cur, now
        return {"up_bps": d[0] / dt, "down_bps": d[1] / dt,
                "pkts_sent": round(d[2] / dt), "pkts_recv": round(d[3] / dt),
                "total_sent": cur[0], "total_recv": cur[1], "dt": dt}


def tcp_states() -> dict:
    """Count TCP connections by state (Linux)."""
    names = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
             "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
             "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}
    counts: dict = {}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as f:
                for line in list(f)[1:]:
                    s = names.get(line.split()[3], "OTHER")
                    counts[s] = counts.get(s, 0) + 1
        except OSError:
            pass
    return counts
