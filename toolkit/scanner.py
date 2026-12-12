"""Port scanner - from repo project 3 (Port Scanner).

Same TCP-connect + banner-grab approach as the original, but concurrent,
stoppable and with service names. Only scan hosts you own or may test.
"""
from __future__ import annotations

import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433,
             1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 27017]
HTTP_PORTS = {80, 8000, 8080, 8443}


def parse_ports(spec: str) -> list:
    """'1-1024,8080' -> [..]; 'top' -> common ports."""
    spec = spec.strip().lower()
    if spec == "top":
        return list(TOP_PORTS)
    ports = set()
    for part in filter(None, (p.strip() for p in spec.split(","))):
        if "-" in part:
            lo, hi = sorted(int(x) for x in part.split("-", 1))
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def scan_port(target: str, port: int, timeout: float = 1.0):
    """Original API: -> (is_open, banner). TCP connect scan with banner grab."""
    try:
        with socket.create_connection((target, port), timeout=timeout) as s:
            banner = ""
            try:
                s.settimeout(min(timeout, 1.0))
                if port in HTTP_PORTS:
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                data = s.recv(1024).decode("utf-8", errors="ignore").strip()
                banner = data.splitlines()[0] if data else ""
            except OSError:
                pass
            return True, banner or "No banner"
    except OSError:
        return False, None


def scan(target: str, ports: list, timeout: float = 1.0, workers: int = 200,
         on_open=None, on_progress=None, stop: threading.Event | None = None) -> dict:
    """Scan `ports`; calls on_open(result) per open port and on_progress(done, total)."""
    ip = socket.gethostbyname(target)  # raises socket.gaierror on bad host
    stop = stop or threading.Event()
    results, lock, done = [], threading.Lock(), [0]
    start = time.time()

    def work(port):
        if stop.is_set():
            return
        ok, banner = scan_port(ip, port, timeout)
        with lock:
            done[0] += 1
            n = done[0]
            if ok:
                r = {"port": port, "state": "open", "service": service_name(port), "banner": banner}
                results.append(r)
        if ok and on_open:
            on_open(r)
        if on_progress:
            on_progress(n, len(ports))

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        list(pool.map(work, ports))
    results.sort(key=lambda r: r["port"])
    return {"target": target, "ip": ip, "scanned": done[0], "total": len(ports),
            "open": results, "stopped": stop.is_set(), "elapsed": round(time.time() - start, 2)}
