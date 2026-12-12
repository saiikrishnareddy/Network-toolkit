"""Tabbed Tkinter GUI combining the four tools. All logic lives in the other modules;
worker threads never touch widgets - they push events onto a queue that the UI polls."""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from . import __version__, firewall, monitor, scanner, sniffer


# =============================================================== Network monitor
class MonitorTab(ttk.Frame):
    HISTORY = 60

    def __init__(self, parent):
        super().__init__(parent, padding=10)
        self.mon = None
        self.running = False
        self.up_hist, self.down_hist = [], []

        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Interface:").pack(side="left")
        self.iface = ttk.Combobox(top, values=["All"] + monitor.list_interfaces(), width=14, state="readonly")
        self.iface.set("All")
        self.iface.pack(side="left", padx=5)
        self.start_btn = ttk.Button(top, text="Start", command=self.start)
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(top, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=5)

        grid = ttk.Frame(self)
        grid.pack(fill="x", pady=8)
        self.vars = {}
        labels = ["Upload speed", "Download speed", "Total sent", "Total received",
                  "Packets sent /s", "Packets received /s", "TCP connections"]
        for i, name in enumerate(labels):
            ttk.Label(grid, text=name + ":").grid(row=i, column=0, sticky="w", padx=(0, 10))
            self.vars[name] = tk.StringVar(value="-")
            ttk.Label(grid, textvariable=self.vars[name], font=("TkDefaultFont", 10, "bold")).grid(row=i, column=1, sticky="w")

        self.canvas = tk.Canvas(self, height=140, background="#111", highlightthickness=0)
        self.canvas.pack(fill="x", pady=5)
        ttk.Label(self, text="Green = download, orange = upload (last 60 s)").pack(anchor="w")
        ttk.Label(self, text="Event log:").pack(anchor="w", pady=(8, 0))
        self.log_box = scrolledtext.ScrolledText(self, height=8)
        self.log_box.pack(fill="both", expand=True)

    def log(self, text):
        self.log_box.insert("end", text + "\n")
        self.log_box.see("end")

    def start(self):
        if self.running:
            return
        sel = self.iface.get()
        self.mon = monitor.BandwidthMonitor(None if sel == "All" else sel)
        self.running = True
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.log(f"Monitoring started ({sel}).")
        self.after(1000, self.tick)

    def stop(self):
        self.running = False
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.log("Monitoring stopped.")

    def tick(self):
        if not self.running:
            return
        s = self.mon.sample()
        v = self.vars
        v["Upload speed"].set(monitor.human_rate(s["up_bps"]))
        v["Download speed"].set(monitor.human_rate(s["down_bps"]))
        v["Total sent"].set(monitor.human_size(s["total_sent"]))
        v["Total received"].set(monitor.human_size(s["total_recv"]))
        v["Packets sent /s"].set(str(s["pkts_sent"]))
        v["Packets received /s"].set(str(s["pkts_recv"]))
        st = monitor.tcp_states()
        v["TCP connections"].set(", ".join(f"{k}={n}" for k, n in sorted(st.items())) or "n/a")
        for hist, key in ((self.up_hist, "up_bps"), (self.down_hist, "down_bps")):
            hist.append(s[key])
            del hist[:-self.HISTORY]
        self.draw()
        self.after(1000, self.tick)

    def draw(self):
        c = self.canvas
        c.delete("all")
        w, h = c.winfo_width() or 600, int(c["height"])
        peak = max(self.up_hist + self.down_hist + [1024])
        c.create_text(5, 5, anchor="nw", fill="#888", text=f"peak {monitor.human_rate(peak)}")
        for hist, color in ((self.down_hist, "#4caf50"), (self.up_hist, "#ff9800")):
            if len(hist) < 2:
                continue
            step = w / (self.HISTORY - 1)
            pts = []
            for i, val in enumerate(hist):
                pts += [w - (len(hist) - 1 - i) * step, h - 4 - (h - 24) * val / peak]
            c.create_line(*pts, fill=color, width=2)


# =============================================================== Port scanner
class ScannerTab(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent, padding=10)
        self.q = queue.Queue()
        self.stop_evt = threading.Event()
        self.worker = None

        form = ttk.Frame(self)
        form.pack(fill="x")
        self.target = self._entry(form, "Target:", "127.0.0.1", 24, 0)
        self.ports = self._entry(form, "Ports (e.g. 1-1024, 80,443, top):", "1-1024", 18, 1)
        self.timeout = self._entry(form, "Timeout (s):", "1.0", 6, 2)
        btns = ttk.Frame(self)
        btns.pack(fill="x", pady=6)
        self.start_btn = ttk.Button(btns, text="Start scan", command=self.start)
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(btns, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=5)
        self.progress = ttk.Progressbar(btns, length=250)
        self.progress.pack(side="left", padx=10)
        self.status = tk.StringVar(value="Idle. Only scan hosts you own or are authorised to test.")
        ttk.Label(self, textvariable=self.status).pack(anchor="w")

        cols = ("port", "state", "service", "banner")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=14)
        for c, wdt in zip(cols, (70, 70, 120, 500)):
            self.tree.heading(c, text=c.title())
            self.tree.column(c, width=wdt, anchor="w")
        self.tree.pack(fill="both", expand=True, pady=6)
        self.after(100, self.poll)

    def _entry(self, parent, label, default, width, col):
        ttk.Label(parent, text=label).grid(row=0, column=col * 2, sticky="w", padx=(0 if col == 0 else 12, 4))
        e = ttk.Entry(parent, width=width)
        e.insert(0, default)
        e.grid(row=0, column=col * 2 + 1)
        return e

    def start(self):
        try:
            ports = scanner.parse_ports(self.ports.get())
            timeout = float(self.timeout.get())
        except ValueError as e:
            return messagebox.showerror("Invalid input", str(e))
        target = self.target.get().strip()
        if not target:
            return messagebox.showerror("Invalid input", "Enter a target host or IP.")
        self.tree.delete(*self.tree.get_children())
        self.progress.config(maximum=len(ports), value=0)
        self.stop_evt = threading.Event()
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status.set(f"Scanning {target} ({len(ports)} ports)...")
        stop_evt = self.stop_evt

        def run():
            try:
                res = scanner.scan(target, ports, timeout,
                                   on_open=lambda r: self.q.put(("open", r)),
                                   on_progress=lambda n, t: self.q.put(("progress", n)),
                                   stop=stop_evt)
                self.q.put(("done", res))
            except Exception as e:  # unresolvable host etc.
                self.q.put(("error", str(e)))

        self.worker = threading.Thread(target=run, daemon=True)
        self.worker.start()

    def stop(self):
        self.stop_evt.set()
        self.status.set("Stopping...")

    def poll(self):
        try:
            while True:
                kind, data = self.q.get_nowait()
                if kind == "open":
                    self.tree.insert("", "end", values=(data["port"], data["state"], data["service"], data["banner"]))
                elif kind == "progress":
                    self.progress["value"] = data
                elif kind == "done":
                    word = "Stopped" if data["stopped"] else "Finished"
                    self.status.set(f"{word}: {len(data['open'])} open of {data['scanned']} scanned "
                                    f"on {data['ip']} in {data['elapsed']}s")
                    self._idle()
                elif kind == "error":
                    self.status.set(f"Error: {data}")
                    self._idle()
        except queue.Empty:
            pass
        self.after(100, self.poll)

    def _idle(self):
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")


# =============================================================== Packet sniffer
class SnifferTab(ttk.Frame):
    MAX_ROWS = 5000

    def __init__(self, parent):
        super().__init__(parent, padding=10)
        self.q = queue.Queue()
        self.sniffer = None
        self.packets = {}      # iid -> packet
        self.frames = []       # (timestamp, raw) for pcap export

        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Interface:").pack(side="left")
        self.iface = ttk.Combobox(top, values=["All"] + sniffer.list_interfaces(), width=12, state="readonly")
        self.iface.set("All")
        self.iface.pack(side="left", padx=4)
        ttk.Label(top, text="Protocol:").pack(side="left", padx=(8, 0))
        self.proto = ttk.Combobox(top, values=["ALL", "TCP", "UDP", "ICMP", "ICMPv6", "ARP"], width=8, state="readonly")
        self.proto.set("ALL")
        self.proto.pack(side="left", padx=4)
        ttk.Label(top, text="Contains:").pack(side="left", padx=(8, 0))
        self.text = ttk.Entry(top, width=14)
        self.text.pack(side="left", padx=4)
        self.start_btn = ttk.Button(top, text="Start", command=self.start)
        self.start_btn.pack(side="left", padx=(10, 2))
        self.stop_btn = ttk.Button(top, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left")
        ttk.Button(top, text="Clear", command=self.clear).pack(side="left", padx=2)
        ttk.Button(top, text="Save pcap", command=self.save).pack(side="left")
        self.status = tk.StringVar(value="Needs Linux and root (sudo python3 main.py).")
        ttk.Label(self, textvariable=self.status).pack(anchor="w", pady=3)

        cols = ("time", "proto", "src", "dst", "len", "info")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=14)
        for c, wdt in zip(cols, (70, 70, 180, 180, 60, 260)):
            self.tree.heading(c, text={"src": "Source", "dst": "Destination"}.get(c, c.title()))
            self.tree.column(c, width=wdt, anchor="w")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.show_detail)
        self.detail = scrolledtext.ScrolledText(self, height=8)
        self.detail.pack(fill="x", pady=(5, 0))
        self.after(100, self.poll)

    def start(self):
        if self.sniffer and self.sniffer.is_alive():
            return
        sel = self.iface.get()
        self.sniffer = sniffer.PacketSniffer(None if sel == "All" else sel, self.q.put_nowait,
                                             lambda m: self.q.put(("error", m)),
                                             self.proto.get(), self.text.get().strip())
        self.sniffer.start()
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.status.set(f"[+] Sniffing on {sel} ...")

    def stop(self):
        if self.sniffer:
            self.sniffer.stop()
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status.set(f"Stopped. {len(self.packets)} packets in view.")

    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self.packets.clear()
        self.frames.clear()
        self.detail.delete("1.0", "end")
        self.status.set("Cleared.")

    def save(self):
        if not self.frames:
            return messagebox.showinfo("Nothing to save", "No packets captured yet.")
        path = filedialog.asksaveasfilename(defaultextension=".pcap", filetypes=[("pcap", "*.pcap")])
        if path:
            sniffer.write_pcap(path, self.frames)
            self.status.set(f"Saved {len(self.frames)} packets to {path}")

    def show_detail(self, _event=None):
        sel = self.tree.selection()
        if sel and sel[0] in self.packets:
            pkt = self.packets[sel[0]]
            hexdump = " ".join(f"{b:02x}" for b in pkt["raw"][:96])
            self.detail.delete("1.0", "end")
            self.detail.insert("end", sniffer.describe(pkt) + "\n\n" + hexdump)

    def poll(self):
        for _ in range(300):  # bounded work per tick keeps the UI responsive
            try:
                item = self.q.get_nowait()
            except queue.Empty:
                break
            if isinstance(item, tuple):  # ("error", msg)
                self.status.set(f"Error: {item[1]}")
                self.start_btn.config(state="normal")
                self.stop_btn.config(state="disabled")
                continue
            iid = self.tree.insert("", "end", values=(item["time"], item["proto"], item["src"],
                                                      item["dst"], item["len"], item["info"]))
            self.packets[iid] = item
            self.frames.append((item["ts"], item["raw"]))
            if len(self.packets) > self.MAX_ROWS:
                old = self.tree.get_children()[0]
                self.tree.delete(old)
                del self.packets[old]
                del self.frames[0]
            self.tree.see(iid)
        self.after(100, self.poll)


# =============================================================== Firewall builder
class FirewallTab(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent, padding=10)
        self.sim = firewall.FirewallSimulator()

        # --- rule table
        cols = ("n", "action", "protocol", "port", "src", "dst")
        self.tree = ttk.Treeview(self, columns=cols, show="headings", height=7, selectmode="browse")
        for c, wdt in zip(cols, (35, 70, 80, 70, 180, 180)):
            self.tree.heading(c, text={"n": "#", "src": "Source", "dst": "Destination"}.get(c, c.title()))
            self.tree.column(c, width=wdt, anchor="w")
        self.tree.pack(fill="x")

        bar = ttk.Frame(self)
        bar.pack(fill="x", pady=4)
        ttk.Button(bar, text="Delete", command=self.delete).pack(side="left")
        ttk.Button(bar, text="Move up", command=lambda: self.move(-1)).pack(side="left", padx=3)
        ttk.Button(bar, text="Move down", command=lambda: self.move(1)).pack(side="left")
        ttk.Label(bar, text="  Default policy:").pack(side="left")
        self.policy = ttk.Combobox(bar, values=firewall.ACTIONS, width=7, state="readonly")
        self.policy.set(self.sim.default_policy)
        self.policy.bind("<<ComboboxSelected>>", lambda e: setattr(self.sim, "default_policy", self.policy.get()))
        self.policy.pack(side="left", padx=4)
        ttk.Label(bar, text="(rules are checked top-down, first match wins)").pack(side="left", padx=8)

        # --- add rule
        add = ttk.LabelFrame(self, text="Add rule", padding=6)
        add.pack(fill="x", pady=4)
        self.r_action = self._combo(add, "Action", firewall.ACTIONS, 0)
        self.r_proto = self._combo(add, "Protocol", firewall.PROTOCOLS, 1)
        self.r_port = self._entry(add, "Port (blank=any)", 2, 8)
        self.r_src = self._entry(add, "Source IP/CIDR", 3, 16)
        self.r_dst = self._entry(add, "Dest IP/CIDR", 4, 16)
        ttk.Button(add, text="Add", command=self.add).grid(row=1, column=5, padx=8)

        # --- simulator
        simf = ttk.LabelFrame(self, text="Test a packet", padding=6)
        simf.pack(fill="x", pady=4)
        self.s_src = self._entry(simf, "Source IP", 0, 15, "192.168.1.5")
        self.s_dst = self._entry(simf, "Destination IP", 1, 15, "203.0.113.10")
        self.s_proto = self._combo(simf, "Protocol", ("TCP", "UDP", "ICMP"), 2)
        self.s_port = self._entry(simf, "Port", 3, 8, "80")
        ttk.Button(simf, text="Send packet", command=self.send).grid(row=1, column=4, padx=8)

        # --- export
        ex = ttk.Frame(self)
        ex.pack(fill="x", pady=4)
        self.baseline = tk.BooleanVar(value=True)
        ttk.Checkbutton(ex, text="Add loopback + established baseline", variable=self.baseline).pack(side="left")
        ttk.Button(ex, text="Export iptables", command=lambda: self.export("iptables")).pack(side="left", padx=(12, 3))
        ttk.Button(ex, text="Export nftables", command=lambda: self.export("nft")).pack(side="left", padx=3)
        ttk.Button(ex, text="Save rules (JSON)", command=self.save_json).pack(side="left", padx=3)
        ttk.Button(ex, text="Load rules (JSON)", command=self.load_json).pack(side="left", padx=3)

        ttk.Label(self, text="Event log:").pack(anchor="w")
        self.log_box = scrolledtext.ScrolledText(self, height=9)
        self.log_box.pack(fill="both", expand=True)
        self.refresh()

    def _combo(self, parent, label, values, col):
        ttk.Label(parent, text=label).grid(row=0, column=col, sticky="w", padx=4)
        c = ttk.Combobox(parent, values=list(values), width=8, state="readonly")
        c.set(values[0])
        c.grid(row=1, column=col, padx=4)
        return c

    def _entry(self, parent, label, col, width, default=""):
        ttk.Label(parent, text=label).grid(row=0, column=col, sticky="w", padx=4)
        e = ttk.Entry(parent, width=width)
        e.insert(0, default)
        e.grid(row=1, column=col, padx=4)
        return e

    def log(self, text):
        self.log_box.insert("end", text + "\n")
        self.log_box.see("end")

    def refresh(self, select=None):
        self.tree.delete(*self.tree.get_children())
        for i, r in enumerate(self.sim.rules, 1):
            self.tree.insert("", "end", iid=str(i - 1),
                             values=(i, r.action, r.protocol, r.port or "any", r.src or "any", r.dst or "any"))
        if select is not None and 0 <= select < len(self.sim.rules):
            self.tree.selection_set(str(select))
        self.policy.set(self.sim.default_policy)

    def selected(self):
        sel = self.tree.selection()
        return int(sel[0]) if sel else None

    def add(self):
        try:
            port = self.r_port.get().strip()
            rule = firewall.Rule(self.r_action.get(), self.r_proto.get(), int(port) if port else None,
                                 self.r_src.get().strip() or None, self.r_dst.get().strip() or None)
            self.sim.add(rule)
        except ValueError as e:
            return messagebox.showerror("Invalid rule", str(e))
        self.log(f"[RULE] Added: {rule.describe()}")
        self.refresh(len(self.sim.rules) - 1)

    def delete(self):
        i = self.selected()
        if i is not None:
            self.log(f"[RULE] Deleted: {self.sim.rules[i].describe()}")
            self.sim.remove(i)
            self.refresh()

    def move(self, delta):
        i = self.selected()
        if i is not None:
            self.refresh(self.sim.move(i, delta))

    def send(self):
        try:
            port = self.s_port.get().strip()
            port = int(port) if port else None
            for line in self.sim.send_packet(self.s_src.get().strip(), self.s_dst.get().strip(),
                                             self.s_proto.get(), port):
                self.log(line)
        except ValueError:
            self.log("[ERROR] Invalid IP address or port")

    def export(self, kind):
        base = self.baseline.get()
        text = self.sim.export_iptables(base) if kind == "iptables" else self.sim.export_nft(base)
        win = tk.Toplevel(self)
        win.title(f"{kind} rules (review before applying - nothing was changed on this machine)")
        box = scrolledtext.ScrolledText(win, width=90, height=26)
        box.insert("end", text)
        box.pack(fill="both", expand=True)

        def save():
            path = filedialog.asksaveasfilename(parent=win, defaultextension=".sh" if kind == "iptables" else ".nft")
            if path:
                with open(path, "w") as f:
                    f.write(box.get("1.0", "end-1c") + "\n")

        def copy():
            win.clipboard_clear()
            win.clipboard_append(box.get("1.0", "end-1c"))

        row = ttk.Frame(win)
        row.pack(pady=4)
        ttk.Button(row, text="Save as file...", command=save).pack(side="left", padx=4)
        ttk.Button(row, text="Copy", command=copy).pack(side="left")

    def save_json(self):
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if path:
            with open(path, "w") as f:
                f.write(self.sim.to_json())
            self.log(f"[FILE] Saved rules to {path}")

    def load_json(self):
        path = filedialog.askopenfilename(filetypes=[("JSON", "*.json")])
        if path:
            try:
                with open(path) as f:
                    self.sim = firewall.FirewallSimulator.from_json(f.read())
            except (OSError, ValueError, TypeError, KeyError) as e:
                return messagebox.showerror("Cannot load", str(e))
            self.log(f"[FILE] Loaded {len(self.sim.rules)} rules from {path}")
            self.refresh()


# =============================================================== main window
def main():
    root = tk.Tk()
    root.title(f"All-in-One Network Toolkit {__version__}")
    root.geometry("1000x720")
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=6, pady=6)
    tabs = [(MonitorTab, "Network Monitor"), (ScannerTab, "Port Scanner"),
            (SnifferTab, "Packet Sniffer"), (FirewallTab, "Firewall Builder")]
    for cls, title in tabs:
        nb.add(cls(nb), text=title)
    ttk.Label(root, text="For education and authorised testing only. Firewall exports are never applied automatically.",
              foreground="#666").pack(pady=(0, 4))
    root.mainloop()
