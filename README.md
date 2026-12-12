# All-in-One Network Toolkit (Python)

One program that combines four tools from the **Networking-Projects** repo
(MIT, © 2025 Aakash G – see `LICENSE`):

| Tab | Built from | What it does now |
|-----|-----------|------------------|
| **Network Monitor** | `10. Network Monitoring Tool` | Live upload/download speed, totals, packets/s, TCP connection states, 60-second graph. Per-interface or all. |
| **Port Scanner** | `3. Port Scanner` (CLI + GUI) | Concurrent TCP connect scan, banner grab, service names, progress bar, Stop button. Ports like `1-1024,8080` or `top`. |
| **Packet Sniffer** | `2. Packet Sniffer` | Ethernet / IPv4 / IPv6 / TCP / UDP / ICMP / ARP decoding, interface picker, protocol + text filter, packet detail + hex view, **save to .pcap** (Wireshark). |
| **Firewall Builder** | `9. Firewall Builder` | The original first-match rule simulator, now with a rule editor (add / delete / reorder), source/destination CIDR, default policy, JSON save/load and **export to iptables / nftables**. |

## Run

```bash
pip install -r requirements.txt        # optional (psutil); Tkinter must be installed:  sudo apt install python3-tk
python3 main.py                        # GUI with all four tabs
sudo python3 main.py                   # use this if you want the Packet Sniffer tab (Linux, needs root)
```

The same tools work without a display:

```bash
python3 main.py monitor -n 1
python3 main.py scan 192.168.1.10 -p 1-1024          # or: -p top  /  --json
sudo python3 main.py sniff -i eth0 --proto TCP -d 30 -w capture.pcap
python3 main.py firewall -r "BLOCK TCP 23" -r "ALLOW TCP 22 src=10.0.0.0/8" --policy BLOCK \
        --test "10.1.1.1 192.168.0.2 TCP 22" --export nft
```

Tests (headless): `python3 tests/test_core.py`

## What changed vs. the original scripts
- **Thread-safe GUI:** workers push events onto a queue and the UI polls it (the originals edited widgets from threads).
- **Stop buttons** for scanning and sniffing; the scanner is concurrent instead of one port at a time.
- Sniffer interface is chosen in the UI instead of hard-coded `wlan0`.
- Monitor computes rates from the real elapsed time and ignores loopback in "All".
- Logic lives in `toolkit/` (`monitor.py`, `scanner.py`, `sniffer.py`, `firewall.py`) and is shared by the GUI (`gui.py`) and CLI (`cli.py`).

## Safety
- Only scan hosts you own or have permission to test; only capture traffic on networks you are allowed to monitor.
- The firewall builder **never changes your live firewall**. It exports rules as text for you to review and apply yourself
  (`sudo sh rules.sh` or `sudo nft -f rules.nft`). A default policy of BLOCK can lock you out of SSH – allow your SSH port first.
- Not included: the repo's ARP/DNS spoofing projects, since they were outside the four tools you asked for.
