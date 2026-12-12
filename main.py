#!/usr/bin/env python3
"""All-in-One Network Toolkit launcher.

    python3 main.py                 -> tabbed GUI (monitor, scanner, sniffer, firewall)
    python3 main.py scan HOST ...   -> same tools on the command line (see --help)
    sudo python3 main.py            -> run as root if you want the packet sniffer
"""
import sys


def run() -> int:
    if len(sys.argv) > 1:
        from toolkit.cli import main as cli_main
        return cli_main()
    try:
        from toolkit.gui import main as gui_main
    except ImportError as e:
        print(f"GUI unavailable ({e}). Install Tkinter (Debian/Ubuntu: sudo apt install python3-tk)\n"
              "or use the command-line mode:  python3 main.py --help")
        return 1
    gui_main()
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
