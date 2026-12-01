#!/usr/bin/env python3
"""Network Traffic Analyzer: capture packets and watch them on a live terminal dashboard.

  sudo .venv/bin/python analyzer.py                          # live, default interface
  sudo .venv/bin/python analyzer.py -i en0 -f "tcp port 443"  # live, only HTTPS
  .venv/bin/python analyzer.py -r samples/sample.pcap --speed 5   # replay a saved capture
"""

import argparse
import io
import json
import os
import sys
import time

from rich.console import Console
from rich.live import Live
from scapy.all import AsyncSniffer, conf, wrpcap

from dashboard import render
from stats import TrafficStats

console = Console()


def parse_args():
    p = argparse.ArgumentParser(description="Live network traffic analyzer (Scapy + Rich).")
    src = p.add_mutually_exclusive_group()
    src.add_argument("-i", "--iface", help="interface to capture on (default: system default, e.g. en0)")
    src.add_argument("-r", "--read", metavar="PCAP", help="analyze a saved .pcap file instead of live traffic")
    p.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 443" or "host 8.8.8.8"')
    p.add_argument("-c", "--count", type=int, default=0, help="stop after N packets")
    p.add_argument("-t", "--timeout", type=int, help="stop after N seconds")
    p.add_argument("--speed", type=float, default=0,
                   help="with -r: replay at N x real speed (0 = instantly)")
    p.add_argument("-o", "--output", metavar="JSON", help="save a summary report as JSON")
    p.add_argument("-w", "--write", metavar="PCAP", help="save captured packets to a .pcap file")
    p.add_argument("--svg", metavar="SVG", help="save the final dashboard as an SVG image")
    return p.parse_args()


class Pacer:
    """Sleeps between packets so a saved capture plays back like live traffic."""

    def __init__(self, speed):
        self.speed = speed
        self.prev = None

    def wait(self, pkt):
        t = float(pkt.time)
        if self.prev is not None:
            gap = min(max(t - self.prev, 0.0), 2.0)  # cap long silences at 2s
            time.sleep(gap / self.speed)
        self.prev = t


def main():
    args = parse_args()
    stats = TrafficStats()
    captured = [] if args.write else None

    if args.read:
        source = f"file: {args.read}"
        sniff_args = {"offline": args.read}
    else:
        if os.geteuid() != 0:
            console.print(
                "[red]Live capture needs admin rights.[/red] Run with sudo:\n"
                "  sudo .venv/bin/python analyzer.py\n"
                "Or analyze a saved capture without sudo:\n"
                "  .venv/bin/python analyzer.py -r samples/sample.pcap --speed 5"
            )
            sys.exit(1)
        iface = args.iface or conf.iface
        source = f"live: {iface}"
        sniff_args = {"iface": iface}
    if args.filter:
        sniff_args["filter"] = args.filter
        source += f"   filter: {args.filter}"

    pacer = Pacer(args.speed) if args.read and args.speed > 0 else None

    def on_packet(pkt):
        if pacer:
            pacer.wait(pkt)
        stats.update(pkt)
        if captured is not None:
            captured.append(pkt)

    sniffer = AsyncSniffer(prn=on_packet, store=False, count=args.count, **sniff_args)
    sniffer.start()
    started = time.time()
    try:
        with Live(console=console, refresh_per_second=4) as live:
            while sniffer.thread.is_alive():
                if args.timeout and time.time() - started >= args.timeout:
                    if sniffer.running:
                        sniffer.stop()
                    break
                with stats.lock:
                    live.update(render(stats, source))
                time.sleep(0.25)
            with stats.lock:
                live.update(render(stats, source))
        sniffer.join()  # re-raises any error from the capture thread
    except KeyboardInterrupt:
        if sniffer.running:
            sniffer.stop()
    except Exception as err:  # bad interface, bad filter, unreadable file...
        console.print(f"[red]Capture failed:[/red] {err}")
        sys.exit(1)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(stats.report(), f, indent=2)
        console.print(f"Report saved → {args.output}")
    if captured:
        wrpcap(args.write, captured)
        console.print(f"Packets saved → {args.write}")
    if args.svg:
        snap = Console(record=True, width=130, file=io.StringIO())
        snap.print(render(stats, source))
        snap.save_svg(args.svg, title="Network Traffic Analyzer")
        console.print(f"Dashboard image saved → {args.svg}")


if __name__ == "__main__":
    main()
