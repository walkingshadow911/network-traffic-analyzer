"""Draws the terminal dashboard with Rich. Reads TrafficStats, never changes it."""

from datetime import datetime

from rich import box
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

SPARK = "▁▂▃▄▅▆▇█"
COLORS = {
    "TCP": "cyan", "UDP": "magenta", "ICMP": "yellow", "ARP": "green",
    "HTTPS": "bright_cyan", "HTTP": "bright_blue", "DNS": "bright_magenta",
    "SSH": "bright_green", "NTP": "bright_yellow",
}


def human_bytes(n):
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def sparkline(values):
    peak = max(values) if values else 0
    if peak == 0:
        return SPARK[0] * len(values)
    return "".join(SPARK[round(v / peak * (len(SPARK) - 1))] for v in values)


def bar(share, width=8):
    filled = round(share * width)
    return "█" * filled + "░" * (width - filled)


def header(stats, source):
    grid = Table.grid(expand=True)
    grid.add_column()
    grid.add_column(justify="right")
    grid.add_row(
        Text.assemble(("Network Traffic Analyzer", "bold"), "   ", (source, "dim")),
        Text.assemble(
            (f"{stats.packets:,}", "bold cyan"), " packets   ",
            (human_bytes(stats.bytes), "bold cyan"), "   ",
            (f"{stats.rate:.1f}", "bold cyan"), " pkt/s   ",
            (f"{stats.duration:.0f}s", "bold cyan"),
        ),
    )
    grid.add_row(
        Text("packets / second, last 30s", style="dim"),
        Text(sparkline(stats.timeline(30)), style="green"),
    )
    return Panel(grid, box=box.ROUNDED)


def share_table(title, counter, total, limit=6):
    table = Table(title=title, title_style="bold", box=box.SIMPLE_HEAD, expand=True)
    table.add_column("protocol")
    table.add_column("pkts", justify="right")
    table.add_column("share", no_wrap=True)
    for name, n in counter.most_common(limit):
        share = n / total if total else 0
        table.add_row(Text(name, style=COLORS.get(name, "")), str(n), f"{bar(share)} {share:4.0%}")
    return table


def talkers_table(stats, limit=6):
    table = Table(title="Top talkers", title_style="bold", box=box.SIMPLE_HEAD, expand=True)
    table.add_column("source", overflow="ellipsis", no_wrap=True)
    table.add_column("sent", justify="right", no_wrap=True)
    for addr, n in stats.talkers.most_common(limit):
        table.add_row(addr, human_bytes(n))
    return table


def recent_table(stats):
    table = Table(title="Recent packets", title_style="bold", box=box.SIMPLE_HEAD, expand=True)
    for col in ("time", "source", "destination", "proto", "len", "info"):
        table.add_column(col, justify="right" if col == "len" else "left",
                         no_wrap=True, overflow="ellipsis")
    for ts, src, dst, proto, size, info in stats.recent:
        table.add_row(
            datetime.fromtimestamp(ts).strftime("%H:%M:%S"), src, dst,
            Text(proto, style=COLORS.get(proto, "")), str(size), info,
        )
    return table


def dns_panel(stats):
    lines = [Text(name) for _, name in stats.dns_lookups] or [Text("none yet", style="dim")]
    return Panel(Group(*lines), title="DNS lookups", box=box.ROUNDED)


def alerts_panel(stats):
    if stats.alerts:
        lines = [Text("⚠ " + msg, style="bold red") for _, msg in stats.alerts[-5:]]
        border = "red"
    else:
        lines = [Text("✓ nothing suspicious", style="green")]
        border = "green"
    return Panel(Group(*lines), title="Alerts", border_style=border, box=box.ROUNDED)


def render(stats, source):
    """Build the whole dashboard. Call while holding stats.lock."""
    top = Table.grid(expand=True, padding=(0, 2))
    for _ in range(3):
        top.add_column(ratio=1)
    top.add_row(
        share_table("Transport layer", stats.transport, stats.packets),
        share_table("Application layer", stats.apps, stats.packets),
        talkers_table(stats),
    )

    bottom = Table.grid(expand=True, padding=(0, 1))
    bottom.add_column(ratio=1)
    bottom.add_column(ratio=1)
    bottom.add_row(dns_panel(stats), alerts_panel(stats))

    return Group(header(stats, source), top, recent_table(stats), bottom)
