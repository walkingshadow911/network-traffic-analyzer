"""Turns raw packets into the numbers the dashboard shows.

Every packet goes through TrafficStats.update(). Nothing here draws anything,
so this file can be tested on its own (see tests/test_stats.py).
"""

import threading
from collections import Counter, defaultdict, deque

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

# Port number -> application protocol (layer 7) running on it.
WELL_KNOWN_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    3306: "MYSQL", 3389: "RDP", 5353: "mDNS", 8080: "HTTP-ALT",
}

# Port-scan rule: one source sends SYNs to this many different ports
# of the same host within this many seconds.
PORT_SCAN_PORTS = 15
PORT_SCAN_WINDOW = 10.0

# TCP flag bits
SYN, ACK = 0x02, 0x10


def classify(pkt):
    """Return (transport, application) for a packet, e.g. ("TCP", "HTTPS")."""
    if ARP in pkt:
        return "ARP", "ARP"
    # Check ICMP before TCP/UDP: ICMP errors carry a copy of the TCP/UDP header inside.
    if ICMP in pkt:
        return "ICMP", "ICMP"
    for proto in (TCP, UDP):
        if proto in pkt:
            seg = pkt[proto]
            # The server side usually has the lower, well-known port.
            for port in sorted((seg.sport, seg.dport)):
                if port in WELL_KNOWN_PORTS:
                    return proto.__name__, WELL_KNOWN_PORTS[port]
            return proto.__name__, "OTHER"
    if IP in pkt or IPv6 in pkt:
        return "OTHER-IP", "OTHER"
    return "NON-IP", "OTHER"


def endpoints(pkt):
    """Source and destination address of a packet."""
    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst
    if IPv6 in pkt:
        return pkt[IPv6].src, pkt[IPv6].dst
    if ARP in pkt:
        return pkt[ARP].psrc, pkt[ARP].pdst
    if Ether in pkt:
        return pkt[Ether].src, pkt[Ether].dst
    return "?", "?"


def qname(pkt):
    """Domain name asked about in a DNS packet."""
    return pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")


def describe(pkt):
    """One-line summary for the 'Recent packets' table."""
    if DNS in pkt and DNSQR in pkt:
        kind = "query" if pkt[DNS].qr == 0 else "reply"
        return f"{kind} {qname(pkt)}"
    if ICMP in pkt:
        names = {0: "echo reply", 3: "unreachable", 8: "echo request", 11: "time exceeded"}
        return names.get(pkt[ICMP].type, f"type {pkt[ICMP].type}")
    if TCP in pkt:
        seg = pkt[TCP]
        return f"{seg.sport} → {seg.dport} [{seg.flags}]"
    if UDP in pkt:
        return f"{pkt[UDP].sport} → {pkt[UDP].dport}"
    if ARP in pkt:
        return "who-has" if pkt[ARP].op == 1 else "is-at"
    return pkt.summary()[:40]


class TrafficStats:
    """Running totals for everything seen so far.

    The sniffer thread writes with update() while the dashboard reads,
    so both sides hold `lock`.
    """

    def __init__(self, keep_recent=8):
        self.lock = threading.Lock()
        self.first_ts = None
        self.last_ts = None
        self.packets = 0
        self.bytes = 0
        self.transport = Counter()      # TCP / UDP / ICMP / ARP ...
        self.apps = Counter()           # HTTPS / DNS / SSH ...
        self.talkers = Counter()        # source address -> bytes sent
        self.conversations = Counter()  # (src, dst) -> packets
        self.per_second = Counter()     # unix second -> packets (for the sparkline)
        self.recent = deque(maxlen=keep_recent)
        self.dns_lookups = deque(maxlen=keep_recent)
        self.alerts = []
        self._syn_hits = defaultdict(deque)  # (src, dst) -> recent (time, port) SYNs
        self._scan_flagged = set()

    def update(self, pkt):
        ts = float(pkt.time)
        size = len(pkt)
        transport, app = classify(pkt)
        src, dst = endpoints(pkt)
        info = describe(pkt)
        label = transport if app == "OTHER" else app

        with self.lock:
            if self.first_ts is None:
                self.first_ts = ts
            self.last_ts = ts
            self.packets += 1
            self.bytes += size
            self.transport[transport] += 1
            self.apps[app] += 1
            self.talkers[src] += size
            self.conversations[(src, dst)] += 1
            self._count_second(ts)
            self.recent.appendleft((ts, src, dst, label, size, info))

            if DNS in pkt and DNSQR in pkt and pkt[DNS].qr == 0:
                name = qname(pkt)
                if not self.dns_lookups or self.dns_lookups[0][1] != name:
                    self.dns_lookups.appendleft((ts, name))

            if TCP in pkt:
                flags = int(pkt[TCP].flags)
                if flags & SYN and not flags & ACK:  # a new connection attempt
                    self._check_port_scan(src, dst, pkt[TCP].dport, ts)

    def _count_second(self, ts):
        self.per_second[int(ts)] += 1
        if len(self.per_second) > 300:  # keep memory flat on long captures
            cutoff = int(ts) - 120
            for second in [s for s in self.per_second if s < cutoff]:
                del self.per_second[second]

    def _check_port_scan(self, src, dst, port, ts):
        """Flag one source sending SYNs to many ports of one host in a short window."""
        hits = self._syn_hits[(src, dst)]
        hits.append((ts, port))
        while ts - hits[0][0] > PORT_SCAN_WINDOW:
            hits.popleft()
        ports = {p for _, p in hits}
        if len(ports) >= PORT_SCAN_PORTS and (src, dst) not in self._scan_flagged:
            self._scan_flagged.add((src, dst))
            self.alerts.append(
                (ts, f"Possible port scan: {src} → {dst}, "
                     f"{len(ports)} ports in {PORT_SCAN_WINDOW:.0f}s")
            )

    @property
    def duration(self):
        if self.first_ts is None:
            return 0.0
        return max(self.last_ts - self.first_ts, 0.0)

    @property
    def rate(self):
        """Average packets per second."""
        return self.packets / self.duration if self.duration > 0 else 0.0

    def timeline(self, seconds=30):
        """Packets per second for the last `seconds` seconds."""
        if self.last_ts is None:
            return [0] * seconds
        end = int(self.last_ts)
        return [self.per_second.get(s, 0) for s in range(end - seconds + 1, end + 1)]

    def report(self):
        """Plain dict summary, saved with --output."""
        return {
            "packets": self.packets,
            "bytes": self.bytes,
            "duration_seconds": round(self.duration, 2),
            "avg_packets_per_second": round(self.rate, 2),
            "transport": dict(self.transport.most_common()),
            "applications": dict(self.apps.most_common()),
            "top_talkers_bytes": dict(self.talkers.most_common(10)),
            "top_conversations": [
                {"src": s, "dst": d, "packets": n}
                for (s, d), n in self.conversations.most_common(10)
            ],
            "dns_lookups": [name for _, name in self.dns_lookups],
            "alerts": [msg for _, msg in self.alerts],
        }
