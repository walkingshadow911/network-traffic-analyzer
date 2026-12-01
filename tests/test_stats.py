"""Run with: .venv/bin/python -m unittest discover -s tests -v"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scapy.layers.dns import DNS, DNSQR  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402

from stats import TrafficStats, classify  # noqa: E402


def ip(src="10.0.0.1", dst="10.0.0.2"):
    return Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02") / IP(src=src, dst=dst)


def at(pkt, t):
    pkt.time = t
    return pkt


class ClassifyTests(unittest.TestCase):
    def test_https(self):
        self.assertEqual(classify(ip() / TCP(sport=51000, dport=443)), ("TCP", "HTTPS"))

    def test_reply_direction_uses_server_port(self):
        self.assertEqual(classify(ip() / TCP(sport=22, dport=51000)), ("TCP", "SSH"))

    def test_dns(self):
        self.assertEqual(classify(ip() / UDP(sport=51000, dport=53)), ("UDP", "DNS"))

    def test_icmp(self):
        self.assertEqual(classify(ip() / ICMP()), ("ICMP", "ICMP"))

    def test_arp(self):
        self.assertEqual(classify(Ether() / ARP()), ("ARP", "ARP"))

    def test_unknown_port(self):
        self.assertEqual(classify(ip() / TCP(sport=51000, dport=51001)), ("TCP", "OTHER"))


class StatsTests(unittest.TestCase):
    def test_counts_packets_bytes_and_protocols(self):
        stats = TrafficStats()
        pkts = [at(ip() / TCP(dport=443), 1), at(ip() / UDP(dport=53), 2), at(ip() / ICMP(), 3)]
        for p in pkts:
            stats.update(p)
        self.assertEqual(stats.packets, 3)
        self.assertEqual(stats.bytes, sum(len(p) for p in pkts))
        self.assertEqual(stats.transport, {"TCP": 1, "UDP": 1, "ICMP": 1})
        self.assertEqual(stats.duration, 2)

    def test_dns_lookup_recorded(self):
        stats = TrafficStats()
        stats.update(at(ip() / UDP(sport=5000, dport=53) / DNS(rd=1, qd=DNSQR(qname="github.com")), 1))
        self.assertEqual([name for _, name in stats.dns_lookups], ["github.com"])

    def test_port_scan_alert(self):
        stats = TrafficStats()
        for i, port in enumerate(range(20, 40)):  # 20 ports in 2 seconds
            stats.update(at(ip("6.6.6.6", "10.0.0.9") / TCP(dport=port, flags="S"), 100 + i * 0.1))
        self.assertEqual(len(stats.alerts), 1)
        self.assertIn("6.6.6.6", stats.alerts[0][1])

    def test_many_connections_to_one_port_is_not_a_scan(self):
        stats = TrafficStats()
        for i in range(30):
            stats.update(at(ip() / TCP(sport=50000 + i, dport=443, flags="S"), 100 + i * 0.1))
        self.assertEqual(stats.alerts, [])

    def test_slow_ports_outside_window_not_flagged(self):
        stats = TrafficStats()
        for i, port in enumerate(range(20, 40)):  # one port every 5 seconds
            stats.update(at(ip() / TCP(dport=port, flags="S"), 100 + i * 5))
        self.assertEqual(stats.alerts, [])


if __name__ == "__main__":
    unittest.main()
