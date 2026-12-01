"""Builds samples/sample.pcap: a realistic mix of home-network traffic plus one port scan.

Lets you test the analyzer without sudo:
  .venv/bin/python tools/make_sample_pcap.py
  .venv/bin/python analyzer.py -r samples/sample.pcap --speed 5
"""

import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

random.seed(7)

ME, ME_MAC = "192.168.1.23", "a4:83:e7:12:34:56"
ROUTER, ROUTER_MAC = "192.168.1.1", "f0:9f:c2:aa:bb:cc"
NAS = "192.168.1.50"
ATTACKER = "192.168.1.66"
START = 1_764_600_000.0

SITES = {
    "github.com": "140.82.112.3",
    "google.com": "142.250.183.14",
    "youtube.com": "142.250.77.46",
    "wikipedia.org": "103.102.166.224",
    "stackoverflow.com": "104.18.32.7",
}

packets = []


def add(t, pkt):
    pkt.time = START + t
    packets.append(pkt)


def out(dst, l4):   # me -> internet
    return Ether(src=ME_MAC, dst=ROUTER_MAC) / IP(src=ME, dst=dst) / l4


def back(src, l4):  # internet -> me
    return Ether(src=ROUTER_MAC, dst=ME_MAC) / IP(src=src, dst=ME) / l4


def dns(t, name, ip):
    qid, port = random.randint(1, 65000), random.randint(50000, 60000)
    add(t, out(ROUTER, UDP(sport=port, dport=53) / DNS(id=qid, rd=1, qd=DNSQR(qname=name))))
    add(t + 0.02, back(ROUTER, UDP(sport=53, dport=port) / DNS(
        id=qid, qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=ip))))


def tcp_session(t, server, dport, n_data, payload=None):
    sport = random.randint(50000, 60000)
    seq, ack = random.randint(1, 10**9), random.randint(1, 10**9)
    add(t, out(server, TCP(sport=sport, dport=dport, flags="S", seq=seq)))
    add(t + 0.03, back(server, TCP(sport=dport, dport=sport, flags="SA", seq=ack, ack=seq + 1)))
    add(t + 0.031, out(server, TCP(sport=sport, dport=dport, flags="A", seq=seq + 1, ack=ack + 1)))
    t += 0.05
    for i in range(n_data):
        body = payload if (payload and i == 0) else Raw(b"x" * random.randint(200, 1400))
        if i % 3 == 0:
            add(t, out(server, TCP(sport=sport, dport=dport, flags="PA") / body))
        else:
            add(t, back(server, TCP(sport=dport, dport=sport, flags="PA") / body))
        t += random.uniform(0.01, 0.15)
    add(t, out(server, TCP(sport=sport, dport=dport, flags="FA")))
    add(t + 0.03, back(server, TCP(sport=dport, dport=sport, flags="FA")))


# Browsing: DNS lookup, then an HTTPS session to each site
t = 0.0
for name, ip in SITES.items():
    dns(t, name, ip)
    tcp_session(t + 0.1, ip, 443, n_data=random.randint(15, 40))
    t += random.uniform(1.5, 3.0)

# One plain HTTP request
dns(3.0, "example.com", "93.184.215.14")
tcp_session(3.1, "93.184.215.14", 80, 6,
            payload=Raw(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))

# Ping 8.8.8.8 four times
for i in range(4):
    add(5 + i, out("8.8.8.8", ICMP(type=8, id=1, seq=i)))
    add(5 + i + 0.018, back("8.8.8.8", ICMP(type=0, id=1, seq=i)))

# ARP: who has the router?
add(0.5, Ether(src=ME_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=ME, pdst=ROUTER))
add(0.51, Ether(src=ROUTER_MAC, dst=ME_MAC) / ARP(op=2, psrc=ROUTER, hwsrc=ROUTER_MAC, pdst=ME))

# NTP time sync
add(1.2, out("17.253.14.123", UDP(sport=123, dport=123) / Raw(b"\x23" + b"\x00" * 47)))
add(1.25, back("17.253.14.123", UDP(sport=123, dport=123) / Raw(b"\x24" + b"\x00" * 47)))

# SSH into the NAS on the local network
tcp_session(7.0, NAS, 22, 20)

# A port scan: one LAN host fires SYNs at 25 ports on this machine in ~3 seconds
for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
                          1433, 1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200]):
    ts = 10.0 + i * 0.12
    add(ts, Ether(src="de:ad:be:ef:00:66", dst=ME_MAC) /
        IP(src=ATTACKER, dst=ME) / TCP(sport=40000 + i, dport=port, flags="S"))
    add(ts + 0.001, Ether(src=ME_MAC, dst="de:ad:be:ef:00:66") /
        IP(src=ME, dst=ATTACKER) / TCP(sport=port, dport=40000 + i, flags="RA"))

packets.sort(key=lambda p: p.time)
out_path = Path(__file__).resolve().parent.parent / "samples" / "sample.pcap"
out_path.parent.mkdir(exist_ok=True)
wrpcap(str(out_path), packets)
print(f"Wrote {len(packets)} packets → {out_path}")
