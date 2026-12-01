# Network Traffic Analyzer

A real-time packet analyzer for the terminal, built with **Python, Scapy and Rich**.
It captures packets from your network card (or a saved `.pcap` file), sorts them by protocol layer, and shows a live dashboard. It also flags port scans.

![dashboard](docs/demo.svg)

## Features

- **Live capture** on any interface, with optional BPF filters (`"tcp port 443"`, `"host 8.8.8.8"`)
- **Protocol breakdown**: transport layer (TCP / UDP / ICMP / ARP) and application layer (HTTPS, DNS, SSH, HTTP…)
- **Top talkers**: which hosts send the most bytes
- **DNS lookups**: which domains are being resolved, live
- **Port-scan detection**: one host sending SYNs to 15+ ports within 10 s
- **Traffic sparkline**: packets per second for the last 30 s
- **Export**: JSON summary report (`-o`), raw packets (`-w`), dashboard image (`--svg`)
- **Offline mode**: analyze or replay any `.pcap` file, with no sudo needed

## How it works

```mermaid
flowchart LR
    A["Network card<br/>or .pcap file"] -->|raw frames| B["Scapy AsyncSniffer<br/><i>analyzer.py</i>"]
    B -->|each packet| C["TrafficStats.update()<br/><i>stats.py</i>"]
    C -->|counters, alerts| D["Rich live dashboard<br/><i>dashboard.py</i>"]
    C -->|on exit| E["JSON report / .pcap / .svg"]
```

Capture runs on a background thread and the dashboard redraws 4×/s on the main thread. A lock keeps them from reading and writing the counters at the same time.

**How each packet is classified** (`stats.classify`):

```mermaid
flowchart TD
    P[packet] --> ARP{ARP?} -->|yes| A1[ARP]
    ARP -->|no| ICMP{ICMP?} -->|yes| I1[ICMP]
    ICMP -->|no| L4{TCP or UDP?}
    L4 -->|yes| PORT{well-known port?<br/>check lower port first}
    PORT -->|443| H[HTTPS]
    PORT -->|53| D[DNS]
    PORT -->|22| S[SSH]
    PORT -->|none| O[OTHER]
    L4 -->|no| X[OTHER-IP / NON-IP]
```

**Port-scan rule**: for every `(source, target)` pair, keep the SYN-only packets (new connection attempts) from the last 10 seconds. If they hit 15 or more different ports, raise an alert once.

| OSI layer | What the tool reads |
|---|---|
| 2 – Data link | Ethernet MACs, ARP requests and replies |
| 3 – Network | IPv4 / IPv6 source and destination, ICMP |
| 4 – Transport | TCP / UDP ports, TCP flags (SYN, ACK, FIN, RST) |
| 7 – Application | Protocol guessed from port, DNS query names |

## Setup

```bash
git clone <this repo> && cd network-traffic-analyzer
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Usage

```bash
# Try it without sudo, using the bundled sample capture (includes a port scan)
.venv/bin/python analyzer.py -r samples/sample.pcap --speed 5

# Live capture (packet capture needs root on macOS/Linux)
sudo .venv/bin/python analyzer.py
sudo .venv/bin/python analyzer.py -i en0 -f "tcp port 443" -t 60 -o report.json

# Save what you captured, analyze it later
sudo .venv/bin/python analyzer.py -t 30 -w capture.pcap
.venv/bin/python analyzer.py -r capture.pcap
```

| Flag | Meaning |
|---|---|
| `-i IFACE` | interface (default: system default, e.g. `en0`) |
| `-r FILE` | read a `.pcap` instead of live capture |
| `-f FILTER` | BPF filter, same syntax as tcpdump/Wireshark capture filters |
| `-c N` / `-t SEC` | stop after N packets / SEC seconds |
| `--speed X` | with `-r`: replay at X× real speed (default: instant) |
| `-o FILE` | save JSON report |
| `-w FILE` | save captured packets as `.pcap` (opens in Wireshark) |
| `--svg FILE` | save the final dashboard as an image |

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python tools/make_sample_pcap.py   # regenerate samples/sample.pcap
```

## Project layout

```
analyzer.py              CLI + capture thread + live refresh loop
stats.py                 packet classification, counters, port-scan detection
dashboard.py             Rich tables and panels
tools/make_sample_pcap.py  builds a synthetic capture for testing
tests/test_stats.py      unit tests
```

## Roadmap

- [ ] SYN-flood / DDoS detection (SYN vs SYN-ACK ratio)
- [ ] GeoIP lookup for top talkers
- [ ] Bandwidth per process
- [ ] Web dashboard (Flask + WebSocket)
