"""
Generate a synthetic pcap containing several scan signatures + legit traffic.
Useful for offline testing the detector end-to-end.
"""
from __future__ import annotations

import argparse
import random
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import wrpcap

# Our local IP (we pretend to be the target)
LOCAL_IP = "10.0.0.100"

# 1) Nmap-like SYN scan: 50 SYN packets to consecutive ports
SCAN_IP_SYN = "203.0.113.10"

# 2) NULL scan: 8 NULL packets (no flags) to scattered ports
SCAN_IP_NULL = "203.0.113.20"

# 3) Xmas scan: 8 Xmas packets (FIN+PSH+URG)
SCAN_IP_XMAS = "203.0.113.30"

# 4) UDP scan: 25 UDP probes
SCAN_IP_UDP = "203.0.113.40"

# 5) Benign client: a couple of HTTP connections
CLIENT_IP = "198.51.100.5"


def make_syn_scan() -> list:
    pkts = []
    for port in range(20, 70):  # 50 ports
        pkts.append(
            IP(src=SCAN_IP_SYN, dst=LOCAL_IP) / TCP(sport=random.randint(40000, 60000), dport=port, flags="S")
        )
    return pkts


def make_null_scan() -> list:
    pkts = []
    for port in [22, 80, 443, 8080, 3306, 5432, 6379, 9200]:
        pkts.append(
            IP(src=SCAN_IP_NULL, dst=LOCAL_IP) / TCP(sport=random.randint(40000, 60000), dport=port, flags=0)
        )
    return pkts


def make_xmas_scan() -> list:
    pkts = []
    # Xmas = FIN+PSH+URG = "FPU"
    for port in [21, 22, 23, 25, 53, 80, 110, 143]:
        pkts.append(
            IP(src=SCAN_IP_XMAS, dst=LOCAL_IP)
            / TCP(sport=random.randint(40000, 60000), dport=port, flags="FPU")
        )
    return pkts


def make_udp_scan() -> list:
    pkts = []
    for port in [53, 67, 68, 69, 123, 161, 500, 514, 520, 1194,
                 1701, 1812, 1900, 4500, 5060, 5061, 5353, 5683, 6514, 8080,
                 8443, 9000, 9090, 9200, 11211]:
        pkts.append(
            IP(src=SCAN_IP_UDP, dst=LOCAL_IP)
            / UDP(sport=random.randint(40000, 60000), dport=port)
            / b"probe"
        )
    return pkts


def make_legit_client() -> list:
    """A client doing a normal 3-way handshake + GET."""
    sport = 50000
    pkts = [
        IP(src=CLIENT_IP, dst=LOCAL_IP) / TCP(sport=sport, dport=80, flags="S"),
        # We won't simulate the server side; that's fine, the detector
        # only sees client traffic.
    ]
    return pkts


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "-o", "--out", default="./tests/fixtures/synthetic_scan.pcap",
        help="输出 pcap 路径"
    )
    args = parser.parse_args()
    out = Path(args.out).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)

    all_pkts = []
    all_pkts += make_syn_scan()
    all_pkts += make_null_scan()
    all_pkts += make_xmas_scan()
    all_pkts += make_udp_scan()
    all_pkts += make_legit_client()

    # Shuffle so the detector sees them in mixed order
    random.shuffle(all_pkts)

    wrpcap(str(out), all_pkts)
    print(f"wrote {len(all_pkts)} packets to {out}")
    print(f"  SYN scan from:    {SCAN_IP_SYN}  (50 ports)")
    print(f"  NULL scan from:   {SCAN_IP_NULL} (8 ports)")
    print(f"  Xmas scan from:   {SCAN_IP_XMAS} (8 ports)")
    print(f"  UDP scan from:    {SCAN_IP_UDP}  (25 ports)")
    print(f"  Legit client:     {CLIENT_IP}   (1 SYN to :80)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
