#!/usr/bin/env python3
"""Generate a small synthetic pcap: SSH brute-force-style connection burst.

Synthetic traffic only (RFC 5737 documentation IPs). 12 TCP SYN packets
from 203.0.113.9 to 198.51.100.7:22 in 11 seconds, plus 3 benign SYNs to
443. Deterministic; requires scapy (pip install scapy).
"""
from scapy.all import IP, TCP, Ether, wrpcap

pkts = []
base = 1765800000.0  # fixed epoch for reproducibility
for i in range(12):
    p = Ether() / IP(src="203.0.113.9", dst="198.51.100.7") / TCP(
        sport=40000 + i, dport=22, flags="S", seq=1000 + i)
    p.time = base + i
    pkts.append(p)
for i in range(3):
    p = Ether() / IP(src="198.51.100.7", dst="192.0.2.50") / TCP(
        sport=50000 + i, dport=443, flags="S", seq=2000 + i)
    p.time = base + 20 + i * 5
    pkts.append(p)
wrpcap("samples/ssh-bruteforce-synthetic.pcap", pkts)
print(f"wrote samples/ssh-bruteforce-synthetic.pcap ({len(pkts)} packets)")
