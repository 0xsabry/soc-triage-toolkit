#!/usr/bin/env python3
"""Generate a small synthetic pcap: possible SSH-port SYN burst.

This is a network experiment, separate from the auth-log experiment
(``data/sample_auth.log`` / ST-001..ST-006): the pcap contains only TCP
SYN packets, no SSH authentication attempts or passwords, so it can
show a SYN burst to port 22 but cannot by itself show SSH brute force.

Synthetic traffic only (RFC 5737 documentation IPs). 12 TCP SYN packets
from 203.0.113.9 to 198.51.100.7:22 in 11 seconds, plus 3 benign SYNs to
443.

Timestamps: packet times are fixed at epoch 1765800000
(2025-12-15T12:00:00Z) for reproducibility, so tools reading the pcap
(e.g. Suricata fast.log) show 2025-12-15 packet dates even though the
verification run was executed on 2026-12-15. Packet time is not
execution time.

Optional dependency: requires Scapy (pip install scapy) ONLY to
regenerate this pcap. The toolkit itself and its tests are Python
standard library only and do not import Scapy; the shipped pcap can be
used without it.
"""
from scapy.all import IP, TCP, Ether, wrpcap

pkts = []
base = 1765800000.0  # fixed epoch 2025-12-15T12:00:00Z, reproducibility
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
wrpcap("samples/ssh-port-syn-burst-synthetic.pcap", pkts)
print(f"wrote samples/ssh-port-syn-burst-synthetic.pcap ({len(pkts)} packets)")
