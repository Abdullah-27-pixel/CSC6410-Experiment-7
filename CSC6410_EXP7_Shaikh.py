# Student comments
# Purpose: Analyses three packet captures to classify protocols, pair corresponding packets, and calculate WireGuard encapsulation overhead accurately.
# Logic: Loads captures with Scapy, identifies protocol layers, and matches outer and inner packets using direction, arrival order, and padding size.
# Assumptions: Assumes corresponding packets appear in all relevant captures without packet loss, reordering, or unrelated background traffic distorting matches.
# Testing: Tested on our real experiment captures containing 13 plain packets, 12 encrypted packets, and 10 inner tunnel packets.
# Limitations: Packet pairing can become unreliable when packets are dropped or reordered, or when extra traffic interleaves with test flows.
# Fallback: Confirm non-empty capture files, check filter expressions and field parsers, and inspect raw packets manually if output looks wrong.

from scapy.all import rdpcap, IP, UDP, TCP
from collections import Counter

WG_TYPES = {
    1: "Handshake initiation",
    2: "Handshake response",
    3: "Cookie reply",
    4: "Transport data"
}

files = [
    "underlay_plain.pcap",
    "underlay_encrypted.pcap",
    "inner.pcap"
]

outer = []
inner = []

for filename in files:
    packets = rdpcap(filename)
    protocols = Counter()

    print("\n===", filename, "===")
    print("Total packets:", len(packets))
    print("No.  Frame(B)  IP(B)  Protocol / Details")

    for i, p in enumerate(packets, 1):
        if IP not in p:
            continue

        ip = p[IP]
        protocol = str(ip.proto)
        detail = ""

        if TCP in p:
            protocol = "TCP"
            detail = f"{p[TCP].sport}->{p[TCP].dport}"

        elif UDP in p:
            protocol = "UDP"
            data = bytes(p[UDP].payload)

            if 51820 in (p[UDP].sport, p[UDP].dport) and len(data) >= 4:
                msg = int.from_bytes(data[:4], "little")
                protocol = "WireGuard"
                detail = WG_TYPES.get(msg, "Unknown")
                detail += f", UDP payload={len(data)}"

                if msg == 4 and len(data) > 32:
                    counter = int.from_bytes(data[8:16], "little")
                    detail += f", counter={counter}"
                    outer.append((i, ip.src, ip.len))

        if filename == "inner.pcap":
            inner.append((i, ip.src, ip.len))

        protocols[protocol] += 1
        print(f"{i:3}  {len(p):8}  {ip.len:5}  {protocol} {detail}")

    print("Protocol counts:", dict(protocols))

print("\n=== WireGuard Overhead Comparison ===")
print("Outer# Inner# Outer_IP Inner_IP Overhead Padding")

for outer_src, inner_src in [
    ("192.0.2.1", "10.99.0.1"),
    ("192.0.2.2", "10.99.0.2")
]:
    o = [x for x in outer if x[1] == outer_src]
    n = [x for x in inner if x[1] == inner_src]

    if len(o) != len(n):
        print("Packet count mismatch:", outer_src)
        continue

    for op, ip in zip(o, n):
        overhead = op[2] - ip[2]
        padding = overhead - 60
        expected = (-ip[2]) % 16

        if padding != expected:
            print("Size mismatch:", op[0], ip[0])
            continue

        print(f"{op[0]:6} {ip[0]:6} {op[2]:8} {ip[2]:8} {overhead:8} {padding:7}")

