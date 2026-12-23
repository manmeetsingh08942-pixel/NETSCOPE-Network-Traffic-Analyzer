
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap

packets = [
    Ether() / IP(src="192.168.1.10", dst="192.168.1.20")
    / TCP(sport=50000, dport=80),

    Ether() / IP(src="192.168.1.20", dst="192.168.1.10")
    / TCP(sport=80, dport=50000),

    Ether() / IP(src="192.168.1.10", dst="8.8.8.8")
    / UDP(sport=53000, dport=53)
    / DNS(rd=1, qd=DNSQR(qname="example.com")),

    Ether() / IP(src="192.168.1.15", dst="192.168.1.20")
    / UDP(sport=40000, dport=5001),
]

wrpcap("data/sample.pcap", packets)

print("Sample PCAP created successfully!")
print("File: data/sample.pcap")
print("Total packets:", len(packets))
