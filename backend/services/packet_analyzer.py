
from collections import Counter
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, DNS


def analyze_pcap(file_path: str):
    packets = rdpcap(file_path)

    protocol_counts = Counter()
    source_ips = Counter()
    destination_ips = Counter()

    total_bytes = 0
    packet_details = []

    for packet in packets:
        packet_size = len(packet)
        total_bytes += packet_size

        source_ip = "Unknown"
        destination_ip = "Unknown"

        if IP in packet:
            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

        elif IPv6 in packet:
            source_ip = packet[IPv6].src
            destination_ip = packet[IPv6].dst

        source_ips[source_ip] += 1
        destination_ips[destination_ip] += 1

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        else:
            protocol = "OTHER"

        if DNS in packet:
            protocol_counts["DNS"] += 1

        protocol_counts[protocol] += 1

        packet_details.append({
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "packet_size": packet_size
        })

    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "protocols": dict(protocol_counts),
        "top_source_ips": source_ips.most_common(10),
        "top_destination_ips": destination_ips.most_common(10),
        "packets": packet_details[:100]
    }
