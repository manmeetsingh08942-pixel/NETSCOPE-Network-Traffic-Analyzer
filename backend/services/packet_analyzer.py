
from collections import Counter
from datetime import datetime, timezone

from scapy.all import (
    rdpcap,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    DNS,
    ARP,
)


def identify_protocol(packet):
    if ARP in packet:
        return "ARP"

    if DNS in packet:
        return "DNS"

    if TCP in packet:
        src = int(packet[TCP].sport)
        dst = int(packet[TCP].dport)
        ports = {src, dst}

        if 443 in ports or 8443 in ports:
            return "HTTPS"
        if 80 in ports or 8080 in ports:
            return "HTTP"
        if 22 in ports:
            return "SSH"
        if 25 in ports or 587 in ports:
            return "SMTP"
        if 21 in ports:
            return "FTP"

        return "TCP"

    if UDP in packet:
        src = int(packet[UDP].sport)
        dst = int(packet[UDP].dport)
        ports = {src, dst}

        if 67 in ports or 68 in ports:
            return "DHCP"
        if 443 in ports:
            return "QUIC"
        if 123 in ports:
            return "NTP"

        return "UDP"

    if ICMP in packet:
        return "ICMP"

    if IPv6 in packet:
        return "IPv6"

    if IP in packet:
        return "IPv4"

    return "OTHER"


def analyze_pcap(file_path: str):
    packets = rdpcap(file_path)

    protocol_counts = Counter()
    source_ips = Counter()
    destination_ips = Counter()

    total_bytes = 0
    packet_details = []

    for packet_number, packet in enumerate(packets, start=1):
        packet_size = len(packet)
        total_bytes += packet_size

        source_ip = "Unknown"
        destination_ip = "Unknown"

        network_protocol = "OTHER"

        if IP in packet:
            source_ip = packet[IP].src
            destination_ip = packet[IP].dst
            network_protocol = "IPv4"

        elif IPv6 in packet:
            source_ip = packet[IPv6].src
            destination_ip = packet[IPv6].dst
            network_protocol = "IPv6"

        elif ARP in packet:
            source_ip = packet[ARP].psrc
            destination_ip = packet[ARP].pdst
            network_protocol = "ARP"

        protocol = identify_protocol(packet)

        protocol_counts[protocol] += 1

        source_ips[source_ip] += 1
        destination_ips[destination_ip] += 1

        source_port = None
        destination_port = None
        transport_protocol = "OTHER"

        if TCP in packet:
            source_port = int(packet[TCP].sport)
            destination_port = int(packet[TCP].dport)
            transport_protocol = "TCP"

        elif UDP in packet:
            source_port = int(packet[UDP].sport)
            destination_port = int(packet[UDP].dport)
            transport_protocol = "UDP"

        elif ICMP in packet:
            transport_protocol = "ICMP"

        try:
            timestamp = datetime.fromtimestamp(
                float(packet.time),
                tz=timezone.utc
            ).isoformat()
        except (ValueError, TypeError, OverflowError):
            timestamp = None

        packet_details.append({
            "packet_number": packet_number,
            "timestamp": timestamp,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "network_protocol": network_protocol,
            "transport_protocol": transport_protocol,
            "protocol": protocol,
            "packet_size": packet_size,
        })

    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "protocols": dict(protocol_counts),
        "top_source_ips": source_ips.most_common(10),
        "top_destination_ips": destination_ips.most_common(10),
        "packets": packet_details[:100]
    }
