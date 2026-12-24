
import ipaddress


TCP_FLAGS = {
    0x01: "FIN",
    0x02: "SYN",
    0x04: "RST",
    0x08: "PSH",
    0x10: "ACK",
    0x20: "URG",
    0x40: "ECE",
    0x80: "CWR",
}


def analyze_tcp_segment(segment: bytes, source_ip: str, destination_ip: str) -> dict:
    """Extract TCP header metadata without reading application payload."""

    if not isinstance(segment, bytes) or len(segment) < 20:
        raise ValueError("Invalid TCP segment: minimum 20 bytes required")

    try:
        source_ip = str(ipaddress.ip_address(source_ip))
        destination_ip = str(ipaddress.ip_address(destination_ip))
    except ValueError as exc:
        raise ValueError("Invalid IP address") from exc

    header_length = (segment[12] >> 4) * 4

    if header_length < 20 or header_length > len(segment):
        raise ValueError("Invalid TCP header length")

    flags_value = segment[13]
    flags = [
        name for bit, name in TCP_FLAGS.items()
        if flags_value & bit
    ]

    return {
        "protocol": "TCP",
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": int.from_bytes(segment[0:2], "big"),
        "destination_port": int.from_bytes(segment[2:4], "big"),
        "sequence_number": int.from_bytes(segment[4:8], "big"),
        "acknowledgment_number": int.from_bytes(segment[8:12], "big"),
        "header_length": header_length,
        "flags": flags,
        "window_size": int.from_bytes(segment[14:16], "big"),
        "payload_size": len(segment) - header_length,
    }
