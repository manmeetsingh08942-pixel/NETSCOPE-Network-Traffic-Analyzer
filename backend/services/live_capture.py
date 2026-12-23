
from collections import Counter, deque
from threading import Lock

from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP, DNS


_capture_lock = Lock()
_sniffer = None
_is_running = False

_protocol_counts = Counter()
_recent_packets = deque(maxlen=200)
_total_packets = 0
_total_bytes = 0


def _process_packet(packet):
    global _total_packets, _total_bytes

    try:
        source_ip = "Unknown"
        destination_ip = "Unknown"

        if IP in packet:
            source_ip = packet[IP].src
            destination_ip = packet[IP].dst
        elif IPv6 in packet:
            source_ip = packet[IPv6].src
            destination_ip = packet[IPv6].dst

        if DNS in packet:
            protocol = "DNS"
        elif TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        else:
            protocol = "OTHER"

        packet_size = len(packet)

        packet_info = {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": protocol,
            "packet_size": packet_size,
        }

        with _capture_lock:
            _total_packets += 1
            _total_bytes += packet_size
            _protocol_counts[protocol] += 1
            _recent_packets.append(packet_info)

    except Exception:
        pass


def start_capture():
    global _sniffer, _is_running
    global _total_packets, _total_bytes

    with _capture_lock:
        if _is_running:
            return {
                "status": "already_running",
                "message": "Live capture is already running."
            }

        _total_packets = 0
        _total_bytes = 0
        _protocol_counts.clear()
        _recent_packets.clear()

        try:
            _sniffer = AsyncSniffer(
                iface="Wi-Fi",
prn=_process_packet,
                store=False
            )
            _sniffer.start()
            _is_running = True

            return {
                "status": "started",
                "message": "Live traffic monitoring started."
            }

        except Exception as exc:
            _sniffer = None
            _is_running = False

            raise RuntimeError(
                "Unable to start capture. Check Npcap and permissions."
            ) from exc


def stop_capture():
    global _sniffer, _is_running

    with _capture_lock:
        if not _is_running or _sniffer is None:
            return {
                "status": "already_stopped",
                "message": "Live capture is not running."
            }

        sniffer = _sniffer
        _is_running = False
        _sniffer = None

    try:
        sniffer.stop()
    except Exception as exc:
        raise RuntimeError("Unable to stop live capture.") from exc

    return {
        "status": "stopped",
        "message": "Live traffic monitoring stopped."
    }


def get_live_stats():
    with _capture_lock:
        return {
            "is_running": _is_running,
            "total_packets": _total_packets,
            "total_bytes": _total_bytes,
            "protocols": dict(_protocol_counts),
            "recent_packets": list(reversed(_recent_packets)),
        }
