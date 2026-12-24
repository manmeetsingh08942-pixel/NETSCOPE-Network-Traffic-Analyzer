from datetime import datetime, timezone
from typing import Any


def generate_security_report(
    pcap_summary: dict,
    anomaly_results: dict,
) -> dict:
    """Generate a structured defensive network security report."""

    if not isinstance(pcap_summary, dict):
        raise ValueError("PCAP summary must be a dictionary")

    if not isinstance(anomaly_results, dict):
        raise ValueError("Anomaly results must be a dictionary")

    total_packets = pcap_summary.get("total_packets", 0)
    captured_bytes = pcap_summary.get("captured_bytes", 0)
    protocol_counts = pcap_summary.get("protocol_counts", {})
    findings = anomaly_results.get("findings", [])

    if (
        not isinstance(total_packets, int)
        or isinstance(total_packets, bool)
        or total_packets < 0
    ):
        raise ValueError("Invalid packet count")

    if (
        not isinstance(captured_bytes, int)
        or isinstance(captured_bytes, bool)
        or captured_bytes < 0
    ):
        raise ValueError("Invalid captured byte count")

    if not isinstance(protocol_counts, dict):
        raise ValueError("Invalid protocol counts")

    if not isinstance(findings, list):
        raise ValueError("Invalid anomaly findings")

    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Invalid finding entry")

    report_findings = [
        {
            "type": item.get("type", "unknown"),
            "severity": item.get("severity", "low"),
            "details": item.get("details", ""),
            "recommendation": item.get("recommendation", ""),
        }
        for item in findings
    ]

    severity_counts = {
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for finding in report_findings:
        severity = finding["severity"]
        if severity in severity_counts:
            severity_counts[severity] += 1

    if severity_counts["high"] > 0:
        risk_level = "High"
    elif severity_counts["medium"] > 0:
        risk_level = "Medium"
    elif severity_counts["low"] > 0:
        risk_level = "Low"
    else:
        risk_level = "No Findings"

    return {
        "report_title": "Network Security Analysis Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_packets": total_packets,
            "captured_bytes": captured_bytes,
            "protocol_counts": protocol_counts,
            "total_findings": len(report_findings),
            "severity_counts": severity_counts,
            "risk_level": risk_level,
        },
        "findings": report_findings,
        "disclaimer": (
            "Automated heuristic analysis only. "
            "Findings require human review and do not confirm malicious activity."
        ),
    }