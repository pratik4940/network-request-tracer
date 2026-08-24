import os
import json
from datetime import datetime

def build_report(url, curl_data, breakdown, pcap_path=None):
    """
    Generate a professional markdown-style table and save a JSON report.
    Returns the report dictionary.
    """
    ip = curl_data.get("ip", "Unknown")
    tls = curl_data.get("tls_cipher", "Unknown")
    timings = curl_data.get("timings", {})

    report = {
        "timestamp": datetime.now().isoformat(),
        "target_url": url,
        "target_ip": ip,
        "tls_cipher": tls,
        "timeline": {
            "dns_lookup_ms": round(breakdown.get("dns", 0.0), 2),
            "tcp_handshake_ms": round(breakdown.get("tcp", 0.0), 2),
            "tls_negotiation_ms": round(breakdown.get("tls", 0.0), 2),
            "server_processing_ms": round(breakdown.get("server_processing", 0.0), 2),
            "response_transfer_ms": round(breakdown.get("response_transfer", 0.0), 2),
            "total_ms": round(breakdown.get("total", 0.0), 2)
        },
        "pcap_file": pcap_path if pcap_path else "Not captured"
    }

    # Save JSON report
    os.makedirs("evidence", exist_ok=True)
    json_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join("evidence", f"report_{json_timestamp}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    # Print a clean table to the terminal
    print("\n" + "=" * 70)
    print("NETWORK REQUEST TIMELINE REPORT")
    print("=" * 70)
    print("Target URL    : " + url)
    print("Server IP     : " + ip)
    print("TLS Cipher    : " + tls)
    print("-" * 70)
    print("{:<20} {:>15} {:>15}".format("Step", "Duration (ms)", "% of Total"))
    print("-" * 70)

    total = breakdown.get("total", 1.0)
    steps = [
        ("DNS Lookup", breakdown.get("dns", 0.0)),
        ("TCP Handshake", breakdown.get("tcp", 0.0)),
        ("TLS Negotiation", breakdown.get("tls", 0.0)),
        ("Server Processing", breakdown.get("server_processing", 0.0)),
        ("Response Transfer", breakdown.get("response_transfer", 0.0)),
    ]

    for name, value in steps:
        percent = (value / total * 100.0) if total > 0 else 0.0
        print("{:<20} {:>15.2f} {:>14.1f}%".format(name, value, percent))

    print("-" * 70)
    print("{:<20} {:>15.2f} {:>15}".format("TOTAL", total, "100.0%"))
    print("=" * 70)
    print("JSON report saved to: " + json_path)
    if pcap_path:
        print("PCAP file saved to : " + pcap_path)
    print("=" * 70 + "\n")

    return report
