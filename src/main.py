import sys
import os
import signal
import atexit
import json
from datetime import datetime

project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from src.curl_tracer import trace_with_curl, calculate_breakdown
from src.sniffer import Sniffer
from src.pcap_analyzer import analyze_pcap_metrics
from src.utils import check_command_exists, resolve_hostname

sniffer = None

def cleanup():
    if sniffer:
        sniffer.stop()

def signal_handler(sig, frame):
    print("\n[INFO] Interrupted. Cleaning up...")
    cleanup()
    sys.exit(0)

def print_section(title):
    print("\n" + title)
    print("-" * len(title))

def main():
    global sniffer

    if len(sys.argv) < 2:
        print("Usage: python src/main.py <url> [--iface <number>]")
        print("Example: python src/main.py https://google.com")
        print("Example: python src/main.py https://google.com --iface 3")
        print()
        print("Run 'tshark -D' to list interface numbers if PCAP metrics")
        print("come back empty — auto-detection can pick the wrong adapter")
        print("on machines with multiple network interfaces (Wi-Fi, Ethernet,")
        print("VPN, virtual adapters).")
        sys.exit(1)

    url = sys.argv[1]
    interface_override = None
    if "--iface" in sys.argv:
        idx = sys.argv.index("--iface")
        if idx + 1 >= len(sys.argv):
            print("[ERROR] --iface requires a value, e.g. --iface 3")
            sys.exit(1)
        interface_override = sys.argv[idx + 1]
    print("\nNetwork Request Tracer - Analysis Report")
    print("=" * 60)
    print(f"Target URL: {url}\n")

    if not check_command_exists("curl"):
        print("[ERROR] curl not found. Please install curl.")
        sys.exit(1)

    target_ip = resolve_hostname(url)
    if target_ip:
        print(f"Resolved IP: {target_ip}")
    else:
        print("Warning: Could not resolve hostname. Sniffer will capture all traffic.")

    port = 443 if url.startswith("https://") else 80

    sniffer = Sniffer()
    sniffer_started = sniffer.start(target_ip=target_ip, port=port, interface_override=interface_override)

    signal.signal(signal.SIGINT, signal_handler)
    atexit.register(cleanup)

    curl_data = trace_with_curl(url)
    if curl_data is None:
        print("[ERROR] curl failed. Aborting.")
        if sniffer_started:
            sniffer.stop()
        sys.exit(1)

    timings = curl_data.get("timings", {})
    breakdown = calculate_breakdown(timings)

    pcap_path = None
    if sniffer_started:
        pcap_path = sniffer.stop()

    pcap_metrics = {}
    if pcap_path and os.path.exists(pcap_path) and os.path.getsize(pcap_path) > 100:
        pcap_metrics = analyze_pcap_metrics(pcap_path, target_ip=target_ip)
    else:
        pcap_metrics = {"error": "PCAP not available or empty"}

    display_cipher = curl_data.get('tls_cipher', 'Not Available')
    if display_cipher == "Not Available" and pcap_metrics.get("tls_cipher"):
        display_cipher = pcap_metrics["tls_cipher"]

    # --- SECTION 1: TIMING BREAKDOWN ---
    print_section("TIMING BREAKDOWN")
    print(f"  Server IP     : {curl_data.get('ip', 'Unknown')}")
    print(f"  TLS Cipher    : {display_cipher}")
    print("  " + "-" * 50)
    print(f"  {'Step':<20} {'Duration (ms)':>15} {'% of Total':>15}")
    print("  " + "-" * 50)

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
        print(f"  {name:<20} {value:>15.2f} {percent:>14.1f}%")

    print("  " + "-" * 50)
    print(f"  {'TOTAL':<20} {total:>15.2f} {'100.0%':>15}")
    print("=" * 60)

    # --- SECTION 2: PERFORMANCE ANALYSIS ---
    print_section("PERFORMANCE ANALYSIS")
    observations = generate_diagnostics(breakdown, pcap_metrics)
    for obs in observations:
        print(f"  {obs}")
    print("=" * 60)

    # --- SECTION 3: PCAP METRICS ---
    if "error" not in pcap_metrics:
        has_metrics = any([
            pcap_metrics.get("tcp_rtt_ms") is not None,
            pcap_metrics.get("tcp_retransmissions", 0) > 0,
            pcap_metrics.get("tls_resumption") is not None,
            pcap_metrics.get("tls_cipher"),
            pcap_metrics.get("tls_version"),
            pcap_metrics.get("alpn_protocol") != "Unknown"
        ])
        if has_metrics:
            print_section("PCAP METRICS")
            if pcap_metrics.get("tcp_rtt_ms") is not None:
                print(f"  TCP SYN->SYN-ACK RTT : {pcap_metrics['tcp_rtt_ms']:.2f} ms")
            if pcap_metrics.get("tcp_retransmissions", 0) > 0:
                print(f"  TCP Retransmissions   : {pcap_metrics['tcp_retransmissions']}")
            if pcap_metrics.get("tls_resumption") is not None:
                if pcap_metrics["tls_resumption"]:
                    print("  TLS Session Resumption: Used (0-RTT)")
                else:
                    print("  TLS Session Resumption: Not used")
            if pcap_metrics.get("tls_version"):
                print(f"  TLS Version           : {pcap_metrics['tls_version']}")
            if pcap_metrics.get("tls_cipher"):
                print(f"  TLS Cipher            : {pcap_metrics['tls_cipher']}")
            if pcap_metrics.get("alpn_protocol") and pcap_metrics["alpn_protocol"] != "Unknown":
                print(f"  Negotiated Protocol   : {pcap_metrics['alpn_protocol']}")
            print("=" * 60)

        # Flag a capture that ran but likely missed part of the connection —
        # this is easy to miss if you're only skimming the numeric fields.
        # Two distinct patterns, two distinct fixes — see pcap_analyzer.py.
        total_captured = pcap_metrics.get("total_packets_captured")
        outbound = pcap_metrics.get("outbound_packets_captured")
        inbound = pcap_metrics.get("inbound_packets_captured")
        if total_captured == 0:
            print("\n[WARNING] PCAP capture recorded zero packets. The interface")
            print("          is almost certainly wrong. Run 'tshark -D' and pass")
            print("          '--iface <number>' to fix this.")
        elif outbound is not None and outbound > 0 and inbound == 0:
            print("\n[WARNING] Captured outbound traffic but zero packets back from")
            print("          the target — the connection worked, but capture is")
            print("          one-sided. On Windows this is often NIC receive")
            print("          offloading (RSC/LRO). Try 'netsh int tcp set global")
            print("          rsc=disabled' (elevated) and restart the adapter.")
        elif outbound == 0 and inbound == 0:
            print(f"\n[WARNING] Captured {total_captured} packet(s) but none to/from")
            print(f"          the target IP. Wrong interface likely — see")
            print(f"          'tshark -D' and '--iface <number>'.")

    # --- SECTION 4: OUTPUT FILES ---
    print_section("OUTPUT FILES")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join("evidence", f"report_{timestamp}.json")
    os.makedirs("evidence", exist_ok=True)
    report = {
        "timestamp": datetime.now().isoformat(),
        "target_url": url,
        "target_ip": curl_data.get("ip", ""),
        "tls_cipher": display_cipher,
        "timeline": breakdown,
        "pcap_file": pcap_path if pcap_path else "Not captured",
        "pcap_metrics": pcap_metrics
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"  JSON report : {json_path}")
    if pcap_path:
        print(f"  PCAP file   : {pcap_path}")
    print("=" * 60 + "\n")

def generate_diagnostics(breakdown, pcap_metrics):
    total = breakdown.get("total", 0.0)
    if total <= 0:
        return ["No timing data available."]

    steps = [
        ("DNS Lookup", breakdown.get("dns", 0.0)),
        ("TCP Handshake", breakdown.get("tcp", 0.0)),
        ("TLS Negotiation", breakdown.get("tls", 0.0)),
        ("Server Processing", breakdown.get("server_processing", 0.0)),
        ("Response Transfer", breakdown.get("response_transfer", 0.0)),
    ]

    valid_steps = [(name, duration) for name, duration in steps if duration > 0.5]
    if not valid_steps:
        return ["All steps completed near-instantaneously (under 0.5ms)."]

    dominant_name, dominant_duration = max(valid_steps, key=lambda x: x[1])
    dominant_percent = (dominant_duration / total) * 100

    observations = []

    if dominant_percent > 50:
        observations.append(
            f"{dominant_name} consumed {dominant_percent:.1f}% of total time "
            f"({dominant_duration:.1f} ms), dominating the request."
        )

        if dominant_name == "DNS Lookup":
            observations.append(
                "  -> DNS resolution dominates. Consider using a faster resolver "
                "(e.g., 1.1.1.1) or enabling DNS caching."
            )
        elif dominant_name == "TCP Handshake":
            if "tcp_rtt_ms" in pcap_metrics and pcap_metrics["tcp_rtt_ms"] is not None:
                rtt = pcap_metrics["tcp_rtt_ms"]
                observations.append(f"  -> PCAP shows SYN->SYN-ACK RTT: {rtt:.1f} ms.")
            retrans = pcap_metrics.get("tcp_retransmissions", 0)
            if retrans > 0:
                observations.append(f"  -> WARNING: {retrans} TCP retransmission(s) detected.")
            observations.append(
                "  -> Network handshake dominates. This suggests high latency or packet loss. "
                "Check physical distance or network congestion."
            )
        elif dominant_name == "TLS Negotiation":
            resumption_used = pcap_metrics.get("tls_resumption") is True
            retrans = pcap_metrics.get("tcp_retransmissions", 0)

            if resumption_used:
                observations.append(
                    "  -> TLS session resumption was used (0-RTT). This means the "
                    "handshake cost is minimized; the delay is likely due to network "
                    "latency or packet loss rather than server CPU."
                )
                if retrans > 0:
                    observations.append(
                        f"  -> {retrans} TCP retransmission(s) were detected. "
                        "This confirms network instability is the bottleneck."
                    )
                observations.append(
                    "  -> Consider using a CDN closer to your location, or "
                    "check your network path for packet loss."
                )
            else:
                observations.append(
                    "  -> TLS session resumption was NOT used. A full handshake "
                    "requires more server CPU and network round-trips."
                )
                if retrans > 0:
                    observations.append(
                        f"  -> {retrans} TCP retransmission(s) were also detected, "
                        "adding to the delay."
                    )
                observations.append(
                    "  -> Enable TLS session resumption on the server and client "
                    "to reduce latency on repeat requests."
                )
        elif dominant_name == "Server Processing":
            observations.append(
                "  -> Server-side processing dominates. Investigate backend logs, "
                "database query performance, or caching strategies."
            )
        elif dominant_name == "Response Transfer":
            observations.append(
                "  -> Response transfer dominates. The payload is large relative to "
                "available bandwidth. Consider compression, pagination, or a CDN."
            )
    else:
        observations.append(
            "No single step dominates. The total time is distributed across layers."
        )
        sorted_steps = sorted(valid_steps, key=lambda x: x[1], reverse=True)
        if len(sorted_steps) >= 2:
            top1_name, top1_dur = sorted_steps[0]
            top2_name, top2_dur = sorted_steps[1]
            combined = (top1_dur + top2_dur) / total * 100
            if combined > 65:
                observations.append(
                    f"  -> Combined, {top1_name} and {top2_name} account for "
                    f"{combined:.1f}% of total time. Consider optimizing both layers."
                )

    if total < 200:
        observations.append("Overall: Excellent response time (< 200 ms).")
    elif total < 500:
        observations.append("Overall: Good response time (< 500 ms).")
    elif total < 1000:
        observations.append("Overall: Moderate response time (500-1000 ms).")
    else:
        observations.append("Overall: Slow response time (> 1000 ms).")

    return observations

if __name__ == "__main__":
    main()