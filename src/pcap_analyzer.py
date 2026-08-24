import subprocess
import os
import sys

CIPHER_MAP = {
    "0xc02b": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "0xc02f": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "0xc030": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "0xc02c": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "0x1301": "TLS_AES_128_GCM_SHA256",
    "0x1302": "TLS_AES_256_GCM_SHA384",
    "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
    "0x009e": "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    "0x009f": "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    "0xcca8": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "0xcca9": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "0xccaa": "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
}


def _warn(message):
    """Print a diagnostic warning to stderr instead of failing silently."""
    print(f"[WARN] {message}", file=sys.stderr)


def _run_tshark(args, timeout=5, label=""):
    """
    Run a tshark subprocess and return its stdout, or None on failure.
    Every failure is logged with the label of the metric being extracted,
    so a broken pcap or a tshark version mismatch shows up instead of
    silently producing a blank field.
    """
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        if result.returncode != 0:
            _warn(f"tshark failed while extracting {label} (exit {result.returncode}): "
                  f"{result.stderr.strip()[:200]}")
            return None
        return result.stdout
    except subprocess.TimeoutExpired:
        _warn(f"tshark timed out after {timeout}s while extracting {label}")
        return None
    except FileNotFoundError:
        _warn("tshark executable not found — was it removed after the initial check?")
        return None
    except Exception as e:
        _warn(f"Unexpected error extracting {label}: {e}")
        return None


def analyze_pcap_metrics(pcap_path, target_ip=None):
    if not os.path.exists(pcap_path) or os.path.getsize(pcap_path) < 100:
        return {"error": "PCAP file is empty or missing."}

    display_filter = "tcp"

    metrics = {
        "tcp_rtt_ms": None,
        "tcp_retransmissions": 0,
        "tls_resumption": False,
        "tls_cipher": None,
        "tls_version": None,
        "alpn_protocol": "Unknown"
    }

    # 1. TCP Handshake RTT
    syn_out = _run_tshark(
        ["tshark", "-r", pcap_path,
         "-Y", f"{display_filter} and (tcp.flags.syn==1 and tcp.flags.ack==0)",
         "-T", "fields", "-e", "frame.time_relative"],
        label="TCP SYN timing"
    )
    if syn_out is not None:
        syn_times = [float(x.strip()) for x in syn_out.splitlines() if x.strip()]
        if syn_times:
            syn_time = min(syn_times)
            synack_out = _run_tshark(
                ["tshark", "-r", pcap_path,
                 "-Y", f"{display_filter} and (tcp.flags.syn==1 and tcp.flags.ack==1)",
                 "-T", "fields", "-e", "frame.time_relative"],
                label="TCP SYN-ACK timing"
            )
            if synack_out is not None:
                synack_times = [float(x.strip()) for x in synack_out.splitlines() if x.strip()]
                if synack_times:
                    synack_time = min(synack_times)
                    metrics["tcp_rtt_ms"] = round((synack_time - syn_time) * 1000, 2)
                else:
                    _warn("No SYN-ACK packet found in pcap — RTT cannot be computed. "
                          "This can happen if the capture started after the handshake, "
                          "or the connection used TLS session resumption over a kept-alive socket.")
        else:
            _warn("No SYN packet found in pcap — RTT cannot be computed.")

    # 2. TCP Retransmissions
    retrans_out = _run_tshark(
        ["tshark", "-r", pcap_path,
         "-Y", f"{display_filter} and tcp.analysis.retransmission",
         "-T", "fields", "-e", "frame.time_relative"],
        label="TCP retransmissions"
    )
    if retrans_out is not None:
        metrics["tcp_retransmissions"] = len([x for x in retrans_out.splitlines() if x.strip()])

    # 3. TLS Session Resumption
    resume_out = _run_tshark(
        ["tshark", "-r", pcap_path,
         "-Y", f"{display_filter} and tls.handshake.extension.type == 35",
         "-T", "fields", "-e", "frame.time_relative"],
        label="TLS session resumption"
    )
    if resume_out is not None and resume_out.strip():
        metrics["tls_resumption"] = True

    # 4. TLS Cipher and Version
    check_out = _run_tshark(
        ["tshark", "-r", pcap_path, "-Y", "tls.handshake.type == 2",
         "-T", "fields", "-e", "frame.number"],
        label="TLS ServerHello presence check"
    )
    if check_out is not None and check_out.strip():
        tls_out = _run_tshark(
            ["tshark", "-r", pcap_path, "-Y", "tls.handshake.type == 2",
             "-T", "fields", "-e", "tls.handshake.ciphersuite", "-e", "tls.record.version"],
            timeout=10, label="TLS cipher/version"
        )
        if tls_out is not None and tls_out.strip():
            for line in tls_out.strip().splitlines():
                parts = line.split("\t")
                if len(parts) >= 1 and parts[0]:
                    raw_cipher = parts[0]
                    metrics["tls_cipher"] = CIPHER_MAP.get(raw_cipher, raw_cipher)
                if len(parts) >= 2 and parts[1] and not metrics["tls_version"]:
                    ver = parts[1]
                    version_map = {
                        "0x0304": "TLSv1.3",
                        "0x0303": "TLSv1.2",
                        "0x0302": "TLSv1.1",
                        "0x0301": "TLSv1.0"
                    }
                    metrics["tls_version"] = version_map.get(ver, ver)

        if not metrics["tls_cipher"]:
            fallback_out = _run_tshark(
                ["tshark", "-r", pcap_path, "-Y", "tls.handshake.type == 2",
                 "-T", "fields", "-e", "tls.ciphersuite"],
                label="TLS cipher (fallback field name)"
            )
            if fallback_out is not None and fallback_out.strip():
                metrics["tls_cipher"] = fallback_out.strip().splitlines()[0]
    else:
        _warn("No TLS ServerHello found in pcap — connection may be plain HTTP, "
              "or the capture missed the handshake.")

    # 5. ALPN Protocol
    # Field name varies across tshark/Wireshark versions and dissector
    # generations. "tls.alpn_protocol" is not a real field on modern
    # tshark; try the known-correct names in order and use the first
    # that the installed tshark actually recognizes.
    alpn_field_candidates = [
        "tls.handshake.extensions_alpn_str",
        "tls.handshake.extensions.alpn.str",
    ]
    for field in alpn_field_candidates:
        alpn_out = _run_tshark(
            ["tshark", "-r", pcap_path, "-Y", field, "-T", "fields", "-e", field],
            label=f"ALPN protocol ({field})"
        )
        if alpn_out is not None:
            if alpn_out.strip():
                alpn = alpn_out.strip().splitlines()[0]
                if "h2" in alpn:
                    metrics["alpn_protocol"] = "HTTP/2"
                elif "http/1" in alpn:
                    metrics["alpn_protocol"] = "HTTP/1.1"
                else:
                    metrics["alpn_protocol"] = alpn
            break  # field name was valid even if no match; don't try the rest

    # 6. Sanity-check the capture itself. Two distinct failure patterns look
    # similar at a glance but have different causes and different fixes:
    #
    #   a) Zero packets total, or zero packets matching the target IP at
    #      all -> capture is on the wrong interface entirely.
    #   b) Outbound packets to the target IP are present but inbound
    #      packets FROM the target IP are completely absent -> the
    #      interface is correct, but the capture driver isn't seeing
    #      return traffic. On Windows this is a well-known Npcap symptom
    #      caused by NIC receive offloading (RSC/LRO) reassembling inbound
    #      segments before they reach the capture layer, or by security
    #      software's WFP callouts sitting below Npcap. The connection
    #      itself works fine (the OS stack still gets the data) — only
    #      the capture is blind to one direction.
    #
    # Distinguishing these matters: telling someone to change interfaces
    # when the interface is already correct just wastes their time.
    total_out = _run_tshark(
        ["tshark", "-r", pcap_path, "-T", "fields", "-e", "frame.number"],
        label="total packet count"
    )
    total_packets = len([x for x in total_out.splitlines() if x.strip()]) if total_out is not None else 0
    metrics["total_packets_captured"] = total_packets

    if total_packets == 0:
        _warn(
            "The pcap file contains zero packets. The capture interface is "
            "almost certainly wrong for this connection (e.g. Wi-Fi vs "
            "Ethernet vs a VPN adapter). Run 'tshark -D' to list interfaces "
            "by name, then re-run with '--iface <number>' to force the "
            "correct one."
        )
    elif target_ip:
        outbound_out = _run_tshark(
            ["tshark", "-r", pcap_path, "-Y", f"ip.dst == {target_ip}",
             "-T", "fields", "-e", "frame.number"],
            label="outbound packets to target IP"
        )
        inbound_out = _run_tshark(
            ["tshark", "-r", pcap_path, "-Y", f"ip.src == {target_ip}",
             "-T", "fields", "-e", "frame.number"],
            label="inbound packets from target IP"
        )
        outbound_count = len([x for x in outbound_out.splitlines() if x.strip()]) if outbound_out is not None else 0
        inbound_count = len([x for x in inbound_out.splitlines() if x.strip()]) if inbound_out is not None else 0
        metrics["outbound_packets_captured"] = outbound_count
        metrics["inbound_packets_captured"] = inbound_count

        if outbound_count == 0 and inbound_count == 0:
            _warn(
                f"Captured {total_packets} packet(s) total, but none to/from "
                f"{target_ip}. The sniffer is very likely listening on the "
                f"wrong interface. Run 'tshark -D' to find the interface "
                f"actually carrying traffic to this host, then re-run with "
                f"'--iface <number>'."
            )
        elif outbound_count > 0 and inbound_count == 0:
            _warn(
                f"Captured {outbound_count} outbound packet(s) to {target_ip} "
                f"but zero inbound packets from it, even though the request "
                f"itself completed successfully. This is the correct "
                f"interface — the capture driver is one-sided, not "
                f"misconfigured. On Windows this is commonly caused by NIC "
                f"receive offloading (RSC/LRO). Try: "
                f"'netsh int tcp set global rsc=disabled' in an elevated "
                f"prompt, then restart the network adapter and re-run. "
                f"Security software with low-level network filtering can "
                f"cause the same symptom."
            )

    return metrics