import subprocess
import re
import sys
from src.utils import get_null_device


def _warn(message):
    print(f"[WARN] {message}", file=sys.stderr)


def trace_with_curl(url, timeout_seconds=30):
    null_device = get_null_device()

    # remote_ip/remote_port come from curl's own connection info (available
    # since curl 7.75.0) rather than being regex-scraped out of the verbose
    # log below. That log format is not a stable contract across curl
    # builds/versions, so we only fall back to parsing it if remote_ip comes
    # back empty (e.g. on a very old curl).
    timing_format = (
        "dns:%{time_namelookup}\n"
        "tcp:%{time_connect}\n"
        "tls:%{time_appconnect}\n"
        "ttfb:%{time_starttransfer}\n"
        "total:%{time_total}\n"
        "remote_ip:%{remote_ip}\n"
    )

    command = [
        "curl", "-v", url,
        "-o", null_device,
        "-w", timing_format
    ]

    print("[INFO] Sending request and capturing handshake timings...")

    try:
        result = subprocess.run(command,
                                capture_output=True,
                                text=True,
                                timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        _warn(f"curl timed out after {timeout_seconds} seconds")
        return None
    except FileNotFoundError:
        _warn("curl executable not found on PATH")
        return None

    verbose_log = result.stderr
    timing_data = result.stdout

    if result.returncode != 0:
        _warn(f"curl exited with code {result.returncode}. "
              f"The request may have failed (bad URL, connection refused, TLS error, etc). "
              f"Timings below may be incomplete or zero.")

    timings = {}
    ip_from_w = ""
    for line in timing_data.strip().splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            if key == "remote_ip":
                ip_from_w = value.strip()
                continue
            try:
                timings[key] = float(value) * 1000.0
            except ValueError:
                _warn(f"Could not parse timing value for '{key}': {value!r}")
                timings[key] = 0.0

    ip_address = ip_from_w
    if not ip_address:
        # Fallback for curl builds older than 7.75.0 that don't support
        # %{remote_ip}. This is the fragile path — flagged so it's obvious
        # in logs which extraction method actually ran.
        _warn("curl did not report remote_ip via -w (curl < 7.75.0?); "
              "falling back to parsing verbose log, which is less reliable.")
        ip_match = re.search(r"Connected to .*?\(([^)]+)\)", verbose_log)
        ip_address = ip_match.group(1) if ip_match else ""
        if not ip_address:
            _warn("Could not determine remote IP from curl output at all.")

    # curl has no -w variable for the negotiated cipher suite, so this part
    # still has to scrape the verbose log. It's a known soft spot — see
    # README limitations.
    cipher_match = re.search(r"(TLS_[A-Z0-9_]+|ECDHE_[A-Z0-9_]+|DHE_[A-Z0-9_]+)", verbose_log, re.IGNORECASE)
    tls_cipher = cipher_match.group(1) if cipher_match else "Not Available"

    return {
        "ip": ip_address,
        "tls_cipher": tls_cipher,
        "timings": timings,
        "raw_log": verbose_log,
        "raw_timing": timing_data
    }


def calculate_breakdown(timings):
    dns = timings.get("dns", 0.0)
    tcp = timings.get("tcp", 0.0) - dns
    tls = timings.get("tls", 0.0) - timings.get("tcp", 0.0)
    server_processing = timings.get("ttfb", 0.0) - timings.get("tls", 0.0)
    response_transfer = timings.get("total", 0.0) - timings.get("ttfb", 0.0)

    return {
        "dns": max(0.0, dns),
        "tcp": max(0.0, tcp),
        "tls": max(0.0, tls),
        "server_processing": max(0.0, server_processing),
        "response_transfer": max(0.0, response_transfer),
        "total": max(0.0, timings.get("total", 0.0))
    }