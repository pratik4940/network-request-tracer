import platform
import subprocess
import re
import socket
import os
import sys
from urllib.parse import urlparse


def _warn(message):
    """Print a diagnostic warning to stderr so failures are never silent."""
    print(f"[WARN] {message}", file=sys.stderr)

def get_os():
    system = platform.system().lower()
    if system == "windows":
        return "windows"
    elif system == "linux":
        return "linux"
    elif system == "darwin":
        return "darwin"
    return "unknown"

def get_null_device():
    return "nul" if get_os() == "windows" else "/dev/null"

def check_command_exists(command):
    try:
        subprocess.run([command, "--version"],
                       capture_output=True,
                       text=True,
                       check=False,
                       timeout=2)
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False

def resolve_hostname(hostname):
    parsed = urlparse(hostname)
    host = parsed.hostname
    if not host:
        return None

    if host == "localhost":
        return "127.0.0.1"

    try:
        addrs = socket.getaddrinfo(host, None)
        for addr in addrs:
            ip = addr[4][0]
            if ":" not in ip:
                return ip
        return addrs[0][4][0] if addrs else None
    except socket.gaierror:
        return None

def is_admin():
    if get_os() == "windows":
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception as e:
            _warn(f"Could not determine admin status on Windows: {e}")
            return False
    return os.geteuid() == 0

def get_interface_for_target(target_ip=None):
    """
    Return the interface number (string) that has a valid IPv4 address.
    This is more reliable than simply taking the first non-loopback interface.
    """
    if not check_command_exists("tshark"):
        return None

    # 1. Get list of interfaces from tshark
    try:
        result = subprocess.run(["tshark", "-D"],
                                capture_output=True,
                                text=True,
                                timeout=5)
        if result.returncode != 0:
            _warn(f"'tshark -D' exited with code {result.returncode}: {result.stderr.strip()}")
            return None
        lines = result.stdout.strip().splitlines()
    except Exception as e:
        _warn(f"Failed to list tshark interfaces: {e}")
        return None

    # 2. Parse interface numbers and names
    interfaces = []
    for line in lines:
        match = re.match(r"^(\d+)\.\s+(.+)$", line)
        if match:
            num = match.group(1)
            name = match.group(2)
            interfaces.append((num, name))

    # 3. Get active interface names with valid IPs
    active_interfaces = _get_active_interface_names()

    # 4. Find the first tshark interface that matches an active name
    for num, name in interfaces:
        for active_name in active_interfaces:
            if active_name in name or name in active_name:
                return num

    # 5. Fallback: first non-loopback interface
    return _get_first_non_loopback_interface()

def _get_active_interface_names():
    """
    Returns a list of interface names that have a valid IPv4 address.
    Uses ipconfig on Windows, ip addr on Linux, ifconfig on macOS.
    """
    os_name = get_os()
    valid_names = []
    ip_pattern = r"(\d+\.\d+\.\d+\.\d+)"

    if os_name == "windows":
        try:
            result = subprocess.run(["ipconfig", "/all"],
                                    capture_output=True,
                                    text=True,
                                    timeout=5)
            if result.returncode == 0:
                lines = result.stdout.splitlines()
                current_adapter = None
                for line in lines:
                    if "adapter" in line and ":" in line:
                        match = re.search(r"adapter\s+(.+?):", line)
                        if match:
                            current_adapter = match.group(1).strip()
                    # IPv4 address line
                    if "IPv4 Address" in line or "IP Address" in line:
                        ip_match = re.search(ip_pattern, line)
                        if ip_match:
                            ip = ip_match.group(1)
                            # Skip loopback and APIPA
                            if not ip.startswith("127.") and not ip.startswith("169.254."):
                                if current_adapter:
                                    valid_names.append(current_adapter)
        except Exception as e:
            _warn(f"Failed to read Windows adapter list via ipconfig: {e}")

    elif os_name == "linux":
        try:
            result = subprocess.run(["ip", "addr", "show"],
                                    capture_output=True,
                                    text=True,
                                    timeout=5)
            if result.returncode == 0:
                lines = result.stdout.splitlines()
                current_interface = None
                for line in lines:
                    if ":" in line and "state" in line:
                        match = re.search(r"^(\d+):\s+([^:]+):", line)
                        if match:
                            current_interface = match.group(2)
                    if "inet " in line:
                        ip_match = re.search(ip_pattern, line)
                        if ip_match:
                            ip = ip_match.group(1)
                            if not ip.startswith("127.") and not ip.startswith("169.254."):
                                if current_interface:
                                    valid_names.append(current_interface)
        except Exception as e:
            _warn(f"Failed to read Linux interfaces via 'ip addr show': {e}")

    elif os_name == "darwin":
        try:
            result = subprocess.run(["ifconfig"],
                                    capture_output=True,
                                    text=True,
                                    timeout=5)
            if result.returncode == 0:
                lines = result.stdout.splitlines()
                current_interface = None
                for line in lines:
                    if ":" in line and "flags" in line:
                        match = re.match(r"^([^:]+):", line)
                        if match:
                            current_interface = match.group(1)
                    if "inet " in line:
                        ip_match = re.search(ip_pattern, line)
                        if ip_match:
                            ip = ip_match.group(1)
                            if not ip.startswith("127.") and not ip.startswith("169.254."):
                                if current_interface:
                                    valid_names.append(current_interface)
        except Exception as e:
            _warn(f"Failed to read macOS interfaces via ifconfig: {e}")

    return valid_names

def _get_first_non_loopback_interface():
    """
    Legacy fallback: returns the first non-loopback interface from tshark -D.
    """
    try:
        result = subprocess.run(["tshark", "-D"],
                                capture_output=True,
                                text=True,
                                timeout=5)
        if result.returncode != 0:
            _warn(f"'tshark -D' exited with code {result.returncode}: {result.stderr.strip()}")
            return "1"

        skip_patterns = r"loopback|virtual|bluetooth|vmware|vbox|npf|nflog|adapter for loopback"
        for line in result.stdout.splitlines():
            if re.search(skip_patterns, line, re.I):
                continue
            match = re.match(r"^(\d+)\.\s+", line)
            if match:
                return match.group(1)
    except Exception as e:
        _warn(f"Failed to determine fallback interface: {e}")
    _warn("No suitable interface found — defaulting to interface '1'. "
          "Run 'tshark -D' yourself to verify this is correct on your machine.")
    return "1"