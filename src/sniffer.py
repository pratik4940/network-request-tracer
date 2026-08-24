import subprocess
import threading
import time
import os
import sys
import signal
import platform
from datetime import datetime
from src.utils import check_command_exists, get_interface_for_target, is_admin


def _warn(message):
    print(f"[WARN] {message}", file=sys.stderr)


class Sniffer:
    """
    Wraps tshark as a background packet-capture process.

    Startup used to be a blind `time.sleep(20)` before every trace, which
    made every single run pay a fixed 20-second tax whether tshark needed
    1 second or 15 to actually start capturing. This version polls for
    tshark's own "Capturing on" readiness message instead, with a bounded
    timeout as a safety net in case that message format ever changes.
    """

    READY_TIMEOUT_SECONDS = 5.0
    POLL_INTERVAL_SECONDS = 0.05
    # tshark's "Capturing on" message can fire slightly before the capture
    # driver (especially Npcap on Windows) is actually delivering packets.
    # A short fixed buffer after readiness is a pragmatic middle ground
    # between "no wait at all" (misses the handshake) and the old blind
    # 20-second sleep. Only applied when readiness was actually detected.
    POST_READY_BUFFER_SECONDS = 0.3

    def __init__(self, output_dir=None):
        self.output_dir = output_dir or os.path.join("evidence", "wireshark_captures")
        self.process = None
        self.pcap_path = None
        self.is_running = False
        self._ready_event = threading.Event()
        self._stderr_thread = None
        os.makedirs(self.output_dir, exist_ok=True)

    def _watch_stderr(self):
        """
        Runs in a background thread. Reads tshark's stderr line by line and
        sets the ready event as soon as tshark reports it has started
        capturing. This is what lets start() return as soon as tshark is
        actually ready, instead of after an arbitrary fixed delay.
        """
        if not self.process or not self.process.stderr:
            return
        try:
            for line in self.process.stderr:
                if "Capturing on" in line or "Capturing on" in line.lower():
                    self._ready_event.set()
                    break
        except Exception:
            # Process may have been terminated while we were reading; that's
            # fine, the main thread's timeout will handle it.
            pass

    def start(self, target_ip=None, port=443, interface_override=None):
        if not check_command_exists("tshark"):
            _warn("tshark not found. Sniffer disabled.")
            return False

        if not is_admin():
            _warn("Running without administrator/root privileges.")
            _warn("Packet capture may be empty or fail to start.")

        if interface_override:
            interface = interface_override
            print(f"[INFO] Using explicitly requested interface: {interface}")
        else:
            interface = get_interface_for_target(target_ip)
            if interface is None:
                _warn("Could not determine a suitable network interface. "
                      "Defaulting to interface '1' — this is a guess and is "
                      "frequently wrong on machines with multiple adapters "
                      "(Wi-Fi, Ethernet, VPN, virtual). Run 'tshark -D' to "
                      "see the real list and pass '--iface <number>' to "
                      "override.")
                interface = "1"
            else:
                _warn(
                    f"Interface auto-selected as '{interface}' via heuristic "
                    f"matching, which is not always reliable on multi-adapter "
                    f"machines. If PCAP metrics come back empty, run "
                    f"'tshark -D' yourself and pass '--iface <number>' to "
                    f"override."
                )

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.pcap_path = os.path.join(self.output_dir, f"trace_{timestamp}.pcap")

        # No capture filter — capture all traffic on the chosen interface.
        command = ["tshark", "-i", interface, "-w", self.pcap_path]

        print(f"[INFO] Starting sniffer on interface: {interface}")
        print(f"[INFO] Saving PCAP to: {self.pcap_path}")

        try:
            # Platform-specific arguments to enable graceful shutdown on Windows
            kwargs = {
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.PIPE,
                "text": True,
                "bufsize": 1,
            }
            if platform.system().lower() == "windows":
                # Create a new process group so we can send a CTRL_BREAK_EVENT
                # to tshark without killing our own Python script.
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

            self.process = subprocess.Popen(command, **kwargs)
            self.is_running = True

            self._stderr_thread = threading.Thread(target=self._watch_stderr, daemon=True)
            self._stderr_thread.start()

            became_ready = self._ready_event.wait(timeout=self.READY_TIMEOUT_SECONDS)
            if not became_ready:
                _warn(
                    f"tshark did not report readiness within "
                    f"{self.READY_TIMEOUT_SECONDS}s. Proceeding anyway — the "
                    f"capture may miss the very start of the connection. "
                    f"If PCAP metrics are consistently empty, this timeout "
                    f"may need to be increased for your system."
                )
            else:
                # Small buffer for capture-driver warm-up (Npcap on Windows
                # in particular can lag slightly behind its own readiness
                # message). Skipped when we already hit the timeout above —
                # no point adding more delay on a path that's already slow.
                time.sleep(self.POST_READY_BUFFER_SECONDS)

            return True
        except Exception as e:
            _warn(f"Failed to start sniffer: {e}")
            return False

    def stop(self):
        if self.process and self.is_running:
            print("[INFO] Stopping sniffer...")

            # --- NEW: Flush Buffer Delay ---
            # Give the OS and Npcap capture driver a brief moment to deliver
            # the final packets of the connection to dumpcap before we interrupt it.
            time.sleep(1.0)

            try:
                if platform.system().lower() == "windows":
                    # Send a graceful interrupt to the process group on Windows
                    os.kill(self.process.pid, signal.CTRL_BREAK_EVENT)
                else:
                    # SIGTERM works correctly for a clean exit on POSIX systems
                    self.process.terminate()

                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _warn("Graceful stop timed out, forcing kill...")
                self.process.kill()
                self.process.wait()
            self.is_running = False
            print(f"[INFO] Capture saved: {self.pcap_path}")
            return self.pcap_path
        return None