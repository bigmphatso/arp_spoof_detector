from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from threading import Event, Thread
from typing import Any, Callable, Dict, Optional
import argparse
import time

try:
    from scapy.all import ARP as ARP  # type: ignore
except Exception:  # pragma: no cover - fallback for restricted test environments
    ARP = object()


@dataclass
class DetectorConfig:
    gateway_ip: str = "192.168.1.1"
    gratuitous_threshold: int = 10
    alert_log_path: str = "arpwatch_alerts.log"
    counter_reset_seconds: int = 60


class ArpSpoofDetector:
    """Detect ARP spoofing and gratuitous ARP storms in live traffic."""

    def __init__(
        self,
        config: Optional[DetectorConfig] = None,
        alert_callback: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.config = config or DetectorConfig()
        self.known_hosts: Dict[str, str] = {}
        self.gratuitous_counter: Dict[str, int] = {}
        self._alert_callback = alert_callback

    def log_alert(self, msg: str) -> None:
        """Log alerts to file and optionally call a custom callback."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        full = f"[{timestamp}] {msg}"

        if self._alert_callback is not None:
            self._alert_callback(full)
        else:
            print(full)

        with open(self.config.alert_log_path, "a", encoding="utf-8") as log_file:
            log_file.write(full + "\n")

    def detect_gratuitous(self, pkt: Any) -> None:
        """Detect gratuitous ARP storms by tracking repeating source IPs."""
        if pkt.psrc != pkt.pdst:
            return

        ip = pkt.psrc
        self.gratuitous_counter[ip] = self.gratuitous_counter.get(ip, 0) + 1

        if self.gratuitous_counter[ip] == self.config.gratuitous_threshold:
            self.log_alert(f"Gratuitous ARP storm detected from {ip}")

    def detect_spoof(self, pkt: Any) -> None:
        """Detect spoofed ARP replies when a learned IP maps to a new MAC."""
        src_ip = pkt.psrc
        src_mac = pkt.hwsrc

        if src_ip not in self.known_hosts:
            self.known_hosts[src_ip] = src_mac
            return

        if self.known_hosts[src_ip] != src_mac:
            old_mac = self.known_hosts[src_ip]
            self.log_alert(
                f"ARP SPOOF DETECTED! IP {src_ip} changed MAC {old_mac} -> {src_mac}"
            )

            if src_ip == self.config.gateway_ip:
                self.log_alert("CRITICAL! Gateway MAC has changed - MITM highly likely")

            self.known_hosts[src_ip] = src_mac

    def process_arp(self, pkt: Any) -> None:
        """Main ARP packet inspector."""
        if not pkt.haslayer(ARP):
            return

        if pkt.op != 2:
            return

        self.detect_spoof(pkt)
        self.detect_gratuitous(pkt)

    def reset_gratuitous_counters(
        self,
        stop_event: Optional[Event] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        """Reset storm counters periodically until stopped."""
        stop_event = stop_event or Event()

        while not stop_event.is_set():
            sleep_fn(self.config.counter_reset_seconds)
            self.gratuitous_counter.clear()

    def start(self, interface: Optional[str] = None) -> None:
        """Start ARP traffic monitoring."""
        print("Starting ARPwatch-like detector...")
        print("Monitoring ARP traffic in real time...\n")

        try:
            from scapy.all import sniff
        except Exception as exc:  # pragma: no cover - runtime only
            raise RuntimeError(
                "Scapy sniff backend could not be loaded. "
                "Ensure scapy is installed and run with sufficient permissions."
            ) from exc

        stop_event = Event()
        reset_thread = Thread(
            target=self.reset_gratuitous_counters,
            kwargs={"stop_event": stop_event},
            daemon=True,
        )
        reset_thread.start()

        try:
            sniff(filter="arp", store=False, prn=self.process_arp, iface=interface)
        finally:
            stop_event.set()
            reset_thread.join(timeout=1)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ARP spoofing detector")
    parser.add_argument("--gateway-ip", default="192.168.1.1", help="Gateway IP to protect")
    parser.add_argument(
        "--threshold",
        type=int,
        default=10,
        help="Gratuitous ARP threshold per reset window",
    )
    parser.add_argument("--iface", default=None, help="Network interface to monitor")
    parser.add_argument(
        "--log-file",
        default="arpwatch_alerts.log",
        help="Alert log output file",
    )
    parser.add_argument(
        "--counter-reset-seconds",
        type=int,
        default=60,
        help="Seconds before gratuitous ARP counters are reset",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.threshold <= 0:
        raise ValueError("--threshold must be greater than 0")

    if args.counter_reset_seconds <= 0:
        raise ValueError("--counter-reset-seconds must be greater than 0")

    config = DetectorConfig(
        gateway_ip=args.gateway_ip,
        gratuitous_threshold=args.threshold,
        alert_log_path=args.log_file,
        counter_reset_seconds=args.counter_reset_seconds,
    )

    detector = ArpSpoofDetector(config=config)
    detector.start(interface=args.iface)


if __name__ == "__main__":
    main()
