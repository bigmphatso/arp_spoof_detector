from scapy.all import sniff, ARP
from datetime import datetime
import time

# Stores stable IP to MAC associations
known_hosts = {}

# Track gratuitous ARP rate
gratuitous_counter = {}
THRESHOLD_GRATUITOUS = 10   # you can adjust for sensitivity (packets per minute)

# Gateway to protect (optional but recommended)
# Well known IP of your network gateway [in an established network]
GATEWAY_IP = "192.168.1.1"


def log_alert(msg):
    """Log alerts to file + print."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    full = f"[{timestamp}] {msg}"
    print(full)
    with open("arpwatch_alerts.log", "a") as f:
        f.write(full + "\n")


def detect_gratuitous(pkt):
    """Detects gratuitous ARP storms."""
    ip = pkt.psrc

    # gratuitous ARP = src IP == dst IP
    if pkt.psrc == pkt.pdst:
        gratuitous_counter.setdefault(ip, 0)
        gratuitous_counter[ip] += 1

        if gratuitous_counter[ip] == THRESHOLD_GRATUITOUS:
            log_alert(f"⚠️ Gratuitous ARP storm detected from {ip}")


def detect_spoof(pkt):
    """Detects spoofed ARP replies."""
    src_ip = pkt.psrc
    src_mac = pkt.hwsrc

    # First time seeing the host - learn it
    if src_ip not in known_hosts:
        known_hosts[src_ip] = src_mac
        return

    # If MAC changed label as suspicious
    if known_hosts[src_ip] != src_mac:
        old = known_hosts[src_ip]
        log_alert(
            f"🚨 ARP SPOOF DETECTED! IP {src_ip} changed MAC "
            f"{old} → {src_mac}"
        )

        # Protect the gateway specifically
        if src_ip == GATEWAY_IP:
            log_alert("🔥 CRITICAL! Gateway MAC has changed - MITM highly likely")

        # Update table after alerting
        known_hosts[src_ip] = src_mac


def process_arp(pkt):
    """Main ARP inspector."""
    if not pkt.haslayer(ARP):
        return

    # Only inspect ARP replies
    if pkt.op != 2:
        return

    detect_spoof(pkt)
    detect_gratuitous(pkt)


def reset_gratuitous_counters():
    """Resets storm counters every 60 seconds."""
    while True:
        time.sleep(60)
        gratuitous_counter.clear()


def start():
    print("👀 Starting ARPwatch-like detector...")
    print("Monitoring ARP traffic in real time...\n")
    sniff(filter="arp", store=False, prn=process_arp)


if __name__ == "__main__":
    start()
