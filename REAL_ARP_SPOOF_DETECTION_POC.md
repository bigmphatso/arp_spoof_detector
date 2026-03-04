# Real ARP Spoof Detection Proof of Concept (3 Devices)

This guide demonstrates a **real ARP spoof attack** in a controlled lab and shows how this project detects it.

## Scope and Safety

- Perform this only on a network you own or are explicitly authorized to test.
- Use an isolated lab VLAN or a dedicated test Wi-Fi/LAN.
- Do not run these steps on production or shared networks.

## Lab Topology (Minimum 3 Devices)

Use these three systems on the same subnet:

1. **Default Gateway/Router**
2. **Victim/Monitored Host** (runs `arp_spoof_detector.py`)
3. **Attacker Host** (runs ARP spoof tool)

Example IP layout:

- Gateway: `192.168.1.1`
- Victim: `192.168.1.50`
- Attacker: `192.168.1.200`

## Prerequisites

On the victim (detector host):

```bash
cd /home/hunter/Documents/reign/arp_spoof_detector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On attacker (Kali/Ubuntu):

```bash
sudo apt update
sudo apt install -y dsniff iproute2
```

Optional packet visibility (victim and/or attacker):

```bash
sudo apt install -y tcpdump
```

## Step 1: Verify Clean Baseline

On victim, verify current gateway MAC mapping:

```bash
ip route | grep default
arp -n | grep 192.168.1.1
```

If no ARP entry appears yet, ping gateway once:

```bash
ping -c 1 192.168.1.1
arp -n | grep 192.168.1.1
```

Record the gateway MAC shown here. This is your known-good baseline.

## Step 2: Start Detector on Victim

Run detector with strict settings for easy demonstration:

```bash
cd /home/hunter/Documents/reign/arp_spoof_detector
source .venv/bin/activate
sudo .venv/bin/python3 arp_spoof_detector.py \
  --iface eth0 \
  --gateway-ip 192.168.1.1 \
  --threshold 2 \
  --counter-reset-seconds 60 \
  --log-file arpwatch_alerts.log
```

Notes:

- Replace `eth0` with your real NIC (`ip a`).
- Keep this terminal open.

## Step 3: Launch Real Attack from Attacker

Enable forwarding on attacker to simulate MITM relay:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

Start bidirectional ARP poisoning:

Terminal A (attacker poisons victim's gateway entry):

```bash
sudo arpspoof -i eth0 -t 192.168.1.50 192.168.1.1
```

Terminal B (attacker poisons gateway's victim entry):

```bash
sudo arpspoof -i eth0 -t 192.168.1.1 192.168.1.50
```

Replace `eth0` and IPs if your lab differs.

## Step 4: Generate Traffic During Attack

On victim:

```bash
ping -c 5 8.8.8.8
```

This forces ARP and routed traffic so poisoning effects are observable.

## Step 5: Observe Detection Evidence

### A. Real-time detector output (victim)

You should see alerts similar to:

- `ARP SPOOF DETECTED! IP 192.168.1.1 changed MAC ...`
- `CRITICAL! Gateway MAC has changed - MITM highly likely`

### B. Alert log file

On victim:

```bash
tail -f arpwatch_alerts.log
```

Expected: same spoof and critical messages are persisted with timestamps.

### C. ARP cache change proof

On victim:

```bash
arp -n | grep 192.168.1.1
```

Expected: gateway IP MAC may flip from real router MAC to attacker MAC during poisoning.

### D. Packet-level proof (optional)

On victim (or attacker):

```bash
sudo tcpdump -n -e arp
```

Expected: repeated ARP replies associating gateway/victim IPs with attacker MAC.

## Step 6: Stop Attack and Recover

On attacker:

1. Stop both `arpspoof` processes (`Ctrl+C`).
2. Disable forwarding:

```bash
sudo sysctl -w net.ipv4.ip_forward=0
```

On victim, flush ARP cache and relearn:

```bash
sudo ip neigh flush all
ping -c 1 192.168.1.1
arp -n | grep 192.168.1.1
```

Expected: gateway MAC returns to original baseline value.

## Success Criteria Checklist

- Detector raises spoof alert when gateway IP MAC changes.
- Detector raises critical gateway warning.
- `arpwatch_alerts.log` contains timestamped alerts.
- Victim ARP table shows spoofed mapping during attack and normal mapping after cleanup.

## Troubleshooting

- No alerts:
  - Verify correct interface (`--iface`) and gateway IP (`--gateway-ip`).
  - Confirm attacker/victim/gateway are on same L2 segment.
- `arpspoof` not found:
  - Install `dsniff` on attacker.
- No traffic impact:
  - Confirm IP forwarding is enabled on attacker during test.
- Permission errors:
  - Run detector and packet tools with `sudo`.
