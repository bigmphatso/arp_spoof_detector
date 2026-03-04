# ARP Spoof Detector

A simple yet effective ARP spoofing detection tool that monitors network traffic, identifies suspicious ARP activity, and alerts you when anomalies are detected.

---

## 🔧 Setup Instructions

### 1. Create a Virtual Environment

```bash
python3 -m venv .venv
```

### 2. Activate the Virtual Environment

**Linux/macOS:**

```bash
source .venv/bin/activate
```

**Windows:**

```bash
.venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 📝 Application Notes

* The application monitors local ARP traffic in real time.
* It detects rapid MAC address changes and ARP poisoning patterns.
* Designed for research, security analysis, and self‑learning.
* Requires privileged permissions to access low-level packet data.

![alt text](detected_successfully.png)

---

## 🚀 Run the Application

### Because ARP sniffing requires elevated privileges, run:

```bash
sudo .venv/bin/python3 arp_spoof_detector.py
```

### Optional runtime configuration

```bash
sudo .venv/bin/python3 arp_spoof_detector.py \
  --iface eth0 \
  --gateway-ip 192.168.1.1 \
  --threshold 10 \
  --counter-reset-seconds 60 \
  --log-file arpwatch_alerts.log
```

---

## ✅ Test Setup Instructions

### 1. Ensure the virtual environment is active

```bash
source .venv/bin/activate
```

### 2. Run the unit test suite

```bash
python -m unittest discover -s tests -v
```

### 3. Expected result

You should see all tests pass (`OK`) with no failures.

---

## 🧪 Proof of Concept Tests (2)

These PoC tests validate detector behavior without live network sniffing.

### PoC 1: Simple (single spoof event)

1. Activate your environment:

```bash
source .venv/bin/activate
```

2. Run the simple PoC test:

```bash
python -m unittest tests.test_poc_simple -v
```

3. What this test proves:
- The detector learns the first ARP mapping.
- A second ARP reply with the same IP but different MAC triggers an `ARP SPOOF DETECTED` alert.
- The alert is written to the configured log file.

4. Expected output:
- Test result ends with `OK`.
- The test internally verifies that an `ARP SPOOF DETECTED` message exists.

### PoC 2: Advanced (multi-event scenario)

1. Activate your environment:

```bash
source .venv/bin/activate
```

2. Run the advanced PoC test:

```bash
python -m unittest tests.test_poc_advanced -v
```

3. What this test proves:
- Gateway MAC change raises both spoof and critical MITM alerts.
- Gratuitous ARP flood reaches threshold and raises storm alert.
- Counter reset logic clears gratuitous ARP counters.
- Alerts are persisted to log output.

4. Expected output:
- Test result ends with `OK`.
- The test internally verifies presence of spoof, critical, and gratuitous storm alert text.

### Run both PoC tests together

```bash
python -m unittest tests.test_poc_simple tests.test_poc_advanced -v
```

---

## 📄 License

This project is provided under the MIT License.

---

## 🙌 Contributions

Feel free to open issues or submit pull requests to improve functionality, performance, or UI.
