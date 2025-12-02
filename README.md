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

---

## 📄 License

This project is provided under the MIT License.

---

## 🙌 Contributions

Feel free to open issues or submit pull requests to improve functionality, performance, or UI.
