# CyberToolkit - Port Scanner Guide

This document explains the architecture, functionality, and capabilities of the CyberToolkit Port Scanner.

---

## 🛠️ How it Works (Real Scan Mechanism)
This tool performs a **real TCP Connect Scan** (also known as a full-open scan). It does not simulate results. It uses Python's native networking libraries to send actual packets over the network:

1. **Host Resolution (DNS)**
   - The scanner uses `socket.gethostbyname(target)` to resolve domain names (e.g., `google.com`) into their respective IP addresses.
2. **TCP Connect Attempt**
   - For every port in the user-defined range, a new socket is created:
     ```python
     socket.socket(socket.AF_INET, socket.SOCK_STREAM)
     ```
   - It performs a standard TCP 3-way handshake using:
     ```python
     result = sock.connect_ex((ip, port))
     ```
   - **Open Port:** If the handshake succeeds, `connect_ex` returns `0` (indicating the port is listening).
   - **Closed/Filtered Port:** If the server actively refuses the connection or times out, it returns a non-zero code.
3. **Multi-Threading**
   - Implements a `ThreadPoolExecutor` (defaulting to 150 worker threads) to scan hundreds of ports concurrently without freezing the application UI.

---

## 🌐 Scanning Scope

### 1. Localhost / Loopback (`127.0.0.1` / `localhost`)
* **What it does:** Scans your own computer.
* **Use Case:** Great for developers to check which local database ports (like `3306` for MySQL, `5432` for PostgreSQL) or web servers (like `8080`) are active.

### 2. Private IPs / Local Network (LAN)
* **What it does:** Scans devices connected to your local Wi-Fi or router (e.g., `192.168.1.1` to `192.168.1.254`).
* **Use Case:** To scan your router, smart TV, or mobile phone. 
* **Requirement:** Your PC must be on the same local network as the target device.

### 3. Public IPs & Domains (`8.8.8.8`, `google.com`)
* **What it does:** Scans any server live on the global internet.
* **Use Case:** Checking open web/mail/SSH ports on live servers.
* **Note:** Many public servers have firewalls that block unsolicited requests, causing ports to show as "Closed" or "Filtered".

---

## ✨ Features Reference

* **Real-time Filter ("Open Only"):** Displays only open ports instantly. Toggling this checkbox filters the view live without needing to restart the scan.
* **Dynamic Stats Panel:** Shows elapsed time, scanning speed (ports/sec), and progress percentage in real time.
* **Double-click to Copy:** Double-clicking any port entry in the table copies its details directly to your clipboard.
* **Data Export:** Saves the results to a structured `.txt` or `.csv` file, complete with a clean report header.
* **Developed by:** Yasir

---
*Created as part of the CyberToolkit Suite.*

---

## ⚠️ Legal & Ethical Disclaimer
**This tool is strictly for educational purposes and authorized testing only.** 
Port scanning networks, servers, or endpoints without explicit permission is illegal and unethical. The author (Yasir) assumes no liability and is not responsible for any misuse, damage, or legal consequences caused by the use of this tool. Always obtain proper authorization before scanning any target.
