# 🛡️ Sentinel | Enterprise Network Traffic Analyzer

<div align="center">
  <img src="assets/logo.svg" alt="Sentinel Logo" width="120" />
</div>

<p align="center">
  <strong>A sophisticated, Python-powered cybersecurity tool to capture, analyze, and visualize network traffic in real time.</strong>
</p>

---

## 🚀 Overview
**Sentinel** is a professional-grade network sniffer and analysis dashboard. Designed to mimic the core functionality of enterprise tools like Wireshark and advanced Security Information and Event Management (SIEM) dashboards, it provides deep, real-time insights into your network environment.

Built with **Scapy** for robust packet dissection, **Pandas** for high-speed data manipulation, and **Streamlit** for a stunning, responsive frontend, Sentinel acts as the ultimate network security camera for homelabs and educational environments.

---

## ✨ Key Features

### 📡 Core Networking
- **Live Packet Sniffing**: Continuous, real-time capturing using background threading.
- **Thread-Safe Architecture**: A lock-guarded `collections.deque` ring-buffer keeps a rolling log of up to 10,000 packets; the UI only ever reads consistent snapshots.
- **Protocol Support**: Decodes IPv4/IPv6, TCP, UDP, ICMP, and ARP traffic, with a printable payload preview per packet.
- **Interface Selector & Start/Stop**: Choose the capture interface and pause/resume sniffing from the sidebar. Missing root privileges are reported in the UI instead of failing silently.
- **Packet Replay**: Re-play any exported CSV into the dashboard at a chosen speed — great for demos and offline analysis.

### 🧠 Threat Intelligence & Alerts
- **Dynamic Threat Detection** over a sliding time window (default 10 s):
  - **Port Scans**: One source probing many distinct destination ports with bare SYNs (server replies to ephemeral ports are *not* flagged).
  - **Traffic Floods**: Sustained packets/second from a single source.
  - **SYN Floods**: Many half-open TCP connection attempts from one source.
- **Configurable Sensitivity**: Adjust the window and thresholds on the fly from the sidebar.
- **Alert History**: Each threat is tracked once per type + source, with first/last seen times and hit count.
- **SMTP Notifications**: Configure SMTP (STARTTLS or SSL) in the sidebar, send a test email, and receive alerts — de-duplicated with a 15-minute cooldown per threat.

### 📊 Advanced Analytics & Visualizations
- **Time-Series Monitoring**: Filled area chart of packets/second over the last 2 minutes (idle seconds shown as zero).
- **Protocol Filter**: Focus every chart and the packet log on TCP, UDP, ICMP, ARP or Other.
- **Deep Packet Analytics**:
  - **Packet Size Distributions**: Automatically groups and graphs packet payloads by byte size.
  - **TCP Flag Breakdowns**: Tracks SYN, ACK, FIN, PSH, URG, and RST flags.
  - **ICMP Type Breakdowns**: Categorizes Echo Requests, Echo Replies, and Destination Unreachable messages.
- **Top Talkers**: Live bar charts displaying the most active Source and Destination IP addresses.
- **DNS Query Tracking**: Performs Deep Packet Inspection (DPI) on UDP Port 53 to log and track requested domain names in real time.

### 🌍 Geolocation & Enrichment
- **Live World Map**: Plots the busiest public IPs on an interactive Plotly geo map that updates smoothly with the live view.
- **Reverse DNS**: Resolves IP addresses back into hostnames in the background (never blocks the UI).
- **Intelligent IP Geolocation**: Uses `ip-api.com` with caching, background lookups and a built-in rate limiter (40 req/min) to respect the free tier. Private, loopback, link-local, multicast and other non-routable addresses are never sent. Can be switched off in the sidebar for privacy.

### 🎨 UI & Quality of Life
- **Unified Navigation Bar**: All session KPIs, capture controls, and action buttons are accessible via a sleek, unified top bar.
- **Native GNOME / Ubuntu look**: Styled after libadwaita and Yaru greys with a dull slate-blue accent (`.streamlit/config.toml`) — header bar, boxed lists, cards and a status page. Light/dark automatically follows your OS setting.
- **System icons**: Section icons are the GNOME *symbolic* icons of your installed icon theme (Yaru, Adwaita, …), loaded at runtime by `icons.py` and tinted to match the theme; other platforms get built-in line icons. Set `SENTINEL_ICON_THEME` to force a theme. Widgets use Material Symbols.
- **Browser-Native Exports**: Download the current packet buffer as a UTF-8 CSV (generated on click; cells are protected against spreadsheet formula injection).
- **Smooth Auto-Refresh**: Only the dashboard body refreshes (configurable 1–10 s), so sidebar inputs are never interrupted.

---

## 🛠️ Installation

### 1. Prerequisites
- **Python**: Version 3.9 or newer.
- **Linux / macOS**: Application requires `sudo`/`root` privileges to bind raw network sockets for sniffing.
- **Windows**: Run your terminal as an **Administrator**. You must also have [Npcap](https://npcap.com/) installed on your machine.

### 2. Install Dependencies
Ensure you are in a virtual environment (recommended), then install the requirements:
```bash
pip install -r requirements.txt
```

### 3. Run the Application
Start the Streamlit dashboard by executing the main entry point:
```bash
sudo ./venv/bin/streamlit run main.py
```
*(Note: Use your specific virtual environment path or global `streamlit` binary as necessary.)*

On Linux you can avoid running the whole app as root by granting the interpreter capture capabilities instead:
```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f ./venv/bin/python)"
./venv/bin/streamlit run main.py
```

### 4. Run the Tests
```bash
pip install -r requirements-dev.txt
python -m pytest tests
```

---

## 📁 Project Architecture

- `main.py` — Application entry point.
- `display.py` — The Streamlit frontend: sidebar controls, header bar and the auto-refreshing dashboard.
- `icons.py` — Loads the system's GNOME symbolic icons (with fallbacks).
- `.streamlit/config.toml` — Yaru light/dark theme, fonts and corner radii (run `streamlit` from the project folder so it is picked up).
- `capture.py` — The background Scapy sniffing engine, packet parsing and the thread-safe buffer.
- `analyzer.py` — Pandas analytics: summaries, time series, size / flag / ICMP breakdowns.
- `alert.py` — Windowed threat detection (port scan, flood, SYN flood).
- `geoip.py` — Non-blocking, rate-limited geolocation and reverse DNS with caching.
- `dns_tracker.py` — DNS query aggregation helpers.
- `exporter.py` — CSV export (in-memory or to disk with a Matplotlib protocol chart).
- `replay.py` — Loads exported CSVs and replays them into the live buffer.
- `notifier.py` — SMTP email alerts with de-duplication and cooldown.
- `tests/` — Pytest suite covering parsing, analytics, detection, export and replay.

---

## ⚖️ Ethics, Scope, and Legality
**EDUCATIONAL AND HOMELAB USE ONLY.** 

Running this tool on networks you do not own, or networks where you do not have explicit administrative permission to perform security auditing, is **ILLEGAL**. 

This tool captures real, raw network packets. It is designed solely for learning about network protocols, building Python-based data pipelines, and understanding foundational cybersecurity threat behaviors.

---
*Built with Scapy, Pandas, Plotly, and Streamlit.*
