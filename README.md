<div align="center">
  <img src="assets/logo.svg" alt="Sentinel" width="110" />

  <h1>Sentinel</h1>

  <p>A real-time network traffic analyzer with threat detection, built on Scapy, Pandas and Streamlit.</p>
</div>

---

## Demo

https://github.com/user-attachments/assets/29260a42-0342-497a-a284-a7222899d3d3

A three-minute narrated walkthrough covering the architecture, setup, every dashboard panel, threat detection, the sidebar controls and capture replay. Captions are embedded in the video and also available as [`assets/demo.srt`](assets/demo.srt).

The recording shows the actual application analyzing sample traffic, including a simulated port scan and SYN flood.

## Overview

Sentinel captures packets on a local network interface, analyzes them continuously and presents the results in a web dashboard. It summarizes traffic by protocol and host, tracks DNS queries, enriches public addresses with geolocation and reverse DNS, and raises alerts for common attack patterns such as port scans and SYN floods.

It is intended for home labs, coursework and learning about network protocols and intrusion-detection techniques.

## Features

**Capture**
- Live packet capture in a background thread, with interface selection and start/stop control
- Decoding of IPv4, IPv6, TCP, UDP, ICMP and ARP, including TCP flags, ICMP message types and a printable payload preview
- Thread-safe ring buffer holding the most recent 10,000 packets
- Replay of previously exported CSV captures at a configurable rate

**Analysis**
- Packet, protocol and data-volume summaries with average throughput
- Packets-per-second time series for the last two minutes
- Top source and destination addresses
- Packet size, TCP flag and ICMP type distributions
- DNS query log with the most requested domains
- Protocol filter applied to all charts and the packet log

**Threat detection**
- Sliding-window detection of port scans, traffic floods and SYN floods (see [Detection rules](#detection-rules))
- Adjustable thresholds and window length from the dashboard
- Session alert history with first-seen and last-seen times and hit counts
- Optional email notifications over SMTP (STARTTLS or SSL), with per-alert cooldown

**Enrichment**
- Geolocation of public IP addresses through ip-api.com, with caching and rate limiting
- Reverse DNS lookups performed in the background
- World map of the busiest public endpoints
- Private, loopback, link-local, multicast and other non-routable addresses are never sent to external services

**Interface**
- Light and dark themes that follow the operating system setting and switch without a page reload
- Desktop-style layout modeled on GNOME/libadwaita, using the system's symbolic icon theme where available
- CSV export of the packet buffer, with protection against spreadsheet formula injection

## Detection rules

All rules are evaluated over a sliding time window (default 10 seconds) on all traffic, regardless of the protocol filter.

| Alert | Condition | Default threshold | Severity |
|---|---|---|---|
| Port scan | Distinct destination ports probed by one source using bare SYN packets | more than 15 ports | High |
| Flood | Average packet rate from one source | more than 500 packets/s | Medium |
| SYN flood | Bare SYN packets sent by one source | more than 50 packets | High |

Only bare SYN packets (connection attempts) count toward port scans, so replies from servers to a client's ephemeral ports are not reported. Each alert is identified by its type and source address, so a continuing event updates one history entry and triggers at most one email per cooldown period (15 minutes).

## Requirements

- Python 3.11 or newer
- Privileges to open raw sockets:
  - Linux and macOS: run as root, or grant capabilities as described below
  - Windows: an Administrator terminal and [Npcap](https://npcap.com/)

## Installation

```bash
git clone https://github.com/BHUVANBN/Network-Traffic-Analyzer.git
cd Network-Traffic-Analyzer
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

## Usage

Run the dashboard from the project directory so that the theme configuration in `.streamlit/config.toml` is applied:

```bash
sudo ./venv/bin/streamlit run main.py
```

On Linux, you can avoid running the whole application as root by granting the Python interpreter packet-capture capabilities:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f ./venv/bin/python)"
./venv/bin/streamlit run main.py
```

Capture starts automatically when the dashboard opens. If the process lacks the required privileges, the dashboard reports the error instead of capturing.

### Dashboard controls

| Location | Control | Purpose |
|---|---|---|
| Header bar | Start / Stop | Resume or pause packet capture |
| Header bar | Export | Download the packet buffer as CSV |
| Header bar | Reset | Clear packets, DNS log and alert history |
| Sidebar | Interface | Select the capture interface (when capture is stopped) |
| Sidebar | Refresh interval | Dashboard update frequency, 1 to 10 seconds |
| Sidebar | Protocol | Filter charts and the packet log |
| Sidebar | Detection sensitivity | Window length and alert thresholds |
| Sidebar | GeoIP lookups | Enable or disable external geolocation requests |
| Sidebar | Email alerts | SMTP settings, test message and notification options |
| Sidebar | Replay a capture | Load an exported CSV and replay it into the dashboard |

## Configuration

| Setting | Location | Description |
|---|---|---|
| Theme, fonts, colors | `.streamlit/config.toml` | Light and dark palettes, typography and corner radii |
| Icon theme | `SENTINEL_ICON_THEME` environment variable | Overrides the detected system icon theme (for example `Adwaita`) |
| Buffer size | `MAX_PACKETS` in `capture.py` | Number of packets kept in memory (default 10,000) |
| GeoIP rate limit | `RATE_LIMIT` in `geoip.py` | Requests per minute to ip-api.com (default 40) |
| Email cooldown | `COOLDOWN` in `notifier.py` | Minimum interval between emails for the same alert (default 15 minutes) |

SMTP credentials are held in server memory for the current session only and are never written to disk. For Gmail, use an App Password.

## Privacy

When GeoIP lookups are enabled, public IP addresses observed on the network are sent to ip-api.com over HTTP. Disable the option in the sidebar to keep all analysis local. Reverse DNS lookups use the system resolver.

## Testing

```bash
./venv/bin/pip install -r requirements-dev.txt
./venv/bin/python -m pytest tests
```

The test suite covers packet parsing, analytics, detection rules, address classification, export, replay and notification de-duplication. It does not require capture privileges or network access.

## Project structure

```
main.py               Application entry point
display.py            Streamlit dashboard: layout, controls and rendering
capture.py            Scapy capture thread, packet parsing and shared buffer
analyzer.py           Summaries, time series and distributions (Pandas)
alert.py              Sliding-window threat detection
geoip.py              Geolocation and reverse DNS with caching and rate limiting
dns_tracker.py        DNS query aggregation
exporter.py           CSV export and protocol chart generation
replay.py             CSV loading and replay into the live buffer
notifier.py           SMTP email notifications
icons.py              System symbolic icon loader with built-in fallbacks
assets/               Logo, demo video and captions
.streamlit/           Streamlit theme configuration
tests/                Pytest suite
```

## Limitations

- Detection is threshold-based and intended for learning; it is not a substitute for a production IDS.
- Only the most recent 10,000 packets are kept in memory; nothing is persisted unless exported.
- DNS tracking covers queries sent over UDP port 53; encrypted DNS (DoH/DoT) is not visible.
- The free ip-api.com service is limited to non-commercial use.

## Legal notice

Capture and analyze traffic only on networks you own or are explicitly authorized to monitor. Intercepting network traffic without permission may be illegal in your jurisdiction. The authors accept no liability for misuse of this software.
