"""
Threat detection over a sliding time window.

Each alert carries a stable `key` (type + offending source) so the UI and the
email notifier can de-duplicate it even though its message (which contains
live counts) changes on every refresh.
"""
import time

DEFAULT_WINDOW = 10  # seconds


def _recent(df, window, now):
    if "epoch" not in df.columns:
        return df  # e.g. replayed legacy CSV without timestamps: use everything
    now = time.time() if now is None else now
    return df[df["epoch"] >= now - window]


def _syn_only(df):
    """Bare SYN packets = connection attempts (excludes SYN-ACK replies)."""
    if "tcp_flags" not in df.columns:
        return df.iloc[0:0]
    return df[(df["protocol"] == "TCP") & (df["tcp_flags"] == "SYN")]


def detect_alerts(df, port_scan_threshold=15, flood_threshold=500,
                  syn_flood_threshold=50, window=DEFAULT_WINDOW, now=None):
    """
    port_scan_threshold : distinct destination ports probed with bare SYNs by
                          one source within the window.
    flood_threshold     : average packets/second from one source over the window.
    syn_flood_threshold : bare SYN packets from one source within the window.
    """
    alerts = []
    if df is None or df.empty:
        return alerts

    recent = _recent(df, window, now)
    if recent.empty:
        return alerts
    syns = _syn_only(recent)

    # Port scan — counting only connection attempts avoids flagging servers
    # whose replies go to many random client ephemeral ports.
    if not syns.empty:
        # (Distinct ports, not host/port pairs: a browser opening :443 to
        # dozens of CDN hosts is normal; one source hitting many ports is not.)
        probed = syns.groupby("src_ip")["dst_port"].nunique()
        for ip, count in probed.items():
            if count > port_scan_threshold:
                alerts.append({
                    "key":      f"PORT SCAN|{ip}",
                    "type":     "PORT SCAN",
                    "source":   ip,
                    "message":  f"{ip} probed {count} distinct ports in the last {window}s",
                    "severity": "High",
                })

    # Flood — sustained packet rate from a single source.
    rates = recent["src_ip"].value_counts() / float(window)
    for ip, rate in rates.items():
        if rate > flood_threshold:
            alerts.append({
                "key":      f"FLOOD|{ip}",
                "type":     "FLOOD",
                "source":   ip,
                "message":  f"{ip} is sending {rate:,.0f} packets/s (last {window}s)",
                "severity": "Medium",
            })

    # SYN flood — many half-open connection attempts.
    for ip, count in syns["src_ip"].value_counts().items():
        if count > syn_flood_threshold:
            alerts.append({
                "key":      f"SYN FLOOD|{ip}",
                "type":     "SYN FLOOD",
                "source":   ip,
                "message":  f"{ip} sent {count} bare SYN packets in the last {window}s "
                            "— possible half-open attack",
                "severity": "High",
            })

    return alerts
