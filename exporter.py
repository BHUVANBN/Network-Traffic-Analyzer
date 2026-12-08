import csv
import io
from datetime import datetime

import matplotlib
matplotlib.use("Agg")  # Non-interactive backend — safe for server/thread environments
import matplotlib.pyplot as plt

# Preferred column order; any extra keys are appended after these.
COLUMNS = ["timestamp", "epoch", "ip_version", "src_ip", "dst_ip", "protocol",
           "size", "src_port", "dst_port", "tcp_flags", "icmp_type", "info", "payload"]

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _fieldnames(packets_list):
    seen = set()
    for p in packets_list:
        seen.update(p.keys())
    return [c for c in COLUMNS if c in seen] + sorted(seen - set(COLUMNS))


def _safe(value):
    """Neutralise spreadsheet formula injection (CSV injection) in text cells."""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _write_csv(packets_list, fh):
    writer = csv.DictWriter(fh, fieldnames=_fieldnames(packets_list), extrasaction="ignore")
    writer.writeheader()
    for row in packets_list:
        writer.writerow({k: _safe(v) for k, v in row.items()})


def get_csv_bytes(packets):
    """CSV content as UTF-8 bytes for st.download_button (fully in-memory)."""
    packets_list = list(packets or [])
    if not packets_list:
        return None
    output = io.StringIO()
    _write_csv(packets_list, output)
    return output.getvalue().encode("utf-8")


def export_to_csv(packets, filename=None):
    """
    Exports packets to a timestamped CSV file on disk, plus a companion
    protocol-distribution PNG chart. Returns the CSV filename or None.
    """
    packets_list = list(packets or [])
    if not packets_list:
        print("Export failed: No packets captured yet.")
        return None

    if filename is None:
        filename = f"capture_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    try:
        with open(filename, "w", newline="", encoding="utf-8") as f:
            _write_csv(packets_list, f)
        print(f"Exported {len(packets_list)} packets to {filename}")
        base = filename[:-4] if filename.lower().endswith(".csv") else filename
        _export_protocol_chart(packets_list, f"{base}_chart.png")
        return filename
    except Exception as e:
        print(f"Export error: {e}")
        return None


def _export_protocol_chart(packets_list, chart_filename):
    """Saves a static protocol distribution pie chart as PNG (errors are logged)."""
    try:
        protocols = {}
        for pkt in packets_list:
            proto = pkt.get("protocol", "Other")
            protocols[proto] = protocols.get(proto, 0) + 1
        if not protocols:
            return

        colors = ["#7f9fc4", "#a9bfd8", "#94a7b8", "#7fb0b5", "#d2b27c", "#8ea3bb", "#b5bec8", "#b4a594"]
        fig, ax = plt.subplots(figsize=(6, 4))
        fig.patch.set_facecolor("#2c2c2c")
        ax.set_facecolor("#2c2c2c")
        _, texts, autotexts = ax.pie(
            list(protocols.values()),
            labels=list(protocols.keys()),
            colors=[colors[i % len(colors)] for i in range(len(protocols))],
            autopct="%1.1f%%",
            startangle=90,
        )
        for text in texts + autotexts:
            text.set_color("white")
        ax.set_title("Protocol Distribution", color="white", fontsize=13, fontweight="bold")
        fig.tight_layout()
        fig.savefig(chart_filename, dpi=100, bbox_inches="tight", facecolor="#2c2c2c")
        plt.close(fig)
        print(f"Chart saved to {chart_filename}")
    except Exception as e:
        print(f"Chart export error: {e}")
