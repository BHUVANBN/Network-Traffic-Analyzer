import time
from datetime import datetime

import pandas as pd


def human_bytes(n):
    """Formats a byte count as B / KB / MB / GB with ~3 significant digits."""
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            break
        n /= 1024
    if unit == "B" or n >= 100:
        return f"{n:,.0f} {unit}"
    return f"{n:.1f} {unit}" if n >= 10 else f"{n:.2f} {unit}"


def analyze_packets(packets):
    """Core analysis — returns (df, summary, protocol_dist)."""
    df = pd.DataFrame(list(packets or []))
    if df.empty:
        return df, {}, {}

    counts = df["protocol"].value_counts()
    total_bytes = int(df["size"].sum())

    duration = 0.0
    if "epoch" in df.columns:
        duration = float(df["epoch"].max() - df["epoch"].min())

    summary = {
        "total":       len(df),
        "tcp":         int(counts.get("TCP", 0)),
        "udp":         int(counts.get("UDP", 0)),
        "icmp":        int(counts.get("ICMP", 0)),
        "arp":         int(counts.get("ARP", 0)),
        "other":       int(counts.get("Other", 0)),
        "top_src":     df["src_ip"].value_counts().head(5).to_dict(),
        "top_dst":     df["dst_ip"].value_counts().head(5).to_dict(),
        "total_bytes": total_bytes,
        "total_size":  human_bytes(total_bytes),
        "rate":        f"{human_bytes(total_bytes / duration)}/s" if duration >= 1 else "—",
        "unique_src":  int(df["src_ip"].nunique()),
        "unique_dst":  int(df["dst_ip"].nunique()),
    }
    protocol_dist = counts.to_dict()
    return df, summary, protocol_dist


def get_time_series(df, window_seconds=120, now=None):
    """
    Packets per second over the last `window_seconds`, with idle seconds
    filled in as zero. Returns a DataFrame with columns [time, count].
    """
    if df.empty or "epoch" not in df.columns:
        return pd.DataFrame()
    now = time.time() if now is None else now
    end = int(min(now, df["epoch"].max()))
    start = end - window_seconds + 1
    recent = df[df["epoch"] >= start]
    if recent.empty:
        return pd.DataFrame()
    per_sec = recent["epoch"].astype("int64").value_counts()
    idx = range(start, end + 1)
    out = pd.DataFrame({"epoch": list(idx)})
    out["count"] = out["epoch"].map(per_sec).fillna(0).astype(int)
    local_tz = datetime.now().astimezone().tzinfo
    out["time"] = (pd.to_datetime(out["epoch"], unit="s", utc=True)
                   .dt.tz_convert(local_tz).dt.tz_localize(None))
    return out[["time", "count"]]


SIZE_BUCKETS = ["Small <100 B", "Medium 100–1000 B", "Large >1000 B"]


def get_size_distribution(df):
    """Buckets packets into Small / Medium / Large."""
    if df.empty or "size" not in df.columns:
        return {}
    cats = pd.cut(df["size"], bins=[-1, 99, 1000, float("inf")], labels=SIZE_BUCKETS)
    counts = cats.value_counts()
    return {b: int(counts.get(b, 0)) for b in SIZE_BUCKETS}


TCP_FLAGS = ["SYN", "ACK", "FIN", "RST", "PSH", "URG"]


def get_tcp_flag_counts(df):
    """Counts packets containing each TCP flag (flags that never appear are omitted)."""
    if df.empty or "tcp_flags" not in df.columns:
        return {}
    tcp_df = df[(df["protocol"] == "TCP") & (df["tcp_flags"].fillna("") != "")]
    if tcp_df.empty:
        return {}
    tokens = tcp_df["tcp_flags"].str.split()
    result = {}
    for f in TCP_FLAGS:
        n = int(tokens.apply(lambda t, f=f: f in t).sum())
        if n:
            result[f] = n
    return result


def get_icmp_breakdown(df):
    """ICMP message type distribution."""
    if df.empty or "icmp_type" not in df.columns:
        return {}
    icmp_df = df[(df["protocol"] == "ICMP") & (df["icmp_type"].fillna("") != "")]
    if icmp_df.empty:
        return {}
    return icmp_df["icmp_type"].value_counts().to_dict()
