"""Packet replay from a previously exported CSV capture log."""
import csv
import io
import threading
import time

_INT_FIELDS = ("size", "src_port", "dst_port", "ip_version")


def _normalise(row):
    for field in _INT_FIELDS:
        if field in row:
            try:
                row[field] = int(float(row[field]))
            except (ValueError, TypeError):
                row[field] = 0
    for k, v in list(row.items()):
        if v is None:
            row[k] = ""
        elif isinstance(v, str) and v.startswith("'") and v[1:2] in ("=", "+", "-", "@"):
            row[k] = v[1:]  # undo exporter's CSV-injection escaping
    row.pop("epoch", None)  # re-stamped at injection time
    row.setdefault("protocol", "Other")
    row.setdefault("src_ip", "")
    row.setdefault("dst_ip", "")
    row.setdefault("size", 0)
    return row


def load_csv(source) -> list:
    """
    Loads a CSV capture log. `source` may be a file path, a text/binary
    file-like object (e.g. a Streamlit UploadedFile), or raw bytes.
    """
    packets = []
    try:
        if isinstance(source, (bytes, bytearray)):
            fh = io.StringIO(source.decode("utf-8-sig", errors="replace"))
        elif hasattr(source, "read"):
            data = source.read()
            if isinstance(data, bytes):
                data = data.decode("utf-8-sig", errors="replace")
            fh = io.StringIO(data)
        else:
            fh = open(source, newline="", encoding="utf-8-sig")
        with fh:
            for row in csv.DictReader(fh):
                packets.append(_normalise(row))
    except Exception as e:
        print(f"Replay load error: {e}")
    return packets


def replay_into(packets, add_fn, delay=0.05, stop_event=None):
    """
    Feeds packets into the buffer via `add_fn(entry)` with `delay` seconds
    between packets, simulating a live capture. Each packet is re-stamped with
    the current time so time-based charts and alerts work. Runs in a daemon
    thread, which is returned; set `stop_event` to abort early.
    """
    def _run():
        n = 0
        for pkt in packets:
            if stop_event is not None and stop_event.is_set():
                break
            entry = dict(pkt)
            now = time.time()
            entry["epoch"] = now
            entry["timestamp"] = time.strftime("%H:%M:%S", time.localtime(now))
            add_fn(entry)
            n += 1
            if delay:
                time.sleep(delay)
        print(f"Replay finished — {n} packets injected.")

    t = threading.Thread(target=_run, daemon=True, name="sentinel-replay")
    t.start()
    return t
