"""
Background packet-capture engine.

All shared state (packet buffer, DNS log, capture status) lives here and is
guarded by a single lock. Other modules must use the snapshot helpers
(`get_packets`, `get_dns_queries`, `packet_count`) instead of iterating the
deques directly — iterating a deque while the sniffer thread appends to it
raises "RuntimeError: deque mutated during iteration".
"""
import collections
import logging
import string
import threading
import time

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Raw, sniff
from scapy.arch import get_if_list

try:
    from scapy.layers.inet6 import IPv6
except Exception:  # pragma: no cover - IPv6 support missing in scapy build
    IPv6 = None

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

MAX_PACKETS = 10000
MAX_DNS = 500
PAYLOAD_PREVIEW = 48

captured_packets = collections.deque(maxlen=MAX_PACKETS)
dns_queries = collections.deque(maxlen=MAX_DNS)
_lock = threading.Lock()

is_capturing = False
capture_error = None          # last fatal error (e.g. missing root privileges)
current_iface = None
_thread = None

ICMP_TYPES = {
    0: "Echo Reply", 3: "Dest Unreachable", 5: "Redirect",
    8: "Echo Request", 11: "Time Exceeded", 12: "Parameter Problem",
}
_FLAG_MAP = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG"}
_PRINTABLE = set(string.printable) - set("\t\n\r\x0b\x0c")


# ── Snapshot helpers (thread-safe reads) ─────────────────────────────────────
def get_packets():
    with _lock:
        return list(captured_packets)


def get_dns_queries():
    with _lock:
        return list(dns_queries)


def packet_count():
    with _lock:
        return len(captured_packets)


def add_packet(entry):
    with _lock:
        captured_packets.append(entry)


def clear():
    with _lock:
        captured_packets.clear()
        dns_queries.clear()


def get_interfaces():
    """Available network interfaces for the selector ("any" = scapy default)."""
    try:
        return ["any"] + sorted(get_if_list())
    except Exception:
        return ["any"]


# ── Packet parsing ───────────────────────────────────────────────────────────
def _payload_preview(pkt):
    """Printable-ASCII preview of the application payload (non-printables -> '.')."""
    if Raw not in pkt:
        return ""
    data = bytes(pkt[Raw].load[:PAYLOAD_PREVIEW])
    return "".join(ch if ch in _PRINTABLE else "." for ch in data.decode("latin-1"))


def _tcp_flags(pkt):
    if TCP not in pkt:
        return ""
    return " ".join(_FLAG_MAP[f] for f in str(pkt[TCP].flags) if f in _FLAG_MAP)


def parse_packet(pkt, now=None):
    """Converts a scapy packet into a flat dict, or None if it is not tracked."""
    now = time.time() if now is None else now
    ts = time.strftime("%H:%M:%S", time.localtime(now))

    ip_layer = None
    if IP in pkt:
        ip_layer = pkt[IP]
    elif IPv6 is not None and IPv6 in pkt:
        ip_layer = pkt[IPv6]

    if ip_layer is not None:
        if TCP in pkt:
            proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
        elif ICMP in pkt:
            proto, sport, dport = "ICMP", 0, 0
        else:
            proto, sport, dport = "Other", 0, 0

        icmp_type = ""
        if ICMP in pkt:
            icmp_type = ICMP_TYPES.get(pkt[ICMP].type, f"Type {pkt[ICMP].type}")

        return {
            "epoch":     now,
            "timestamp": ts,
            "ip_version": 6 if IP not in pkt else 4,
            "src_ip":    ip_layer.src,
            "dst_ip":    ip_layer.dst,
            "protocol":  proto,
            "size":      len(pkt),
            "src_port":  int(sport),
            "dst_port":  int(dport),
            "tcp_flags": _tcp_flags(pkt),
            "icmp_type": icmp_type,
            "info":      pkt.summary()[:120],
            "payload":   _payload_preview(pkt),
        }

    if ARP in pkt:
        return {
            "epoch":     now,
            "timestamp": ts,
            "ip_version": 4,
            "src_ip":    pkt[ARP].psrc,
            "dst_ip":    pkt[ARP].pdst,
            "protocol":  "ARP",
            "size":      len(pkt),
            "src_port":  0,
            "dst_port":  0,
            "tcp_flags": "",
            "icmp_type": "",
            "info":      pkt.summary()[:120],
            "payload":   "",
        }
    return None


def _parse_dns(pkt, now):
    """Returns a DNS query record for outgoing UDP/53 queries, else None."""
    if not (UDP in pkt and pkt[UDP].dport == 53 and DNS in pkt and DNSQR in pkt):
        return None
    if pkt[DNS].qr != 0:          # only queries, not responses
        return None
    if IP in pkt:
        src = pkt[IP].src
    elif IPv6 is not None and IPv6 in pkt:
        src = pkt[IPv6].src
    else:
        return None
    qname = pkt[DNSQR].qname
    if isinstance(qname, bytes):
        qname = qname.decode("utf-8", errors="replace")
    return {
        "timestamp": time.strftime("%H:%M:%S", time.localtime(now)),
        "src_ip":    src,
        "domain":    qname.rstrip("."),
    }


def process_packet(pkt):
    now = time.time()
    try:
        dns = _parse_dns(pkt, now)
        entry = parse_packet(pkt, now)
    except Exception:
        return  # malformed packet: never let it kill the sniffer thread
    with _lock:
        if dns:
            dns_queries.append(dns)
        if entry:
            captured_packets.append(entry)


# ── Capture lifecycle ────────────────────────────────────────────────────────
def _capture_loop(iface):
    global is_capturing, capture_error
    kwargs = dict(prn=process_packet, store=False, timeout=2,
                  stop_filter=lambda _: not is_capturing)
    if iface and iface != "any":
        kwargs["iface"] = iface
    print(f"Capture started on: {iface or 'default'}")
    failures = 0
    while is_capturing:
        try:
            sniff(**kwargs)
            failures = 0
        except PermissionError as e:
            capture_error = (f"Permission denied ({e}). Packet capture needs "
                             "root/Administrator privileges.")
            break
        except OSError as e:
            failures += 1
            if failures >= 3:
                capture_error = f"Capture failed on '{iface or 'default'}': {e}"
                break
            time.sleep(1)
        except Exception as e:  # unexpected — log and retry
            print(f"Capture error: {e}")
            time.sleep(1)
    is_capturing = False
    print("Capture stopped.")


def start_capture_thread(iface=None):
    """Starts sniffing in a daemon thread. Returns the thread, or None if running."""
    global is_capturing, capture_error, current_iface, _thread
    if is_capturing or (_thread is not None and _thread.is_alive()):
        return None
    is_capturing = True
    capture_error = None
    current_iface = iface
    _thread = threading.Thread(target=_capture_loop, args=(iface,),
                               daemon=True, name="sentinel-capture")
    _thread.start()
    return _thread


def stop_capture():
    """Signals the capture thread to stop (it exits within ~2 s)."""
    global is_capturing
    is_capturing = False


def is_running():
    return _thread is not None and _thread.is_alive()
