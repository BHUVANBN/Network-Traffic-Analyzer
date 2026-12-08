import threading
import time

import pandas as pd
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw
from scapy.layers.inet6 import IPv6

import capture
import geoip
import notifier
from alert import detect_alerts
from analyzer import (analyze_packets, get_icmp_breakdown, get_size_distribution,
                      get_tcp_flag_counts, get_time_series, human_bytes)
from dns_tracker import get_top_domains
from exporter import get_csv_bytes
from replay import load_csv, replay_into

NOW = 1_700_000_000.0


def pkt(src="10.0.0.1", dst="10.0.0.2", proto="TCP", dport=80, flags="SYN",
        size=60, epoch=NOW, **kw):
    d = {"epoch": epoch, "timestamp": "00:00:00", "src_ip": src, "dst_ip": dst,
         "protocol": proto, "size": size, "src_port": 40000, "dst_port": dport,
         "tcp_flags": flags if proto == "TCP" else "", "icmp_type": "",
         "info": "", "payload": ""}
    d.update(kw)
    return d


# ── capture parsing ──────────────────────────────────────────────────────────
def test_parse_tcp_with_payload_preview():
    p = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1234, dport=80, flags="PA") / Raw(b"GET /\r\n\x00x")
    e = capture.parse_packet(p, now=NOW)
    assert e["protocol"] == "TCP" and e["dst_port"] == 80
    assert e["tcp_flags"] == "PSH ACK"
    assert e["payload"] == "GET /...x"
    assert e["epoch"] == NOW and e["ip_version"] == 4


def test_parse_ipv6_udp_icmp_arp():
    assert capture.parse_packet(IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP(dport=53))["ip_version"] == 6
    assert capture.parse_packet(IP() / ICMP(type=8))["icmp_type"] == "Echo Request"
    assert capture.parse_packet(Ether() / ARP(psrc="10.0.0.1", pdst="10.0.0.2"))["protocol"] == "ARP"


def test_dns_query_tracked_but_not_response():
    q = IP(src="10.0.0.5") / UDP(dport=53) / DNS(qr=0, qd=DNSQR(qname="example.com"))
    r = IP(src="10.0.0.5") / UDP(dport=53) / DNS(qr=1, qd=DNSQR(qname="evil.com"))
    capture.clear()
    capture.process_packet(q)
    capture.process_packet(r)
    doms = [d["domain"] for d in capture.get_dns_queries()]
    assert doms == ["example.com"]
    capture.clear()


def test_snapshot_is_thread_safe():
    capture.clear()
    stop = threading.Event()

    def writer():
        while not stop.is_set():
            capture.add_packet(pkt())

    t = threading.Thread(target=writer)
    t.start()
    try:
        for _ in range(20):
            analyze_packets(capture.get_packets())
    finally:
        stop.set()
        t.join()
        capture.clear()


# ── analyzer ─────────────────────────────────────────────────────────────────
def test_summary_and_distributions():
    rows = [pkt(size=50), pkt(size=500, flags="SYN ACK"), pkt(proto="UDP", size=1500),
            pkt(proto="ICMP", icmp_type="Echo Reply", epoch=NOW + 5)]
    df, s, dist = analyze_packets(rows)
    assert s["tcp"] == 2 and s["udp"] == 1 and s["icmp"] == 1 and s["arp"] == 0
    assert s["total_bytes"] == 2110
    assert dist["TCP"] == 2
    assert get_size_distribution(df) == {"Small <100 B": 2, "Medium 100–1000 B": 1, "Large >1000 B": 1}
    assert get_tcp_flag_counts(df) == {"SYN": 2, "ACK": 1}
    assert get_icmp_breakdown(df) == {"Echo Reply": 1}


def test_time_series_fills_gaps():
    df, _, _ = analyze_packets([pkt(epoch=NOW), pkt(epoch=NOW), pkt(epoch=NOW + 3)])
    ts = get_time_series(df, window_seconds=10, now=NOW + 3)
    assert len(ts) == 10
    assert ts["count"].tolist()[-4:] == [2, 0, 0, 1]


def test_human_bytes():
    assert human_bytes(500) == "500 B"
    assert human_bytes(2048) == "2.00 KB"


# ── alerts ───────────────────────────────────────────────────────────────────
def test_server_replies_are_not_port_scan():
    # Server answering a client on many ephemeral ports (SYN-ACK / ACK) must not alert.
    rows = [pkt(src="8.8.8.8", dport=40000 + i, flags="SYN ACK") for i in range(100)]
    df = pd.DataFrame(rows)
    assert not [a for a in detect_alerts(df, now=NOW) if a["type"] == "PORT SCAN"]


def test_port_scan_detected_with_stable_key():
    df = pd.DataFrame([pkt(src="10.0.0.66", dport=p) for p in range(1, 40)])
    a = [a for a in detect_alerts(df, port_scan_threshold=15, now=NOW) if a["type"] == "PORT SCAN"]
    assert len(a) == 1 and a[0]["key"] == "PORT SCAN|10.0.0.66"
    df2 = pd.DataFrame([pkt(src="10.0.0.66", dport=p) for p in range(1, 60)])
    a2 = [a for a in detect_alerts(df2, port_scan_threshold=15, now=NOW) if a["type"] == "PORT SCAN"]
    assert a2[0]["key"] == a[0]["key"] and a2[0]["message"] != a[0]["message"]


def test_flood_is_rate_based_and_windowed():
    old = [pkt(src="1.2.3.4", flags="ACK", epoch=NOW - 100) for _ in range(5000)]
    assert not detect_alerts(pd.DataFrame(old), flood_threshold=100, window=10, now=NOW)
    burst = [pkt(src="1.2.3.4", flags="ACK", epoch=NOW - 1) for _ in range(2000)]
    types = {a["type"] for a in detect_alerts(pd.DataFrame(burst), flood_threshold=100, window=10, now=NOW)}
    assert types == {"FLOOD"}


def test_syn_flood():
    df = pd.DataFrame([pkt(src="6.6.6.6", dport=80) for _ in range(80)])
    types = {a["type"] for a in detect_alerts(df, syn_flood_threshold=50, now=NOW)}
    assert "SYN FLOOD" in types and "PORT SCAN" not in types


# ── geoip ────────────────────────────────────────────────────────────────────
def test_private_detection():
    for ip in ["10.1.2.3", "172.20.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1",
               "224.0.0.251", "255.255.255.255", "0.0.0.0", "100.64.0.1", "fe80::1",
               "::1", "ff02::fb", "not-an-ip"]:
        assert geoip.is_private(ip), ip
    for ip in ["8.8.8.8", "172.32.0.1", "2001:4860:4860::8888"]:
        assert not geoip.is_private(ip), ip


def test_geoip_is_non_blocking(monkeypatch):
    calls = []

    def slow_get(*a, **k):
        calls.append(1)
        time.sleep(0.5)
        raise OSError("offline")

    monkeypatch.setattr(geoip.requests, "get", slow_get)
    monkeypatch.setattr(geoip, "enabled", True)
    t0 = time.time()
    assert geoip.get_ip_info("9.9.9.10") == geoip.PENDING
    assert time.time() - t0 < 0.2


# ── export / replay / dns / notifier ─────────────────────────────────────────
def test_csv_roundtrip_mixed_keys_and_injection():
    rows = [pkt(payload="=HYPERLINK(\"http://x\")"), {**pkt(), "extra": "1"}]
    data = get_csv_bytes(rows)
    assert b"'=HYPERLINK" in data and b"extra" in data
    loaded = load_csv(data)
    assert loaded[0]["payload"].startswith("=HYPERLINK")
    assert loaded[0]["size"] == 60 and "epoch" not in loaded[0]


def test_replay_restamps_time():
    out = []
    t = replay_into([pkt(epoch=1.0)], out.append, delay=0)
    t.join(2)
    assert out and out[0]["epoch"] > NOW


def test_top_domains():
    q = [{"domain": "a.com"}, {"domain": "b.com"}, {"domain": "a.com"}, {"domain": ""}]
    assert get_top_domains(q) == {"a.com": 2, "b.com": 1}


def test_notifier_cooldown(monkeypatch):
    sent = []
    monkeypatch.setattr(notifier, "_deliver", lambda msg, cfg: sent.append(msg))
    notifier.reset_notifications()
    cfg = dict(smtp_host="h", smtp_port=587, smtp_user="u", smtp_pass="p", to_email="t")
    a1 = {"key": "FLOOD|1.2.3.4", "type": "FLOOD", "severity": "Medium", "message": "101 pkts"}
    a2 = {**a1, "message": "102 pkts"}
    assert notifier.send_email_alert(a1, cfg) is True
    assert notifier.send_email_alert(a2, cfg) is False     # same key → suppressed
    assert notifier.send_email_alert(a1, {}) is False      # incomplete config
