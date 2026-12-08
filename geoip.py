"""
IP enrichment: geolocation (ip-api.com) and reverse DNS.

Lookups never block the UI: the first call for an IP schedules a background
job and returns a "pending" value; later calls return the cached result.
ip-api.com's free tier allows 45 requests/minute, so requests are rate-limited.
"""
import collections
import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import requests

API_URL = "http://ip-api.com/json/{ip}?fields=status,message,city,country,lat,lon"
RATE_LIMIT = 40          # requests per 60 s (stay under the 45/min free tier)
FAIL_TTL = 300           # retry failed lookups after 5 minutes
PENDING = "Resolving…"

_lock = threading.Lock()
_api_cache = {}          # ip -> (dict, fetched_at)   ({} = failed)
_host_cache = {}         # ip -> hostname
_in_flight = set()       # keys currently being resolved
_request_times = collections.deque()
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="sentinel-geo")

enabled = True           # toggled from the UI (privacy: sends IPs to a third party)


def is_private(ip: str) -> bool:
    """True for anything that is not a globally routable unicast address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return not addr.is_global or addr.is_multicast


# Backwards-compatible alias
_is_private = is_private


def _rate_ok():
    now = time.time()
    while _request_times and now - _request_times[0] > 60:
        _request_times.popleft()
    if len(_request_times) >= RATE_LIMIT:
        return False
    _request_times.append(now)
    return True


def _fetch(ip):
    data = {}
    try:
        r = requests.get(API_URL.format(ip=ip), timeout=3)
        if r.status_code == 429:          # rate limited — drop result, retry later
            with _lock:
                _in_flight.discard(("geo", ip))
            return
        payload = r.json()
        if payload.get("status") == "success":
            data = payload
    except Exception:
        pass
    with _lock:
        _api_cache[ip] = (data, time.time())
        _in_flight.discard(("geo", ip))


def _resolve_host(ip):
    try:
        host = socket.gethostbyaddr(ip)[0]
    except Exception:
        host = ip
    with _lock:
        _host_cache[ip] = host
        _in_flight.discard(("host", ip))


def _geo(ip):
    """Returns the cached API dict, {} on failure, or None while pending."""
    with _lock:
        cached = _api_cache.get(ip)
        if cached is not None:
            data, at = cached
            if data or time.time() - at < FAIL_TTL:
                return data
        if not enabled:
            return {}
        if ("geo", ip) in _in_flight:
            return None
        if not _rate_ok():
            return None
        _in_flight.add(("geo", ip))
    _pool.submit(_fetch, ip)
    return None


def get_ip_info(ip: str) -> str:
    """'City, Country' (cached, non-blocking)."""
    if is_private(ip):
        return "Local / Non-routable"
    if not enabled and ip not in _api_cache:
        return "GeoIP disabled"
    d = _geo(ip)
    if d is None:
        return PENDING
    return f"{d.get('city', '?')}, {d.get('country', '?')}" if d else "Unknown"


def get_ip_coords(ip: str):
    """(lat, lon) for world-map pins, or None if unknown / still pending."""
    if is_private(ip):
        return None
    d = _geo(ip)
    if d and "lat" in d and "lon" in d:
        return (d["lat"], d["lon"])
    return None


def get_hostname(ip: str) -> str:
    """Reverse DNS (cached, non-blocking). Returns the IP itself until resolved."""
    with _lock:
        if ip in _host_cache:
            return _host_cache[ip]
        if is_private(ip):
            _host_cache[ip] = ip
            return ip
        if ("host", ip) not in _in_flight:
            _in_flight.add(("host", ip))
            _pool.submit(_resolve_host, ip)
    return ip
