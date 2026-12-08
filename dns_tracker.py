"""DNS query analysis helpers. The raw query log lives in capture.py."""
from collections import Counter


def get_top_domains(dns_queries, n=10):
    """Top N queried domain names with counts."""
    counts = Counter(e.get("domain", "") for e in dns_queries)
    counts.pop("", None)
    return dict(counts.most_common(n))


def get_unique_requesters(dns_queries):
    """Unique source IPs that made DNS queries (sorted)."""
    return sorted({e["src_ip"] for e in dns_queries if e.get("src_ip")})
