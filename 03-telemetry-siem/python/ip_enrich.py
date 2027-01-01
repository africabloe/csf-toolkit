#!/usr/bin/env python3
"""
==============================================================================
CSF Toolkit — IP Threat Intelligence & Enrichment Engine (ip_enrich.py)
Copyright (C) 2024-2027 africabloe
Licensed under GNU AGPLv3 (https://github.com/africabloe/csf-toolkit)

Requirements & Setup:
1. Dependencies : python3-requests, python3-dnspython
                  (apt install -y python3-requests python3-dnspython)
2. Local Data   : MaxMind GeoLite2 CSVs in /var/lib/csf/Geo/
3. API Key      : Store AbuseIPDB APIv2 key in /opt/csf-toolkit/config/abuseipdb.key
                  (chmod 600, root:root) or export ABUSEIPDB_KEY environment variable.

Usage:
  python3 ip_enrich.py <IP> <cache_path> [--force]
  python3 ip_enrich.py --batch <cache_path> [--force]
  python3 ip_enrich.py --norm | --in-deny | --exclude-regex "ip1|ip2"
==============================================================================
"""

import sys
import json
import time
import subprocess
import os
import struct
import socket
import ipaddress
import csv
import bisect
import re
from pathlib import Path

# ==============================================================================
# CONFIGURATION
# ==============================================================================

TTL_NORMAL   = 24 * 3600      # 24 hours cache TTL for normal IPs
TTL_ABUSE    = 6  * 3600      # 6 hours re-check interval for high abuse-score IPs
TTL_ERROR    = 6  * 3600      # 6 hours backoff on RBL/lookup errors to prevent rate-limits

ABUSEIPDB_API_KEY  = ""       # Optional inline key; recommended: use ABUSEIPDB_KEY_FILE (chmod 600) or env ABUSEIPDB_KEY
ABUSEIPDB_KEY_FILE = Path(os.environ.get("ABUSEIPDB_KEY_FILE", "/opt/csf-toolkit/config/abuseipdb.key"))
ABUSEIPDB_QUOTA    = 1000     # Daily API request limit (free tier = 1000)
ABUSEIPDB_MAX_AGE  = 90       # Lookback window in days for AbuseIPDB reports

# Local CSF & MaxMind GeoLite2 CSV paths
GEO_DIR          = Path(os.environ.get("TELEMETRY_GEO_DIR", "/var/lib/csf/Geo"))
MM_ASN_V4        = GEO_DIR / "GeoLite2-ASN-Blocks-IPv4.csv"
MM_ASN_V6        = GEO_DIR / "GeoLite2-ASN-Blocks-IPv6.csv"
MM_CTY_V4        = GEO_DIR / "GeoLite2-Country-Blocks-IPv4.csv"
MM_CTY_V6        = GEO_DIR / "GeoLite2-Country-Blocks-IPv6.csv"
MM_CTY_LOC       = GEO_DIR / "GeoLite2-Country-Locations-en.csv"
CSF_DIR          = Path(os.environ.get("TELEMETRY_CSF_DIR", "/var/lib/csf"))
CSF_DENY_FILES   = [Path(p) for p in os.environ.get("TELEMETRY_CSF_DENY", "/etc/csf/csf.deny:/var/lib/csf/csf.deny").split(":")]

# Daily quota state file suffix (stored alongside cache JSON)
QUOTA_SUFFIX = ".abuseipdb_quota"

# ==============================================================================
# UTILITIES
# ==============================================================================

def load_json(path: str) -> dict:
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def save_json(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, path)
    except Exception as e:
        sys.stderr.write(f"[ip_enrich] save_json error: {e}\n")

def ip_to_int(ip: str) -> int:
    """Convert IPv4 string to 32-bit integer for binary search."""
    try:
        return struct.unpack("!I", socket.inet_aton(ip))[0]
    except Exception:
        return 0

def is_ipv6(ip: str) -> bool:
    return ":" in ip

def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False

# ==============================================================================
# ABUSEIPDB QUOTA MANAGEMENT
# ==============================================================================

def load_quota(cache_path: str) -> dict:
    quota_path = cache_path + QUOTA_SUFFIX
    today = time.strftime("%Y-%m-%d")
    data = load_json(quota_path)
    if data.get("date") != today:
        # New calendar day — reset counter
        data = {"date": today, "used": 0, "path": quota_path}
    data["path"] = quota_path
    return data

def save_quota(quota: dict) -> None:
    path = quota.pop("path", None)
    if path:
        save_json(path, quota)
        quota["path"] = path

def quota_available(quota: dict) -> bool:
    return quota.get("used", 0) < ABUSEIPDB_QUOTA - 10  # Keep 10-request safety buffer

def quota_increment(quota: dict) -> None:
    quota["used"] = quota.get("used", 0) + 1

# ==============================================================================
# ABUSEIPDB LOOKUP
# ==============================================================================

def get_api_key() -> str:
    """Resolve API key from constant (if non-placeholder), env var, or key file."""
    k = (ABUSEIPDB_API_KEY or "").strip()
    if k and k.lower() not in ("xxxx", "changeme"):
        return k
    k = os.environ.get("ABUSEIPDB_KEY", "").strip()
    if k:
        return k
    try:
        return ABUSEIPDB_KEY_FILE.read_text().strip()
    except Exception:
        return ""

def abuseipdb_lookup(ip: str, quota: dict) -> dict:
    """
    Query AbuseIPDB APIv2 and return a dict containing:
      abuse_score       (0-100)
      abuse_reports     (total report count)
      abuse_last_report (ISO date string or "")
      abuse_isp         (string)
      abuse_domain      (string)
      abuse_tor         (bool)
    """
    api_key = get_api_key()
    if not api_key:
        return {}
    if not quota_available(quota):
        sys.stderr.write("[ip_enrich] AbuseIPDB quota exhausted for today\n")
        return {}

    try:
        import requests
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={
                "ipAddress": ip,
                "maxAgeInDays": ABUSEIPDB_MAX_AGE,
                "verbose": False
            },
            timeout=5
        )
        quota_increment(quota)

        if resp.status_code == 200:
            d = resp.json().get("data", {})
            return {
                "abuse_score":       d.get("abuseConfidenceScore", 0),
                "abuse_reports":     d.get("totalReports", 0),
                "abuse_last_report": d.get("lastReportedAt", "") or "",
                "abuse_isp":         d.get("isp", ""),
                "abuse_domain":      d.get("domain", ""),
                "abuse_tor":         bool(d.get("isTor", False)),
                "abuse_usage_type":  d.get("usageType", ""),
                "abuse_country":     d.get("countryCode", "") or "",
            }
        elif resp.status_code == 429:
            sys.stderr.write("[ip_enrich] AbuseIPDB rate limit hit\n")
            # Mark quota as exhausted
            quota["used"] = ABUSEIPDB_QUOTA
        else:
            sys.stderr.write(f"[ip_enrich] AbuseIPDB HTTP {resp.status_code} for {ip}\n")
    except Exception as e:
        sys.stderr.write(f"[ip_enrich] AbuseIPDB exception: {e}\n")

    return {}

# ==============================================================================
# LOCAL GeoIP: MaxMind GeoLite2 CSVs (IPv4 & IPv6)
# ==============================================================================

class RangeTable:
    """Sorted IP range table (start, end, payload) per IP version with O(log n) lookup."""

    def __init__(self):
        self.rows = {4: [], 6: []}
        self.starts = {4: [], 6: []}

    def add(self, ver, start, end, payload):
        self.rows[ver].append((start, end, payload))

    def finish(self):
        for v in (4, 6):
            self.rows[v].sort(key=lambda r: r[0])
            self.starts[v] = [r[0] for r in self.rows[v]]
        return self

    def find(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        v, t = addr.version, int(addr)
        idx = bisect.bisect_right(self.starts[v], t) - 1
        if idx >= 0:
            start, end, payload = self.rows[v][idx]
            if start <= t <= end:
                return payload
        return None


def _cidr_to_range(cidr: str):
    """Convert CIDR notation (e.g., 192.0.2.0/24) to (version, start_int, end_int)."""
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    start = int(net.network_address)
    end = start + net.num_addresses - 1
    return net.version, start, end


# Loaded once per process execution
_ip2asn_table = None
_dbip_table = None


def _load_ip2asn():
    """Load MaxMind GeoLite2-ASN-Blocks CSVs (IPv4 & IPv6)."""
    global _ip2asn_table
    if _ip2asn_table is not None:
        return _ip2asn_table
    table = RangeTable()
    for path in (MM_ASN_V4, MM_ASN_V6):
        if not path.exists():
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                reader = csv.reader(f)
                next(reader, None)  # skip header
                for row in reader:
                    if len(row) < 3:
                        continue
                    try:
                        v, start, end = _cidr_to_range(row[0])
                        asn = row[1].strip()
                        org = row[2].strip()
                        table.add(v, start, end, (asn, "", org))
                    except Exception:
                        continue
        except Exception as e:
            sys.stderr.write(f"[ip_enrich] MaxMind ASN load error ({path.name}): {e}\n")
    _ip2asn_table = table.finish()
    return _ip2asn_table


def ip2asn_lookup(ip: str) -> dict:
    """Perform binary search against local MaxMind ASN tables (IPv4 & IPv6)."""
    hit = _load_ip2asn().find(ip)
    if not hit:
        return {}
    asn, country, org = hit
    return {
        "asn":         asn,
        "asn_org":     org,
        "asn_country": country,
        "org":         org,
        "prefix":      "UNKNOWN",
    }


def _load_dbip_country():
    """Load MaxMind GeoLite2-Country-Locations & Blocks CSVs (IPv4 & IPv6)."""
    global _dbip_table
    if _dbip_table is not None:
        return _dbip_table

    # 1. Map geoname_id -> ISO country code (e.g., "6252001" -> "US")
    loc_map = {}
    if MM_CTY_LOC.exists():
        try:
            with open(MM_CTY_LOC, "r", encoding="utf-8", errors="replace") as f:
                reader = csv.reader(f)
                next(reader, None)
                for row in reader:
                    if len(row) >= 5 and row[0] and row[4]:
                        loc_map[row[0].strip()] = row[4].strip()
        except Exception as e:
            sys.stderr.write(f"[ip_enrich] MaxMind Locations load error: {e}\n")

    # 2. Load IP country ranges
    table = RangeTable()
    for path in (MM_CTY_V4, MM_CTY_V6):
        if not path.exists():
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                reader = csv.reader(f)
                next(reader, None)
                for row in reader:
                    if len(row) < 3:
                        continue
                    # row[1] = geoname_id, row[2] = registered_country_geoname_id
                    gid = row[1].strip() or row[2].strip()
                    iso = loc_map.get(gid, "")
                    if not iso:
                        continue
                    try:
                        v, start, end = _cidr_to_range(row[0])
                        table.add(v, start, end, iso)
                    except Exception:
                        continue
        except Exception as e:
            sys.stderr.write(f"[ip_enrich] MaxMind Country load error ({path.name}): {e}\n")
    _dbip_table = table.finish()
    return _dbip_table


def dbip_country_lookup(ip: str) -> str:
    """Return 2-letter ISO country code from local MaxMind tables or ''."""
    return _load_dbip_country().find(ip) or ""


# ==============================================================================
# CSF DENY / BLOCKLIST CHECK (Exact CIDR/IP Masked Lookup, IPv4 & IPv6)
# ==============================================================================

class NetSet:
    """
    Network/IP set supporting fast bitmask prefix matching across IPv4 and IPv6
    without substring false positives.
    """

    def __init__(self):
        self.by_len = {4: {}, 6: {}}

    def add(self, token: str) -> bool:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            return False
        self.by_len[net.version].setdefault(net.prefixlen, set()).add(int(net.network_address))
        return True

    def covers(self, item: str) -> bool:
        """Return True if IP or CIDR `item` matches or falls within any stored prefix."""
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            return False
        v = net.version
        bits = 32 if v == 4 else 128
        base = int(net.network_address)
        for plen, nets in self.by_len[v].items():
            if plen > net.prefixlen:
                continue
            mask = (((1 << plen) - 1) << (bits - plen)) if plen else 0
            if (base & mask) in nets:
                return True
        return False


def _read_netset(paths) -> "NetSet":
    ns = NetSet()
    for p in paths:
        try:
            with open(p, "r", errors="replace") as f:
                for line in f:
                    tok = line.strip().split("#", 1)[0].strip()
                    # Skip advanced CSF port/protocol filter rules (e.g., tcp|in|d=22|s=IP)
                    if not tok or "|" in tok:
                        continue
                    ns.add(tok.split()[0])
        except (OSError, PermissionError):
            pass
    return ns


_deny_set = None
_block_sets = None


def _deny() -> "NetSet":
    global _deny_set
    if _deny_set is None:
        _deny_set = _read_netset([p for p in CSF_DENY_FILES if p.exists()])
    return _deny_set


def _blocklists() -> dict:
    global _block_sets
    if _block_sets is None:
        _block_sets = {}
        try:
            for bf in sorted(CSF_DIR.glob("csf.block.*")):
                _block_sets[bf.name.replace("csf.block.", "", 1)] = _read_netset([bf])
        except Exception:
            pass
    return _block_sets


def check_csf_blocklists(ip: str) -> dict:
    """
    Check membership in CSF active blocklists and csf.deny:
      in_csf_blocklist: bool
      csf_lists: ["FIREHOL_LEVEL1", ...]
      in_csf_deny: bool
    """
    lists = [name for name, ns in _blocklists().items() if ns.covers(ip)]
    return {
        "in_csf_blocklist": bool(lists),
        "csf_lists": lists,
        "in_csf_deny": _deny().covers(ip),
    }


# ==============================================================================
# LOCAL DNS RESOLVER HELPER (dnspython -> 127.0.0.1, fallback dig)
# ==============================================================================

try:
    import dns.resolver
    import dns.exception
    _HAS_DNSPYTHON = True
except ImportError:
    _HAS_DNSPYTHON = False


def _get_local_resolver():
    res = dns.resolver.Resolver(configure=False)
    res.nameservers = ["127.0.0.1"]
    res.timeout = 2.0
    res.lifetime = 3.0
    return res


def _dns_query(qname: str, rdtype: str):
    """
    Return (status, [answers]):
      status: "NOERROR" | "NXDOMAIN" | "ERROR"
    Uses in-process dnspython via 127.0.0.1 or falls back to dig @127.0.0.1.
    """
    if _HAS_DNSPYTHON:
        try:
            ans = _get_local_resolver().resolve(qname, rdtype)
            return "NOERROR", [r.to_text().strip('"') for r in ans]
        except dns.resolver.NXDOMAIN:
            return "NXDOMAIN", []
        except dns.resolver.NoAnswer:
            return "NOERROR", []
        except Exception:
            return "ERROR", []

    try:
        out = subprocess.check_output(
            ["dig", "@127.0.0.1", "+time=3", "+tries=1", qname, rdtype],
            text=True, timeout=6
        )
    except Exception:
        return "ERROR", []

    m = re.search(r"status: (\w+)", out)
    status = m.group(1) if m else "UNKNOWN"
    if status == "NXDOMAIN":
        return "NXDOMAIN", []
    if status != "NOERROR":
        return "ERROR", []

    answers = re.findall(rf"^\S+\s+\d+\s+IN\s+{rdtype}\s+(.+)$", out, re.M)
    return "NOERROR", [a.strip().strip('"') for a in answers]


# ==============================================================================
# DNS-BASED ASN FALLBACK (ipasn.net via local BIND 127.0.0.1)
# ==============================================================================

def ipasn_lookup(ip: str) -> dict:
    """DNS TXT fallback when local MaxMind ASN files are unavailable."""
    if is_ipv6(ip):
        return {}
    status, answers = _dns_query(f"{ip}.ipasn.net", "TXT")
    if status != "NOERROR" or not answers:
        return {}

    parts = answers[0].split("|")

    return {
        "asn":         parts[4]  if len(parts) > 4  else "UNKNOWN",
        "org":         parts[5]  if len(parts) > 5  else "UNKNOWN",
        "asn_org":     parts[5]  if len(parts) > 5  else "UNKNOWN",
        "asn_country": parts[6]  if len(parts) > 6  else "UNKNOWN",
        "prefix":      parts[3]  if len(parts) > 3  else "UNKNOWN",
        "registry":    parts[8]  if len(parts) > 8  else "UNKNOWN",
        "allocated":   parts[11] if len(parts) > 11 else "UNKNOWN",
    }

# ==============================================================================
# RBL LOOKUP — In-process dnspython (127.0.0.1) across 5 DNSBL Zones
# ==============================================================================

RBL_ZONES = [
    ("zen.spamhaus.org", "Spamhaus"),
    ("bl.spamcop.net",   "SpamCop"),
    ("psbl." + "surriel.com", "PSBL"),
    ("bl.blocklist.de",  "BlocklistDE"),
    ("dnsbl.dronebl.org","DroneBL"),
]

def _is_listing(label: str, answer: str) -> bool:
    """
    Return True only for genuine positive listings.
    Responses in 127.255.255.x (e.g., .254 public resolver, .255 rate limit)
    indicate query policy errors and must NOT be treated as listed IPs.
    """
    if not answer.startswith("127.0.0."):
        return False
    last = int(answer.rsplit(".", 1)[1])
    if label == "Spamhaus":
        return 2 <= last <= 11
    return last >= 2

RBL_V6_LABELS = {"Spamhaus"}   # Only zen.spamhaus.org supports IPv6 nibble queries

def _rbl_name(addr, zone: str, label: str):
    """Build reversed DNSBL query name or return None if IP version is unsupported."""
    if addr.version == 4:
        return ".".join(str(addr).split(".")[::-1]) + "." + zone
    if label not in RBL_V6_LABELS:
        return None
    nibbles = addr.exploded.replace(":", "")        # 32 hex nibbles
    return ".".join(reversed(nibbles)) + "." + zone

def rbl_lookup(ip: str) -> dict:
    """
    Query configured DNSBL zones and return:
      rbl_count:  int  (number of positive listings)
      rbl_hits:   ["Spamhaus", ...]
      rbl_errors: ["SpamCop", ...]   (zones that timed out / failed)
    """
    empty = {"rbl_count": 0, "rbl_hits": [], "rbl_errors": []}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return empty
    if not addr.is_global:
        return empty

    hits = []
    errors = []

    for zone, label in RBL_ZONES:
        name = _rbl_name(addr, zone, label)
        if name is None:
            continue

        status, answers = _dns_query(name, "A")

        if status == "NXDOMAIN":
            continue                  # Clean on this list
        if status != "NOERROR":
            errors.append(label)      # SERVFAIL, REFUSED, timeout, etc.
            continue

        if any(_is_listing(label, a) for a in answers):
            hits.append(label)

    return {"rbl_count": len(hits), "rbl_hits": hits, "rbl_errors": errors}

# ==============================================================================
# CACHE TTL DETERMINATION
# ==============================================================================

ENRICH_VERSION = 4   # Schema version 4: MaxMind GeoLite2 CSV integration

def determine_ttl(entry: dict) -> int:
    # Retry sooner if lookup failed or an RBL timed out
    if entry.get("lookup_error") or entry.get("rbl_errors"):
        return TTL_ERROR
    if entry.get("abuse_score", 0) >= 50:
        return TTL_ABUSE
    return TTL_NORMAL

def _valid_country(c) -> bool:
    return isinstance(c, str) and len(c) == 2 and c.isupper()

# ==============================================================================
# ENRICH SINGLE IP
# ==============================================================================

def enrich_one(ip: str, cache: dict, quota: dict, now: int, force: bool = False) -> str:
    entry = cache.get(ip, {})
    ts    = entry.get("ts", 0)
    ttl   = determine_ttl(entry)

    # Return cached entry if valid and schema is current
    if (not force and (now - ts) < ttl and "asn" in entry
            and entry.get("enrich_version", 0) >= ENRICH_VERSION):
        # Always refresh csf.deny membership (fast local lookup)
        entry["in_csf_deny"] = _deny().covers(ip)
        return "cached"

    # ---- Fresh lookup ----

    # 1. ASN/Org — local MaxMind ASN (IPv4+IPv6), DNS fallback (IPv4 only)
    asn_info = ip2asn_lookup(ip)
    if not asn_info and not is_ipv6(ip):
        asn_info = ipasn_lookup(ip)

    asn         = asn_info.get("asn", entry.get("asn", "UNKNOWN"))
    org         = asn_info.get("org", entry.get("org", "UNKNOWN"))
    asn_org     = asn_info.get("asn_org", entry.get("asn_org", "UNKNOWN"))
    asn_country = asn_info.get("asn_country", entry.get("asn_country", "UNKNOWN"))
    prefix      = asn_info.get("prefix", entry.get("prefix", "UNKNOWN"))

    # Country code prioritized from MaxMind GeoLite2-Country (matching CSF)
    mm_country = dbip_country_lookup(ip)
    if _valid_country(mm_country):
        asn_country = mm_country
    elif not _valid_country(asn_country):
        asn_country = "UNKNOWN"

    # 2. AbuseIPDB (global IPv4 and IPv6)
    abuse_info = {}
    if not is_private(ip):
        abuse_ts  = entry.get("abuse_ts", 0)
        abuse_ttl = TTL_ABUSE if entry.get("abuse_score", 0) >= 50 else TTL_NORMAL
        if force or (now - abuse_ts) >= abuse_ttl:
            abuse_info = abuseipdb_lookup(ip, quota)
            if abuse_info:
                abuse_info["abuse_ts"] = now

    # Preserve previous AbuseIPDB fields if no new API lookup was performed
    if not abuse_info and "abuse_score" in entry:
        abuse_info = {k: v for k, v in entry.items() if k.startswith("abuse_")}

    # Fallback to AbuseIPDB ISP/country if local MaxMind lookup missed (e.g., unallocated IPv6)
    if org in ("UNKNOWN", "", None) and abuse_info.get("abuse_isp"):
        org = abuse_info["abuse_isp"]
        if asn_org in ("UNKNOWN", "", None):
            asn_org = org
    if not _valid_country(asn_country) and _valid_country(abuse_info.get("abuse_country", "")):
        asn_country = abuse_info["abuse_country"]

    lookup_error = (not asn_info) and org in ("UNKNOWN", "", None)

    # 3. RBL — preserve previously known positive hits for any zone that timed out
    rbl = rbl_lookup(ip)
    rbl_errors = rbl["rbl_errors"]
    rbl_hits = list(rbl["rbl_hits"]) + [
        h for h in entry.get("rbl_hits", []) if h in rbl_errors and h not in rbl["rbl_hits"]
    ]
    rbl_count = len(rbl_hits)

    # 4. CSF Blocklist / csf.deny membership
    csf_info = check_csf_blocklists(ip)

    # ---- Build updated cache entry ----
    cache[ip] = {
        # ASN / Org (backward-compatible schema)
        "asn":              asn,
        "org":              org,
        "asn_org":          asn_org,
        "asn_country":      asn_country,
        "prefix":           prefix,
        "registry":         asn_info.get("registry",  entry.get("registry",  "UNKNOWN")),
        "allocated":        asn_info.get("allocated", entry.get("allocated", "UNKNOWN")),
        # RBL
        "rbl_count":        rbl_count,
        "rbl_hits":         rbl_hits,
        "rbl_errors":       rbl_errors,
        # AbuseIPDB
        "abuse_score":      abuse_info.get("abuse_score",       entry.get("abuse_score", 0)),
        "abuse_reports":    abuse_info.get("abuse_reports",     entry.get("abuse_reports", 0)),
        "abuse_last_report":abuse_info.get("abuse_last_report", entry.get("abuse_last_report", "")),
        "abuse_isp":        abuse_info.get("abuse_isp",         entry.get("abuse_isp", "")),
        "abuse_domain":     abuse_info.get("abuse_domain",      entry.get("abuse_domain", "")),
        "abuse_country":    abuse_info.get("abuse_country",     entry.get("abuse_country", "")),
        "abuse_tor":        abuse_info.get("abuse_tor",         entry.get("abuse_tor", False)),
        "abuse_usage_type": abuse_info.get("abuse_usage_type",  entry.get("abuse_usage_type", "")),
        "abuse_ts":         abuse_info.get("abuse_ts",          entry.get("abuse_ts", 0)),
        # CSF
        "in_csf_blocklist": csf_info["in_csf_blocklist"],
        "csf_lists":        csf_info["csf_lists"],
        "in_csf_deny":      csf_info["in_csf_deny"],
        # Metadata
        "ts":               now,
        "lookup_error":     lookup_error,
        "enrich_version":   ENRICH_VERSION,
    }

    status = "updated"
    if cache[ip]["abuse_score"] > 0:
        status = f"updated (abuse={cache[ip]['abuse_score']})"
    if rbl_errors:
        status += f" [rbl_errors: {','.join(rbl_errors)}]"
    return status

# ==============================================================================
# EXCLUDE REGEX BUILDER (Helper for syslog_telemetry_report.sh)
# ==============================================================================

def build_exclude_regex(raw: str) -> str:
    """
    Build an anchored regex ^(...)$ from a pipe-delimited IP list ("ip1|ip2|...").
    Expands IPv6 addresses to match both compressed and exploded notations.
    """
    alts = []
    for tok in raw.split("|"):
        t = tok.strip()
        if not t:
            continue
        plain = t.replace("\\.", ".")
        try:
            addr = ipaddress.ip_address(plain)
            forms = {addr.compressed, addr.exploded, plain.lower()}
            alts.extend(re.escape(x) for x in sorted(forms))
        except ValueError:
            alts.append(t)
    return "^(" + "|".join(alts) + ")$" if alts else "^$"

# ==============================================================================
# MAIN ENTRYPOINT
# ==============================================================================

USAGE = """Usage:
  ip_enrich.py <IP> <cache_path> [--force]          Enrich a single IP
  ip_enrich.py --batch <cache_path> [--force]       Enrich IPs from stdin (loads DBs once)
  ip_enrich.py --norm                               Normalize IPs from stdin (one per line)
  ip_enrich.py --in-deny                            Check stdin IPs/CIDRs against csf.deny
  ip_enrich.py --exclude-regex "ip1|ip2|..."        Print anchored regex for grep -E
"""

def main():
    argv = sys.argv[1:]
    force = "--force" in argv

    if "--norm" in argv:
        for line in sys.stdin.read().splitlines():
            s = line.strip()
            try:
                print(ipaddress.ip_address(s).compressed)
            except ValueError:
                print(s)
        return

    if "--exclude-regex" in argv:
        i = argv.index("--exclude-regex")
        print(build_exclude_regex(argv[i + 1] if i + 1 < len(argv) else ""))
        return

    if "--in-deny" in argv:
        deny = _deny()
        for line in sys.stdin.read().splitlines():
            item = line.strip()
            if item:
                print(f"{item}\t{'true' if deny.covers(item) else 'false'}")
        return

    args = [a for a in argv if not a.startswith("--")]

    if "--batch" in argv:
        if not args:
            sys.stderr.write(USAGE)
            sys.exit(1)
        cache_path = args[0]
        cache = load_json(cache_path)
        quota = load_quota(cache_path)
        now   = int(time.time())
        n = 0
        for line in sys.stdin.read().splitlines():
            ip = line.strip()
            if not ip:
                continue
            status = enrich_one(ip, cache, quota, now, force)
            print(f"{ip}\t{status}")
            n += 1
            if n % 25 == 0:                      # Periodic checkpoint flush
                save_json(cache_path, cache)
                save_quota(quota)
        save_json(cache_path, cache)
        save_quota(quota)
        return

    # --- Single IP lookup ---
    if len(args) < 2:
        sys.stderr.write(USAGE)
        sys.exit(1)

    ip, cache_path = args[0], args[1]
    cache = load_json(cache_path)
    quota = load_quota(cache_path)
    status = enrich_one(ip, cache, quota, int(time.time()), force)
    save_json(cache_path, cache)
    save_quota(quota)
    print(status)

if __name__ == "__main__":
    main()
