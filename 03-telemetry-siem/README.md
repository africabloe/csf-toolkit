# CSF Telemetry & Lightweight SIEM Pipeline

Production-tested **IPset blocklist counter tracker**, **multi-source threat intelligence enrichment pipeline** (MaxMind GeoLite2, 5 DNS RBLs, AbuseIPDB), **90-day recidivism archive**, and **interactive HTML/JS dashboards** for **ConfigServer Security & Firewall (CSF/LFD)** on Ubuntu Server 22.04 and 24.04.

> **Reference Architecture Only (No Installer):** This module is shared strictly as working reference code and architectural documentation for experienced system administrators. It is **not** a plug-and-play package and does not include an automated installer.
>
> **Server-Specific Tuning Notice:** Thresholds, scoring weights, cron intervals, and retention windows in these scripts are calibrated for a specific production server profile. You **must** review and adapt these values to match your own traffic volume, hardware resources, and security policy before deploying.

## 1. Architecture & Directory Layout (`/opt/csf-toolkit`)

The pipeline runs centrally from `/opt/csf-toolkit` under `root` ownership, writes state/telemetry to atomic JSON files, and exposes only the static dashboards and JSON feeds via symlinks to a web-accessible directory protected by HTTP Digest Authentication.

```text
/opt/csf-toolkit/
├── bin/
│   ├── csf_blocklists_report.sh       # IPset & Netfilter packet counter telemetry (every 5m)
│   ├── syslog_telemetry_report.sh     # Multi-log parser & threat scoring engine
│   └── archive_block_suggestions.sh   # 90-day persistent attacker aggregator (csf.deny candidates)
├── config/
│   └── abuseipdb.key                  # AbuseIPDB APIv2 key (chmod 600, root:root)
├── data/
│   ├── archive/
│   │   ├── master_90d.json            # Rolling 90-day offender database
│   │   └── quarterly_csf_deny_ready.txt # Ready-to-review CIDR/IP block candidates
│   ├── cache/
│   │   ├── ipinfo_cache.json          # Local enrichment cache (MaxMind + RBL + AbuseIPDB)
│   │   └── ipinfo_cache.json.abuseipdb_quota # Daily API rate-limit tracker
│   └── json/
│       ├── csf_blocklists_report.json # Blocklist counters, 24h deltas & 30-day hourly history
│       ├── ports.json                 # Service port descriptions lookup
│       ├── syslog_history.json        # Historical syslog telemetry metrics
│       └── syslog_report.json         # Enriched attacker feed for dashboard
├── logs/                              # Execution & cron diagnostic logs
├── python/
│   └── ip_enrich.py                   # MaxMind, 5x RBL & AbuseIPDB enrichment worker
└── web/
    ├── assets/img/                    # Dashboard icons / country flags
    ├── dashboards/
    │   ├── csf_blocklists_report.html # Blocklist telemetry dashboard (Chart.js)
    │   └── syslog_telemetry_report.html # Syslog SIEM dashboard
    └── templates/                     # Reference Apache .htaccess / Digest Auth templates
```

## 2. Module 1: IPset Blocklist Telemetry (`csf_blocklists_report`)

Tracks packet drops across all active CSF `ipset` blocklists (`bl_*` and `bl_6_*`) directly from `iptables-save -c` / `ip6tables-save -c` counters without parsing firewall logs.

* **Script:** `bin/csf_blocklists_report.sh`
* **Dashboard:** `web/dashboards/csf_blocklists_report.html`
* **Output JSON:** `/opt/csf-toolkit/data/json/csf_blocklists_report.json`
* **Dependencies:** `jq`, `ipset`, `iptables` (`ip6tables` for IPv6)
* **Cron Schedule:** Every 5 minutes:
  ```cron
  */5 * * * * /opt/csf-toolkit/bin/csf_blocklists_report.sh > /dev/null 2>&1
  ```
* **Key Features:**
  * Dynamically discovers all active `bl_*` / `bl_6_*` sets and extracts source URLs directly from `/etc/csf/csf.blocklists`.
  * Detects CSF restarts and list reloads automatically, preserving true cumulative lifetime hit counts across counter resets.
  * Maintains a 720-hour (30-day) sliding hourly history window (`ARG_MAX`-safe via `printf | jq`) to compute 24h rolling deltas, attack velocity, momentum, and list health/efficiency scores.

## 3. Module 2: Threat Intelligence Enrichment Engine (`ip_enrich.py`)

High-speed, local-first IPv4 & IPv6 threat intelligence worker that enriches attacking IPs using local MaxMind GeoLite2 CSVs, 5 DNS RBL zones via local recursive BIND (`127.0.0.1`), CSF blocklist/deny bitmask checks, and AbuseIPDB APIv2 with strict daily quota enforcement.

* **Script:** `python/ip_enrich.py`
* **Cache & State Files:**
  * `/opt/csf-toolkit/data/cache/ipinfo_cache.json` (Enriched IP records with adaptive TTLs: 24h normal, 6h high-abuse/error)
  * `/opt/csf-toolkit/data/cache/ipinfo_cache.json.abuseipdb_quota` (Daily API rate-limit counter with safety buffer)
* **Dependencies & Local Data:**
  * Python packages: `python3-requests`, `python3-dnspython`
  * Local MaxMind GeoLite2 CSVs in `/var/lib/csf/Geo/` (`GeoLite2-ASN-Blocks-IPv4/IPv6.csv`, `GeoLite2-Country-Blocks-IPv4/IPv6.csv`, `GeoLite2-Country-Locations-en.csv`)
  * Local recursive DNS resolver on `127.0.0.1` (without public forwarders, ensuring valid Spamhaus DNSBL responses)
  * AbuseIPDB APIv2 key stored in `/opt/csf-toolkit/config/abuseipdb.key` (`chmod 600`, `root:root`)
* **Key Features:**
  * **Zero-API Local GeoIP/ASN:** Loads MaxMind CSV ranges into sorted `bisect` tables (`O(log n)` lookup) once per batch run.
  * **5 DNSBL Zones:** Queries `zen.spamhaus.org` (IPv4 + IPv6 nibble), `bl.spamcop.net`, `https://surriel.com`, `bl.blocklist.de`, and `dnsbl.dronebl.org`, filtering out `127.255.255.x` policy errors.
  * **Exact CIDR Bitmask Matching:** Evaluates membership against `/etc/csf/csf.deny` and `/var/lib/csf/csf.block.*` across IPv4 and IPv6 without substring false positives.
