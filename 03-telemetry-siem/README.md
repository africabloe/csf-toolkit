# CSF Telemetry & Lightweight SIEM Pipeline

Production-tested **IPset blocklist counter tracker**, **multi-source threat intelligence enrichment pipeline** (MaxMind GeoLite2, 5 DNS RBLs, AbuseIPDB), **90-day recidivism archive**, and **interactive HTML/JS dashboards** for **ConfigServer Security & Firewall (CSF/LFD)** on Ubuntu Server 22.04 and 24.04.

> **Reference Architecture Only (No Installer):** This module is shared strictly as working reference code and architectural documentation for experienced system administrators. It is **not** a plug-and-play package and does not include an automated installer.
>
> **Server-Specific Tuning Notice:** Thresholds, risk weights, port scores, cron intervals, and retention windows in these scripts are calibrated for a specific production server profile. You **must** review and adapt these values to match your own traffic volume, hardware resources, and security policy before deploying.

---

## Files in This Module

| Repository File | Target Path on Server | Purpose |
| :--- | :--- | :--- |
| **`bin/csf_blocklists_report.sh`** | `/opt/csf-toolkit/bin/csf_blocklists_report.sh` | IPset & Netfilter packet drop counter tracker (every 5m) |
| **`bin/syslog_telemetry_report.sh`** | `/opt/csf-toolkit/bin/syslog_telemetry_report.sh` | Multi-log parser & per-IP threat scoring engine (every 2h) |
| **`bin/archive_block_suggestions.sh`** | `/opt/csf-toolkit/bin/archive_block_suggestions.sh` | Rolling 90-day persistent attacker aggregator (hourly) |
| **`python/ip_enrich.py`** | `/opt/csf-toolkit/python/ip_enrich.py` | Local MaxMind GeoLite2, 5x DNS RBL & AbuseIPDB enrichment worker |
| **`data/json/ports.json`** | `/opt/csf-toolkit/data/json/ports.json` | TCP/UDP service port descriptions lookup table |
| **`web/dashboards/csf_blocklists_report.html`** | `/opt/csf-toolkit/web/dashboards/csf_blocklists_report.html` | Interactive IPset blocklist telemetry dashboard |
| **`web/dashboards/syslog_telemetry_report.html`** | `/opt/csf-toolkit/web/dashboards/syslog_telemetry_report.html` | Interactive multi-log SIEM & threat scoring dashboard |
| **`web/templates/htaccess.example`** | `/home/USER/public_html/your-protected-folder/.htaccess` | Apache HTTP Digest Auth, symlink & security headers template |
| **`config/logrotate-csf-toolkit.example`** | `/etc/logrotate.d/csf-toolkit-archive` | Weekly log rotation policy for `/var/log/csf-toolkit-archive.log` |

---

## Ubuntu / Virtualmin Log Paths (`csf.conf`)

Ensure your `/etc/csf/csf.conf` defines the standard Ubuntu service logs, your vhost error logs (`CUSTOM1_LOG`–`CUSTOM9_LOG`), and a valid MaxMind license key so LFD and the telemetry scripts read from identical sources:

```ini
IPTABLES_LOG = "/var/log/kern.log"
SMTPAUTH_LOG = "/var/log/auth.log"
POP3D_LOG = "/var/log/mail.log"
IMAPD_LOG = "/var/log/mail.log"
BIND_LOG = "/var/log/named/bind.log"

# Register your Apache / Virtualmin vhost error logs for real-time LFD monitoring
CUSTOM1_LOG = "/var/log/virtualmin/your_website_1.com_error_log"
CUSTOM2_LOG = "/var/log/virtualmin/your_website_2.com_error_log"

# Required for automatic MaxMind GeoLite2 CSV downloads into /var/lib/csf/Geo/
MM_LICENSE_KEY = "YOUR_MAXMIND_LICENSE_KEY"
```

---

## 1. Architecture & Directory Layout (`/opt/csf-toolkit`)

The pipeline runs centrally from `/opt/csf-toolkit` under `root` ownership, writes state and telemetry to atomic JSON files, and exposes only the static dashboards and JSON feeds via symlinks to a web-accessible directory protected by HTTP Digest Authentication.

<pre>
/opt/csf-toolkit/                                         <strong>[755, root:root]</strong>
├── bin/                                                  <strong>[755, root:root]</strong>
│   ├── csf_blocklists_report.sh                          <strong>[750, root:root]</strong>  # IPset &amp; Netfilter packet counter telemetry (every 5m)
│   ├── syslog_telemetry_report.sh                        <strong>[750, root:root]</strong>  # Multi-log parser &amp; per-IP threat scoring engine (every 2h)
│   └── archive_block_suggestions.sh                      <strong>[750, root:root]</strong>  # 90-day persistent attacker aggregator (hourly)
├── config/                                               <strong>[755, root:root]</strong>
│   ├── abuseipdb.key                                     <strong>[600, root:root]</strong>  # [Runtime] AbuseIPDB APIv2 key
│   └── logrotate-csf-toolkit.example                     <strong>[644, root:root]</strong>  # Reference logrotate policy for /var/log/csf-toolkit-archive.log
├── data/                                                 <strong>[755, root:root]</strong>
│   ├── archive/                                          <strong>[755, root:root]</strong>
│   │   ├── master_90d.json                               <strong>[600, root:root]</strong>  # [Runtime] Rolling 90-day offender database
│   │   └── quarterly_csf_deny_ready.txt                  <strong>[600, root:root]</strong>  # [Runtime] Ready-to-review CIDR/IP block candidates
│   ├── cache/                                            <strong>[755, root:root]</strong>
│   │   ├── ipinfo_cache.json                             <strong>[600, root:root]</strong>  # [Runtime] Local enrichment cache (MaxMind + RBL + AbuseIPDB)
│   │   └── ipinfo_cache.json.abuseipdb_quota             <strong>[600, root:root]</strong>  # [Runtime] Daily API rate-limit tracker
│   └── json/                                             <strong>[755, root:root]</strong>
│       ├── csf_blocklists_report.json                    <strong>[644, root:root]</strong>  # [Runtime] Blocklist counters, 24h deltas &amp; 30-day history
│       ├── ports.json                                    <strong>[644, root:root]</strong>  # TCP/UDP port descriptions lookup table
│       ├── syslog_history.json                           <strong>[644, root:root]</strong>  # [Runtime] 7-day (84-point) historical telemetry metrics
│       └── syslog_report.json                            <strong>[644, root:root]</strong>  # [Runtime] Enriched attacker feed for SIEM dashboard
├── python/                                               <strong>[755, root:root]</strong>
│   └── ip_enrich.py                                      <strong>[750, root:root]</strong>  # MaxMind, 5x RBL &amp; AbuseIPDB enrichment worker
└── web/                                                  <strong>[755, root:root]</strong>
    ├── dashboards/                                       <strong>[755, root:root]</strong>
    │   ├── csf_blocklists_report.html                    <strong>[644, root:root]</strong>  # Blocklist telemetry dashboard (Chart.js)
    │   └── syslog_telemetry_report.html                  <strong>[644, root:root]</strong>  # Syslog SIEM dashboard (Bootstrap 5 + Chart.js)
    └── templates/                                        <strong>[755, root:root]</strong>
        └── htaccess.example                              <strong>[644, root:root]</strong>  # Reference Apache HTTP Digest Auth &amp; security headers
</pre>

---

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

---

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
  * **5 DNSBL Zones:** Queries `zen.spamhaus.org` (IPv4 + IPv6 nibble), `bl.spamcop.net`, `psbl.surriel.com`, `bl.blocklist.de`, and `dnsbl.dronebl.org`, filtering out `127.255.255.x` policy errors.
  * **Exact CIDR Bitmask Matching:** Evaluates membership against `/etc/csf/csf.deny` and `/var/lib/csf/csf.block.*` across IPv4 and IPv6 without substring false positives.

---

## 4. Module 3: Multi-Log Telemetry & Threat Engine (`syslog_telemetry_report`)

Parses daily firewall and service logs in a single pass, enriches offending IPs via `ip_enrich.py`, computes per-IP risk scores (`0–100`), and feeds the interactive SIEM dashboard.

* **Script:** `bin/syslog_telemetry_report.sh`
* **Dashboard & Lookup:** `web/dashboards/syslog_telemetry_report.html` and `data/json/ports.json`
* **Outputs:** `/opt/csf-toolkit/data/json/syslog_report.json` and `/opt/csf-toolkit/data/json/syslog_history.json` (7-day / 84-point timeline)
* **Cron Schedule:** Every 2 hours:
  ```cron
  0 */2 * * * /opt/csf-toolkit/bin/syslog_telemetry_report.sh
  ```
* **Log Sources & Tuning:**
  * Reads `/var/log/kern.log*`, `/var/log/auth.log`, `/var/log/mail.log`, `/var/log/named/bind.log`, `/var/log/lfd.log`, and vhost error logs.
  * Define your Apache/Virtualmin error log paths in `APACHE_LOGS` **and** register those exact paths in `/etc/csf/csf.conf` (`CUSTOM1_LOG`–`CUSTOM9_LOG`) so LFD monitors them in real time.
  * Set your own server IPv4/IPv6 addresses in `EXCLUDE_IPS` (escape dots in IPv4 with `\.` and separate entries with `|`).
* **LFD & Custom Regex Integration (`01-custom-regex`):** Parses `/var/log/lfd.log` triggers for both custom rule tags (`honeypot_probe`, `apache_bad_bot`, `port_probe`, `masscan_detect`, `zmap_detect`, `hidden_ssh_probe`, `mysaslmatch`, etc.) from [`01-custom-regex`](../01-custom-regex/) and built-in CSF triggers (`PS_LIMIT`, `LF_SSHD`, `CT_LIMIT`, etc.), highlighting them directly in the dashboard and per-IP risk scoring.
* **Interactive Dashboard Controls:** Click any table column header (`<th>`) for client-side alphanumeric and natural numeric sorting (ascending/descending), adjust live risk thresholds dynamically, and generate ready-to-paste `csf -d` / `csf.deny` rules.
* **Alert Threshold Tuning (`spikes` & `bruteforce`):** Because active LFD/regex rules ban repeat offenders within 1–5 hits (suppressing further `kern.log` entries via `chain_DENY`), the dashboard alert thresholds in `syslog_telemetry_report.sh` are calibrated at `>= 50` daily hits per port for **Port Spikes** and `>= 10` daily hits per IP for **Brute-Force Attempts**—adjust these values in `# SPIKES` and `# BRUTE FORCE` for higher-volume servers.

---

## 5. Module 4: 90-Day Recidivism Archive (`archive_block_suggestions`)

Aggregates repeat offenders over a rolling 90-day window and produces ready-to-paste `/etc/csf/csf.deny` entries (`| do not delete`) for persistent attackers and `/24` subnets with 3 or more offending IPs.

* **Script:** `bin/archive_block_suggestions.sh`
* **Outputs & State:**
  * `/opt/csf-toolkit/data/archive/master_90d.json` (Self-pruning 90-day offender database, `chmod 600`)
  * `/opt/csf-toolkit/data/archive/quarterly_csf_deny_ready.txt` (Ready-to-review CIDR/IP block candidates, `chmod 600`)
  * `/opt/csf-toolkit/data/archive/.last_quarterly_mail` (Hidden timestamp state file used for the 90-day email alert and the dashboard's window start date / countdown)
* **Cron Schedule:** Hourly:
  ```cron
  5 * * * * /opt/csf-toolkit/bin/archive_block_suggestions.sh >> /var/log/csf-toolkit-archive.log 2>&1
  ```
* **Log Rotation & Notifications:** Copy `config/logrotate-csf-toolkit.example` to `/etc/logrotate.d/csf-toolkit-archive` for weekly rotation (8 compressed archives) and update `ADMIN_EMAIL` inside `bin/archive_block_suggestions.sh`.

---

## 6. Web Exposure & Security (Symlinks + HTTP Digest Auth)

Instead of serving directly from `/opt/csf-toolkit`, expose only the 2 HTML dashboards and 4 JSON feeds via symlinks inside a restricted web folder (e.g., `/home/USER/public_html/your-protected-folder/`):

```bash
ln -s /opt/csf-toolkit/web/dashboards/csf_blocklists_report.html /home/USER/public_html/your-protected-folder/
ln -s /opt/csf-toolkit/web/dashboards/syslog_telemetry_report.html /home/USER/public_html/your-protected-folder/
ln -s /opt/csf-toolkit/data/json/csf_blocklists_report.json /home/USER/public_html/your-protected-folder/
ln -s /opt/csf-toolkit/data/json/syslog_report.json /home/USER/public_html/your-protected-folder/
ln -s /opt/csf-toolkit/data/json/syslog_history.json /home/USER/public_html/your-protected-folder/
ln -s /opt/csf-toolkit/data/json/ports.json /home/USER/public_html/your-protected-folder/
```

* **Apache Requirements:**
  * Enable `mod_auth_digest` (`a2enmod auth_digest && systemctl reload apache2`).
  * Ensure the VirtualHost `<Directory>` block permits `+FollowSymLinks` (otherwise `SymLinksIfOwnerMatch` will block `root`-owned symlinks inside a `USER`-owned directory with `403 Forbidden`).
  * Copy `web/templates/htaccess.example` to `.htaccess` inside your protected web folder, update `AuthDigestDomain` and `AuthUserFile`, and generate credentials with `htdigest`.

---

## 7. Runtime Logs & Optional State Files (`/var/log`)

* `/var/log/csf-toolkit-archive.log` — Hourly execution log automatically created by `archive_block_suggestions.sh` (rotated weekly via `logrotate`).
* `/var/log/csf_counters_start` *(Optional — Recommended)* — Persistent start timestamp read by `csf_blocklists_report.sh` (any `date -d`-compatible string, such as ISO-8601). Because cumulative lifetime hit counts persist across reboots inside `csf_blocklists_report.json`, omitting this file causes the elapsed duration to fall back to `uptime -s` after a server reboot—inflating the dashboard's **Average per Day** and **Projected This Month** calculations. Initialize it once manually when deploying:
  ```bash
  date -Iseconds > /var/log/csf_counters_start
  ```

---

## 8. Prerequisites & Resource Footprint

* **System & Python Packages (Ubuntu 22.04 / 24.04):**
  ```bash
  apt install -y jq ipset iptables python3-requests python3-dnspython mailutils
  ```
* **External Accounts (Free Tiers Supported):**
  * **MaxMind GeoLite2:** Required by CSF/LFD (`MM_LICENSE_KEY` in `/etc/csf/csf.conf`) so `/var/lib/csf/Geo/` contains up-to-date ASN and Country CSVs.
  * **AbuseIPDB APIv2:** Free account (1,000 checks/day) stored in `/opt/csf-toolkit/config/abuseipdb.key` (`chmod 600`, `root:root`).
* **Lightweight Footprint:**
  * **Zero Daemon Overhead:** Runs exclusively via scheduled cron jobs (`*/5 * * * *`, `0 */2 * * *`, `5 * * * *`) with `flock`/PID lockfiles preventing overlap.
  * **Single-Pass Parsing & Local Caching:** Logs are read once per run into `/tmp` (`mktemp -d`), MaxMind CSVs are loaded into memory once per batch (`O(log n)` lookup), and enriched IPs are cached locally for 6–24 hours to minimize DNS/API traffic.

---

## 9. Dashboard Screenshots

### IPset Blocklists Telemetry (`csf_blocklists_report.html`)

<details>
<summary><strong>Click to expand Blocklist Dashboard screenshots (7 views)</strong></summary>

#### Overview & KPIs
<img src="screenshots/CSF-Firewall-Report-Overview.png" alt="Blocklists Overview">

#### Per-List Packet Drops & 24h Deltas
<img src="screenshots/CSF-Firewall-Report-Overview-2.png" alt="Blocklists Breakdown">

#### Multi-Day History Chart (7 / 15 / 30 Days)
<img src="screenshots/CSF-Firewall-Report-History-Chart.png" alt="Blocklists History Chart">

#### Share Distribution Pie
<img src="screenshots/CSF-Firewall-Report-Distribution-Pie.png" alt="Blocklists Distribution Pie">

#### Hourly Attack Volume
<img src="screenshots/CSF-Firewall-Report-Hourly.png" alt="Blocklists Hourly">

#### Daily Summary, Velocity, Efficiency & Health Score
<img src="screenshots/CSF-Firewall-Report-Daily-Summary.png" alt="Blocklists Daily Summary">

#### Monthly Daily & Cumulative Hits
<img src="screenshots/CSF-Firewall-Report-Monthly.png" alt="Blocklists Monthly">

</details>

---

### Syslog SIEM & Threat Intelligence (`syslog_telemetry_report.html`)

<details>
<summary><strong>Click to expand Syslog SIEM Dashboard screenshots (5 views)</strong></summary>

#### Overview, Risk Thresholds, 90-Day Archive & Custom Regex Triggers
<img src="screenshots/Syslog-Firewall-Report-Top-Overview.png" alt="Syslog Overview">

#### Top Targeted Ports & Activity Timeline
<img src="screenshots/Syslog-Firewall-Report-Port-Activity.png" alt="Syslog Top Ports">

#### Unified Top Offenders Table (MaxMind, RBL, AbuseIPDB & Risk Score)
<img src="screenshots/Syslog-Firewall-Report-Top-IPs-(Unified).png" alt="Syslog Top IPs">

#### External Lookup Toolbar & `/24` Block Suggestions
<img src="screenshots/Syslog-Firewall-Report-Block-Suggestions.png" alt="Syslog Block Suggestions">

#### 7-Day Trends, Country/ASN Distribution & CSF Rule Generator
<img src="screenshots/Syslog-Firewall-Report-Trends-Firewall-Rule-CSF-Generator.png" alt="Syslog Trends and Rules">

</details>

