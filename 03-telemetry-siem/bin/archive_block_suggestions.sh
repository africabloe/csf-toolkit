#!/bin/bash
###############################################################################
# archive_block_suggestions.sh v3 (Single-File Rolling 90d Edition)
# CSF Toolkit - Copyright (C) 2024-2027 africabloe
# Licensed under GNU AGPLv3 (https://github.com/africabloe/csf-toolkit)
#
# OPERATION:
# 1. Reads syslog_report.json directly (without filling the disk with dozens
#    of daily JSON files) and updates master_90d.json.
# 2. Automatically prunes any occurrences older than 90 days.
# 3. Aggregates subnets with >= 3 offending IPs into /24 CIDR blocks and generates
#    a ready-to-use file for permanent blocking in /etc/csf/csf.deny (| do not delete).
# 4. Automatically emails the administrator every 90 days with the ready
#    suggestions from quarterly_csf_deny_ready.txt.
#
# FILES INVOLVED:
# - [Input]  /opt/csf-toolkit/data/json/syslog_report.json
# - [Input]  /opt/csf-toolkit/data/cache/ipinfo_cache.json
# - [Input]  /etc/csf/csf.deny
# - [Output] /opt/csf-toolkit/data/archive/master_90d.json
# - [Output] /opt/csf-toolkit/data/archive/quarterly_csf_deny_ready.txt
# - [State]  /opt/csf-toolkit/data/archive/.last_quarterly_mail
#            (Hidden timestamp file used to calculate the 90-day email interval).
#
# AUTOMATION & LOGS:
# - Cron:      5 * * * * /opt/csf-toolkit/bin/archive_block_suggestions.sh >> /var/log/csf-toolkit-archive.log 2>&1
# - Logrotate: /etc/logrotate.d/csf-toolkit-archive (weekly, rotate 8, compress)
###############################################################################

set -euo pipefail

SRC="/opt/csf-toolkit/data/json/syslog_report.json"
CACHE="/opt/csf-toolkit/data/cache/ipinfo_cache.json"
CSF_DENY="/etc/csf/csf.deny"
ARCHDIR="/opt/csf-toolkit/data/archive"

if [[ ! -f "$SRC" ]]; then
    echo "$(date '+%F %T') ERROR: $SRC not found"
    exit 1
fi

mkdir -p "$ARCHDIR"
DAY="$(date +%F)"
MASTER="$ARCHDIR/master_90d.json"
READY_TXT="$ARCHDIR/quarterly_csf_deny_ready.txt"

python3 - "$SRC" "$MASTER" "$READY_TXT" "$CACHE" "$CSF_DENY" "$DAY" <<'PYEOF'
import json, sys, os, ipaddress, re
from datetime import datetime, timedelta
from collections import defaultdict

src, master_path, ready_path, cache_path, deny_path, today_str = sys.argv[1:7]
cutoff_date = (datetime.strptime(today_str, "%Y-%m-%d") - timedelta(days=90)).strftime("%Y-%m-%d")

COUNTRY_NAMES = {
    "AD": "Andorra", "AE": "United Arab Emirates", "AF": "Afghanistan", "AG": "Antigua and Barbuda",
    "AL": "Albania", "AM": "Armenia", "AO": "Angola", "AR": "Argentina", "AT": "Austria",
    "AU": "Australia", "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina", "BB": "Barbados",
    "BD": "Bangladesh", "BE": "Belgium", "BF": "Burkina Faso", "BG": "Bulgaria", "BH": "Bahrain",
    "BI": "Burundi", "BJ": "Benin", "BN": "Brunei", "BO": "Bolivia", "BR": "Brazil",
    "BS": "Bahamas", "BT": "Bhutan", "BW": "Botswana", "BY": "Belarus", "BZ": "Belize",
    "CA": "Canada", "CD": "DR Congo", "CF": "Central African Republic", "CG": "Congo",
    "CH": "Switzerland", "CI": "Ivory Coast", "CL": "Chile", "CM": "Cameroon", "CN": "China",
    "CO": "Colombia", "CR": "Costa Rica", "CU": "Cuba", "CV": "Cape Verde", "CY": "Cyprus",
    "CZ": "Czechia", "DE": "Germany", "DJ": "Djibouti", "DK": "Denmark", "DM": "Dominica",
    "DO": "Dominican Republic", "DZ": "Algeria", "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt",
    "ER": "Eritrea", "ES": "Spain", "ET": "Ethiopia", "FI": "Finland", "FJ": "Fiji",
    "FR": "France", "GA": "Gabon", "GB": "United Kingdom", "GD": "Grenada", "GE": "Georgia",
    "GH": "Ghana", "GM": "Gambia", "GN": "Guinea", "GQ": "Equatorial Guinea", "GR": "Greece",
    "GT": "Guatemala", "GW": "Guinea-Bissau", "GY": "Guyana", "HK": "Hong Kong", "HN": "Honduras",
    "HR": "Croatia", "HT": "Haiti", "HU": "Hungary", "ID": "Indonesia", "IE": "Ireland",
    "IL": "Israel", "IN": "India", "IQ": "Iraq", "IR": "Iran", "IS": "Iceland", "IT": "Italy",
    "JM": "Jamaica", "JO": "Jordan", "JP": "Japan", "KE": "Kenya", "KG": "Kyrgyzstan",
    "KH": "Cambodia", "KR": "South Korea", "KW": "Kuwait", "KZ": "Kazakhstan", "LA": "Laos",
    "LB": "Lebanon", "LI": "Liechtenstein", "LK": "Sri Lanka", "LR": "Liberia", "LS": "Lesotho",
    "LT": "Lithuania", "LU": "Luxembourg", "LV": "Latvia", "LY": "Libya", "MA": "Morocco",
    "MC": "Monaco", "MD": "Moldova", "ME": "Montenegro", "MG": "Madagascar", "MK": "North Macedonia",
    "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao", "MR": "Mauritania",
    "MT": "Malta", "MU": "Mauritius", "MV": "Maldives", "MW": "Malawi", "MX": "Mexico",
    "MY": "Malaysia", "MZ": "Mozambique", "NA": "Namibia", "NE": "Niger", "NG": "Nigeria",
    "NI": "Nicaragua", "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NZ": "New Zealand",
    "OM": "Oman", "PA": "Panama", "PE": "Peru", "PG": "Papua New Guinea", "PH": "Philippines",
    "PK": "Pakistan", "PL": "Poland", "PR": "Puerto Rico", "PS": "Palestine", "PT": "Portugal",
    "PY": "Paraguay", "QA": "Qatar", "RO": "Romania", "RS": "Serbia", "RU": "Russia",
    "RW": "Rwanda", "SA": "Saudi Arabia", "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden",
    "SG": "Singapore", "SI": "Slovenia", "SK": "Slovakia", "SL": "Sierra Leone", "SM": "San Marino",
    "SN": "Senegal", "SO": "Somalia", "SR": "Suriname", "SV": "El Salvador", "SY": "Syria",
    "TH": "Thailand", "TJ": "Tajikistan", "TM": "Turkmenistan", "TN": "Tunisia", "TR": "Turkey",
    "TT": "Trinidad and Tobago", "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine", "UG": "Uganda",
    "US": "United States", "UY": "Uruguay", "UZ": "Uzbekistan", "VE": "Venezuela", "VN": "Vietnam",
    "YE": "Yemen", "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe"
}

def fmt_asn(raw_val) -> str:
    val = str(raw_val or "").strip().upper()
    if not val or val == "UNKNOWN":
        return "UNKNOWN"
    return val if val.startswith("AS") else f"AS{val}"

def fmt_country(code: str) -> str:
    c = str(code or "").strip().upper()
    if not c or c == "UNKNOWN":
        return "UNKNOWN"
    full = COUNTRY_NAMES.get(c)
    return f"{c} {full}" if full else c

# 1. Load current suggestions from syslog_report.json
with open(src, encoding='utf-8') as f:
    new_items = json.load(f).get('block_suggestions', [])

# 2. Load cache for enrichment
cache = {}
if os.path.exists(cache_path):
    try:
        with open(cache_path, encoding='utf-8') as f:
            cache = json.load(f)
    except Exception:
        cache = {}

# 3. Load existing master_90d.json (+ backfill ASN from cache if missing)
master = {}
if os.path.exists(master_path):
    try:
        with open(master_path, encoding='utf-8') as f:
            for rec in json.load(f):
                ip = rec.get("ip")
                if ip:
                    days = set(rec.get("days") or [rec.get("first_seen", today_str), rec.get("last_seen", today_str)])
                    rec["days"] = days
                    current_asn = fmt_asn(rec.get("asn"))
                    if current_asn == "UNKNOWN" and ip in cache:
                        current_asn = fmt_asn(cache[ip].get("asn"))
                    rec["asn"] = current_asn
                    master[ip] = rec
    except Exception:
        master = {}

# 4. Update master with the new hits of the current hour
added = 0
for it in new_items:
    ip = it.get("sample_ip")
    if not ip:
        continue
    rng = it.get("range", "")
    risk = int(it.get("max_risk", 0))
    cinfo = cache.get(ip, {})
    asn_val = fmt_asn(cinfo.get("asn"))

    if ip not in master:
        master[ip] = {
            "ip": ip,
            "latest_range": rng,
            "peak_risk": risk,
            "days": {today_str},
            "asn": asn_val,
            "asn_org": cinfo.get("asn_org", "UNKNOWN"),
            "country": cinfo.get("asn_country", "UNKNOWN"),
            "abuse_score": int(cinfo.get("abuse_score", 0)),
            "rbl_count": int(cinfo.get("rbl_count", 0))
        }
        added += 1
    else:
        rec = master[ip]
        rec["days"].add(today_str)
        if rng:
            rec["latest_range"] = rng
        if risk > rec.get("peak_risk", 0):
            rec["peak_risk"] = risk
        if asn_val != "UNKNOWN":
            rec["asn"] = asn_val
        if ip in cache:
            rec["asn_org"] = cinfo.get("asn_org", rec.get("asn_org", "UNKNOWN"))
            rec["country"] = cinfo.get("asn_country", rec.get("country", "UNKNOWN"))
            rec["abuse_score"] = max(rec.get("abuse_score", 0), int(cinfo.get("abuse_score", 0)))
            rec["rbl_count"] = max(rec.get("rbl_count", 0), int(cinfo.get("rbl_count", 0)))

# 5. Automatic 90-day pruning (Self-Pruning) & prepare for saving
master_list = []
for ip, rec in master.items():
    valid_days = sorted(d for d in rec["days"] if d >= cutoff_date)
    if not valid_days:
        continue
    master_list.append({
        "ip": ip,
        "latest_range": rec.get("latest_range", ""),
        "peak_risk": int(rec.get("peak_risk", 0)),
        "days_seen": len(valid_days),
        "first_seen": valid_days[0],
        "last_seen": valid_days[-1],
        "days": valid_days,
        "asn": fmt_asn(rec.get("asn")),
        "asn_org": rec.get("asn_org", "UNKNOWN"),
        "country": rec.get("country", "UNKNOWN"),
        "abuse_score": int(rec.get("abuse_score", 0)),
        "rbl_count": int(rec.get("rbl_count", 0))
    })

master_list.sort(key=lambda x: (-x["days_seen"], -x["peak_risk"], -x["abuse_score"]))

tmp_m = master_path + '.tmp'
with open(tmp_m, 'w', encoding='utf-8') as f:
    json.dump(master_list, f, indent=2, ensure_ascii=False)
os.replace(tmp_m, master_path)

# 6. Check already blocked entries in /etc/csf/csf.deny
perm_nets = []
if os.path.exists(deny_path):
    with open(deny_path, encoding='utf-8', errors='replace') as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            rule = raw.split("#", 1)[0].strip()
            if not rule:
                continue
            token = rule.split()[0]
            m = re.search(r'(?:^|\|s=)([0-9a-fA-F:.]+(?:/[0-9]{1,3})?)', token)
            if m:
                try:
                    perm_nets.append(ipaddress.ip_network(m.group(1), strict=False))
                except ValueError:
                    pass

def is_already_in_deny(target_cidr: str) -> bool:
    try:
        tnet = ipaddress.ip_network(target_cidr, strict=False)
    except ValueError:
        return False
    for pnet in perm_nets:
        if pnet.version == tnet.version and (tnet.subnet_of(pnet) or tnet == pnet):
            return True
    return False

# 7. Generate ready-to-use list for csf.deny (| do not delete)
CDN_RE = re.compile(r'Cloudflare|Fastly', re.I)
candidates = []
for rec in master_list:
    ip = rec["ip"]
    if is_already_in_deny(ip):
        continue
    org = rec["asn_org"] or ""
    if CDN_RE.search(org) and "Linode" not in org:
        continue
    if (rec["days_seen"] >= 2 and rec["peak_risk"] >= 70) or (rec["peak_risk"] >= 85 and rec["abuse_score"] >= 80):
        candidates.append(rec)

by_24 = defaultdict(list)
singles = []
for rec in candidates:
    try:
        addr = ipaddress.ip_address(rec["ip"])
        if addr.version == 4:
            net24 = str(ipaddress.ip_network(f"{rec['ip']}/24", strict=False))
            by_24[net24].append(rec)
        else:
            singles.append(rec)
    except ValueError:
        pass

deny_lines = [
    "# ============================================================================",
    f"# CSF Toolkit — Quarterly Persistent Threats ({cutoff_date} .. {today_str})",
    f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
    "# Ready to paste into /etc/csf/csf.deny (bypasses DENY_IP_LIMIT)",
    "# ============================================================================\n"
]

for net24, recs in sorted(by_24.items(), key=lambda x: -len(x[1])):
    if len(recs) >= 3 and not is_already_in_deny(net24):
        max_r = max(r["peak_risk"] for r in recs)
        max_d = max(r["days_seen"] for r in recs)
        asn = fmt_asn(recs[0].get("asn"))
        org = recs[0]["asn_org"]
        cty = fmt_country(recs[0]["country"])
        deny_lines.append(
            f"{net24} # [90d-Subnet] IPs:{len(recs)} PeakRisk:{max_r} MaxDays:{max_d} | {asn} {org} | {cty} | do not delete"
        )
    else:
        singles.extend(recs)

singles.sort(key=lambda x: (-x["days_seen"], -x["peak_risk"], -x["abuse_score"]))
for r in singles:
    try:
        ip_obj = ipaddress.ip_address(r["ip"])
        if ip_obj.version == 4:
            cidr_ip = f"{r['ip']}/32"
        else:
            cidr_ip = str(ipaddress.ip_network(f"{r['ip']}/64", strict=False))
    except ValueError:
        cidr_ip = r["ip"]
    asn = fmt_asn(r.get("asn"))
    org = r["asn_org"]
    cty = fmt_country(r["country"])
    deny_lines.append(
        f"{cidr_ip} # [90d] Risk:{r['peak_risk']} Days:{r['days_seen']} Abuse:{r['abuse_score']}% ({r['first_seen']}..{r['last_seen']}) | {asn} {org} | {cty} | do not delete"
    )

tmp_r = ready_path + '.tmp'
with open(tmp_r, 'w', encoding='utf-8') as f:
    f.write("\n".join(deny_lines) + "\n")
os.replace(tmp_r, ready_path)

print(f"Master 90d: {len(master_list)} IPs (+{added} new) | Ready for csf.deny: {max(0, len(deny_lines)-5)} suggestions -> {ready_path}")
PYEOF

chmod 600 "$MASTER" "$READY_TXT"

# --- 90-Day Quarterly Email Notification ---
STAMP_FILE="$ARCHDIR/.last_quarterly_mail"
ADMIN_EMAIL="admin@example.com" # Change this to your personal email (e.g. admin@yourdomain.com)

if [[ ! -f "$STAMP_FILE" ]]; then
    date +%s > "$STAMP_FILE"
else
    LAST_SENT=$(cat "$STAMP_FILE")
    NOW_TS=$(date +%s)
    DAYS_PASSED=$(( (NOW_TS - LAST_SENT) / 86400 ))

    if [[ "$DAYS_PASSED" -ge 90 ]]; then
        # Check if there are any suggestions (beyond the 5 header lines)
        SUGGEST_COUNT=$(grep -vcE '^(#|$)' "$READY_TXT" || true)
        if [[ "$SUGGEST_COUNT" -gt 0 ]]; then
            mail -s "[CSF Toolkit] 90-Day Threat Report: $SUGGEST_COUNT ready suggestions for csf.deny" "$ADMIN_EMAIL" < "$READY_TXT"
            echo "$(date '+%F %T') INFO: Quarterly email sent to $ADMIN_EMAIL ($SUGGEST_COUNT suggestions)"
        fi
        date +%s > "$STAMP_FILE"
    fi
fi
