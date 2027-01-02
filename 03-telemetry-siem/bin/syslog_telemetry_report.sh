#!/bin/bash
###############################################################################
# syslog_telemetry_report.sh v3.2 — Multi-Log Telemetry & Per-IP Threat Engine
# CSF Toolkit - Copyright (C) 2024-2027 africabloe
# Licensed under GNU AGPLv3 (https://github.com/africabloe/csf-toolkit)
#
# OPERATION:
# 1. Parses daily events across kern.log, auth.log, mail.log, bind.log,
#    lfd.log, and Apache/Virtualmin error logs in a single pass.
# 2. Enriches top offending IPv4/IPv6 addresses via ip_enrich.py (MaxMind
#    GeoLite2, 5x DNS RBLs, AbuseIPDB, and exact csf.deny CIDR matching).
# 3. Computes per-IP risk scores (0-100), threat classifications, /24 or /32
#    block suggestions, and maintains a 7-day (84-point) historical timeline.
#
# FILES INVOLVED:
# - [Input]  /var/log/kern.log*, /var/log/auth.log, /var/log/mail.log
# - [Input]  /var/log/named/bind.log, /var/log/lfd.log
# - [Input]  /var/log/virtualmin/*_error_log (adjust paths for your setup)
# - [Worker] /opt/csf-toolkit/python/ip_enrich.py
# - [Cache]  /opt/csf-toolkit/data/cache/ipinfo_cache.json
# - [Output] /opt/csf-toolkit/data/json/syslog_report.json
# - [Output] /opt/csf-toolkit/data/json/syslog_history.json
#
# AUTOMATION:
# - Cron: 0 */2 * * * /opt/csf-toolkit/bin/syslog_telemetry_report.sh
#
# NOTES:
# - Update EXCLUDE_IPS below with your own server IPv4/IPv6 addresses.
# - Risk weights, severity thresholds, and port scores are calibrated for a
#   specific production server; review and tune them for your environment.
###############################################################################

# ============================================================
# CONFIG
# ============================================================
OUTPUT="${OUTPUT:-/opt/csf-toolkit/data/json/syslog_report.json}"
HISTORY="${HISTORY:-/opt/csf-toolkit/data/json/syslog_history.json}"
CACHE="${CACHE:-/opt/csf-toolkit/data/cache/ipinfo_cache.json}"
LOCKFILE="${LOCKFILE:-/tmp/syslog_telemetry.lock}"
ENRICH="${ENRICH:-/opt/csf-toolkit/python/ip_enrich.py}"
MASTER_90D="${MASTER_90D:-/opt/csf-toolkit/data/archive/master_90d.json}"
READY_DENY="${READY_DENY:-/opt/csf-toolkit/data/archive/quarterly_csf_deny_ready.txt}"
KERN_GLOB="${KERN_GLOB:-/var/log/kern.log*}"
STAMP_FILE="${STAMP_FILE:-/opt/csf-toolkit/data/archive/.last_quarterly_mail}"

# Reference date. The 00:00 run captures the ENTIRE previous day so that
# 22:00-24:00 events are never missed and history does not reset at midnight.
# (Use REPORT_DATE="YYYY-MM-DD" ./syslog_telemetry_report.sh for manual testing)
if [ -n "$REPORT_DATE" ]; then
    REF_DATE="$REPORT_DATE"
elif [ "$(date +%H)" = "00" ] && [ "$((10#$(date +%M)))" -lt 30 ]; then
    REF_DATE="yesterday"
else
    REF_DATE="now"
fi

TODAY=$(LC_ALL=C date -d "$REF_DATE" '+%b %e')            # Jun  3  (syslog format)
TODAY_ISO=$(LC_ALL=C date -d "$REF_DATE" '+%Y-%m-%d')     # 2026-06-03
TODAY_BIND=$(LC_ALL=C date -d "$REF_DATE" '+%d-%b-%Y')    # 03-Jun-2026  (BIND format)
TODAY_APACHE=$(LC_ALL=C date -d "$REF_DATE" '+%b %d')     # Jun 03  (Apache format — no double space)
TODAY_APACHE_ALT=$(LC_ALL=C date -d "$REF_DATE" '+%b %-d') # Jun 3  (single digit fallback)
NOW=$(date +"%Y-%m-%d %H:%M")

# Server IPs — replace with your own public IPv4/IPv6 addresses to exclude from analysis
# IMPORTANT: Escape dots in IPv4 (\.), separate entries with '|', and avoid trailing pipes or spaces.
EXCLUDE_IPS="11\.11\.111\.111|22\.22\.222\.222|xxxx:xxxx:xxxx:xxxx:0000:0000:0000:0001"
# Anchored regex (exact IP match, including compressed/exploded IPv6) built from EXCLUDE_IPS
EXCLUDE_RE=$(python3 "$ENRICH" --exclude-regex "$EXCLUDE_IPS" 2>/dev/null)
[ -z "$EXCLUDE_RE" ] && EXCLUDE_RE="^(${EXCLUDE_IPS})\$"

# Log files
AUTH_LOG="${AUTH_LOG:-/var/log/auth.log}"
MAIL_LOG="${MAIL_LOG:-/var/log/mail.log}"
BIND_LOG="${BIND_LOG:-/var/log/named/bind.log}"
LFD_LOG="${LFD_LOG:-/var/log/lfd.log}"
# Apache / Virtualmin vhost error logs (adjust paths to match your setup).
# NOTE: Ensure these exact log paths are also configured in /etc/csf/csf.conf
# (CUSTOM1_LOG .. CUSTOM9_LOG) so LFD monitors them in real time.
APACHE_LOGS=(
    "/var/log/virtualmin/your_website_1.com_error_log"
    "/var/log/virtualmin/your_website_2.com_error_log"
    "/var/log/virtualmin/your_website_3.com_error_log"
    "/var/log/virtualmin/your_website_4.com_error_log"
    "/var/log/virtualmin/your_website_5.com_error_log"
)

# csf.deny membership is evaluated by ip_enrich.py (/etc/csf/csf.deny) via exact IP/CIDR matching

[ ! -f "$CACHE" ] && echo "{}" > "$CACHE"

# ============================================================
# LOCKFILE — prevent concurrent executions
# ============================================================
if [ -f "$LOCKFILE" ]; then
    # Check if the process holding the lock is still active						 
    old_pid=$(cat "$LOCKFILE" 2>/dev/null)
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
        echo "[syslog_telemetry] Already running (PID $old_pid), exiting." >&2
        exit 0
    else
        # Stale lock — remove and continue
        rm -f "$LOCKFILE"
    fi
fi
echo $$ > "$LOCKFILE"
WORK=$(mktemp -d /tmp/syslog_telemetry.XXXXXX)
trap 'rm -rf "$WORK"; rm -f "$LOCKFILE"' EXIT INT TERM

# ============================================================
# LOG SOURCE FUNCTIONS
# Each helper returns matching log lines for the reference day		   
# ============================================================

# Daily logs are read ONCE into temp files ($WORK is cleaned up on EXIT)
: > "$WORK/kern.txt"; : > "$WORK/auth.txt"; : > "$WORK/mail.txt"; : > "$WORK/bind.txt"; : > "$WORK/apache.txt"; : > "$WORK/lfd.txt"
# shellcheck disable=SC2086
zgrep -h "$TODAY" $KERN_GLOB > "$WORK/kern.txt" 2>/dev/null
[ -f "$AUTH_LOG" ] && grep "$TODAY" "$AUTH_LOG" > "$WORK/auth.txt" 2>/dev/null
[ -f "$MAIL_LOG" ] && grep "$TODAY" "$MAIL_LOG" > "$WORK/mail.txt" 2>/dev/null
[ -f "$BIND_LOG" ] && grep "$TODAY_BIND" "$BIND_LOG" > "$WORK/bind.txt" 2>/dev/null
[ -f "$LFD_LOG" ]  && grep "$TODAY" "$LFD_LOG" > "$WORK/lfd.txt" 2>/dev/null
# Apache error logs — format: "[Wed Jun 03 HH:MM:SS.us 2026]" (matches both "Jun 03" and "Jun  3")
for logf in "${APACHE_LOGS[@]}"; do
    [ -f "$logf" ] && grep -h -e "$TODAY_APACHE" -e "$TODAY_APACHE_ALT" "$logf" >> "$WORK/apache.txt" 2>/dev/null
done

KERN_TODAY()   { cat "$WORK/kern.txt"; }     # kern.log — "Jun  3 HH:MM:SS"
AUTH_TODAY()   { cat "$WORK/auth.txt"; }     # auth.log
MAIL_TODAY()   { cat "$WORK/mail.txt"; }     # mail.log
BIND_TODAY()   { cat "$WORK/bind.txt"; }     # bind.log — "03-Jun-2026 HH:MM:SS.ms"
APACHE_TODAY() { cat "$WORK/apache.txt"; }   # Apache error logs across vhosts
LFD_TODAY()    { cat "$WORK/lfd.txt"; }      # lfd.log — "Jun  3 HH:MM:SS"

# ============================================================
# UTILITIES
# ============================================================
is_local_ip() {
    echo "$1" | grep -Eq '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.|169\.254\.)'
}

# Extract /24 prefix from an IPv4 address
get_range24() {
    local ip="$1"
    echo "$ip" | grep -oE '^([0-9]+\.[0-9]+\.[0-9]+)\.' | sed 's/\.$//'
}

# Local (private) IPv4 addresses are written directly to cache without invoking Python.
# All public IPs are enriched together in a SINGLE ip_enrich.py --batch call below.
ensure_local_entry() {
    local ip="$1"
    if ! jq -e --arg ip "$ip" '.[$ip]' "$CACHE" >/dev/null 2>&1; then
        local tmp
        tmp=$(mktemp)
        jq --arg ip "$ip" '
          .[$ip].org="Private Network" |
          .[$ip].asn="LOCAL" |
          .[$ip].asn_org="Private Network" |
          .[$ip].asn_country="LOCAL" |
          .[$ip].rbl_count=0
        ' "$CACHE" > "$tmp" && mv "$tmp" "$CACHE"
    fi
    return 0
}

# ============================================================
# BASIC COUNTS — kern.log
# ============================================================
tcp_in=$(KERN_TODAY    | grep -E "TCP_IN Blocked"  | wc -l)
tcp6_in=$(KERN_TODAY   | grep -E "TCP6IN Blocked"  | wc -l)
udp_in=$(KERN_TODAY    | grep -E "UDP_IN Blocked"  | wc -l)
udp6_in=$(KERN_TODAY   | grep -E "UDP6IN Blocked"  | wc -l)
wg_udp_out=$(KERN_TODAY | grep -E "UDP_IN Blocked|UDP6IN Blocked" | grep "DPT=51820" | wc -l)

# ============================================================
# MAIL COUNTS
# ============================================================
tls_errors=$(MAIL_TODAY | grep "TLS library problem" | wc -l)
smtp_auth_failures=$(MAIL_TODAY | grep -iE "SASL.*authentication failed" | wc -l)
smtp_rate_limit=$(MAIL_TODAY | grep "Connection rate limit exceeded" | wc -l)
smtp_attempts=$(MAIL_TODAY | grep -iE "postfix/(smtp|smtpd|submission)/smtpd" | wc -l)

# SMTP brute-force IPs from mail.log
MAIL_TODAY \
    | grep -iE "SASL.*authentication failed" \
    | grep -oE '\[([0-9]{1,3}\.){3}[0-9]{1,3}\]|\[[0-9a-fA-F:]*:[0-9a-fA-F:.]*\]' \
    | tr -d '[]' \
    | grep -vE "^[0-9]{2}:[0-9]{2}:[0-9]{2}$" \
    | python3 "$ENRICH" --norm \
    | grep -vE "$EXCLUDE_RE" \
    | sort | uniq -c | sort -nr > "$WORK/smtp_brute.txt"

smtp_brute_ips=$(awk '$1 >= 3 {printf "{\"ip\":\"%s\",\"attempts\":%s},", $2, $1}' "$WORK/smtp_brute.txt")
[ -z "$smtp_brute_ips" ] && smtp_brute_ips="[]" || smtp_brute_ips="[${smtp_brute_ips%,}]"

# ============================================================
# AUTH COUNTS (auth.log + mail.log)
# ============================================================
dovecot_failures=$(( \
    $(AUTH_TODAY | grep -E "pam_unix\(dovecot:auth\): (authentication failure|check pass; user unknown)" | wc -l) + \
    $(MAIL_TODAY | grep -iE "dovecot:.*(auth failed|Authentication failure)" | wc -l) \
))

{
    AUTH_TODAY | grep -E "pam_unix\(dovecot:auth\): (authentication failure|check pass; user unknown)" \
        | grep -oE 'rhost=[0-9a-fA-F:.]+' | sed 's/rhost=//'
    MAIL_TODAY | grep -iE "dovecot:.*(auth failed|Authentication failure)" \
        | grep -oE 'rip=[0-9a-fA-F:.]+' | sed 's/rip=//'
} | grep -vE "^[0-9]{2}:[0-9]{2}:[0-9]{2}$" \
    | python3 "$ENRICH" --norm \
  | grep -vE "$EXCLUDE_RE" \
  | sort | uniq -c | sort -nr > "$WORK/dovecot_brute.txt"

dovecot_brute_ips=$(head -15 "$WORK/dovecot_brute.txt" | awk '$1 >= 1 {printf "{\"ip\":\"%s\",\"attempts\":%s},", $2, $1}')
[ -z "$dovecot_brute_ips" ] && dovecot_brute_ips="[]" || dovecot_brute_ips="[${dovecot_brute_ips%,}]"

# ============================================================
# BIND COUNTS
# ============================================================
bind_denied=$(BIND_TODAY  | grep "query.*denied" | wc -l)
bind_zone_xfr=$(BIND_TODAY | grep "zone transfer.*denied" | wc -l)
# Count actual failures only (timed out / REFUSED / broken trust chain), excluding benign "success resolving"
bind_lame=$(BIND_TODAY    | grep "lame-servers" | grep -v "success resolving" | wc -l)

# IPs attempting unauthorized zone transfers (AXFR)
BIND_TODAY \
    | grep "zone transfer.*denied" \
    | grep -oE 'client @[^ ]+ [0-9a-fA-F:.]+#[0-9]+' \
    | grep -oE '[0-9a-fA-F:.]+#[0-9]+' \
    | sed 's/#[0-9]*//' \
    | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-fA-F:]{4,}:[0-9a-fA-F:]+$' \
    | grep -vE "^[0-9]{2}:[0-9]{2}:[0-9]{2}$" \
    | python3 "$ENRICH" --norm \
    | grep -vE "$EXCLUDE_RE" \
    | sort | uniq -c | sort -nr > "$WORK/bind_axfr.txt"

bind_axfr_ips=$(awk '{printf "{\"ip\":\"%s\",\"attempts\":%s},", $2, $1}' "$WORK/bind_axfr.txt")
[ -z "$bind_axfr_ips" ] && bind_axfr_ips="[]" || bind_axfr_ips="[${bind_axfr_ips%,}]"

# ============================================================
# APACHE COUNTS (aligned with regex.custom.optimized.pm)
# ============================================================
# Use wc -l pipeline instead of grep -c to avoid multiline output
# when APACHE_TODAY() reads multiple vhost files
apache_fpm_errors=$(APACHE_TODAY | grep -E "AH01071" | wc -l)
apache_authz_denied=$(APACHE_TODAY | grep -E "AH01630|AH01797" | wc -l)
apache_ssl_errors=$(APACHE_TODAY | grep -E "AH02042|AH02032|ssl:error" | wc -l)
apache_invalid_method=$(APACHE_TODAY | grep -E "AH00135|AH10244|AH01276" | wc -l)

# All 6 Apache rules from regex.custom.optimized.pm (IPv4 & IPv6)
APACHE_TODAY \
    | grep -E "AH01071|AH01797|AH01630|AH10244|AH01276|AH02032" \
    | sed -nE 's/.*\[(client|remote) ([0-9a-fA-F:.]+):[0-9]+\].*/\2/p' \
    | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-fA-F:]{2,}:[0-9a-fA-F:]*$' \
    | grep -vE "^[0-9]{2}:[0-9]{2}:[0-9]{2}$" \
    | python3 "$ENRICH" --norm \
    | grep -vE "$EXCLUDE_RE" \
    | sort | uniq -c | sort -nr > "$WORK/apache_attacks.txt"

apache_attack_ips=$(awk '$1 >= 2 {printf "{\"ip\":\"%s\",\"hits\":%s},", $2, $1}' "$WORK/apache_attacks.txt")
[ -z "$apache_attack_ips" ] && apache_attack_ips="[]" || apache_attack_ips="[${apache_attack_ips%,}]"

# ============================================================
# LFD BANS & CUSTOM REGEX TRIGGERS (lfd.log)
# ============================================================
# Extract offending IP & trigger rule (custom "(rule)" or built-in "[TAG]"), ignoring reverse-DNS PTR IPs
LFD_TODAY | awk '
    /lfd\[[0-9]+\]: / && tolower($0) ~ /(blocked|tempblock|permblock|denied)/ && tolower($0) !~ /removed/ {
        rule = ""
        prefix = $0
        sub(/^.*lfd\[[0-9]+\]: /, "", prefix)
        if (match(prefix, /^\([^)]+\)/)) {
            rule = substr(prefix, 2, RLENGTH - 2)
            sub(/^\([^)]+\) /, "", prefix)
        } else if (match(prefix, /\[[A-Z0-9_]+\][[:space:]]*$/)) {
            rule = substr(prefix, RSTART + 1, RLENGTH - 2)
        }
        idx = index(prefix, " (")
        if (idx > 0) {
            prefix = substr(prefix, 1, idx - 1)
        }
        ip = ""
        if (match(prefix, /([0-9]{1,3}\.){3}[0-9]{1,3}/)) {
            ip = substr(prefix, RSTART, RLENGTH)
        } else if (match(prefix, /([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}/)) {
            cand = substr(prefix, RSTART, RLENGTH)
            if (cand !~ /^[0-9]{2}:[0-9]{2}:[0-9]{2}$/) ip = cand
        }
        if (ip != "" && rule != "") {
            print ip "\t" rule
        }
    }
' > "$WORK/lfd_raw_pairs.txt"

if [ -s "$WORK/lfd_raw_pairs.txt" ]; then
    excl_no_anchors="${EXCLUDE_RE#^}"
    excl_no_anchors="${excl_no_anchors%\$}"
    paste -d$'\t' \
        <(cut -f1 "$WORK/lfd_raw_pairs.txt" | python3 "$ENRICH" --norm) \
        <(cut -f2 "$WORK/lfd_raw_pairs.txt") \
    | grep -vE "^(${excl_no_anchors})\t" > "$WORK/lfd_norm_pairs.txt"
else
    : > "$WORK/lfd_norm_pairs.txt"
fi

lfd_total_bans=$(wc -l < "$WORK/lfd_norm_pairs.txt")
lfd_rules=$(cut -f2 "$WORK/lfd_norm_pairs.txt" | sort | uniq -c | sort -nr \
    | awk '{printf "{\"rule\":\"%s\",\"count\":%s},", $2, $1}')
[ -z "$lfd_rules" ] && lfd_rules="[]" || lfd_rules="[${lfd_rules%,}]"

cut -f1 "$WORK/lfd_norm_pairs.txt" | sort | uniq -c | sort -nr > "$WORK/lfd_bans.txt"

# ============================================================
# TOP PORTS — kern.log
# ============================================================
top_ports=$(KERN_TODAY \
    | grep "DPT=" \
    | sed -E 's/.*DPT=([0-9]+).*/\1/' \
    | sort -n | uniq -c | sort -nr | head -10 \
    | awk '{printf "{\"port\":%s,\"hits\":%s},", $2, $1}')
top_ports="[${top_ports%,}]"

# ============================================================
# PER-IP ANALYSIS — kern.log + LFD + Apache + Mail/Auth/DNS (Top 80)
# ============================================================
: > "$WORK/ipobj.jsonl"
range_candidates=()

declare -A lfd_hits_map
declare -A apache_hits_map
declare -A service_hits_map

while read -r cnt sip; do
    [ -n "$sip" ] && lfd_hits_map["$sip"]="$cnt"
done < "$WORK/lfd_bans.txt"

declare -A lfd_rules_map
while IFS=$'\t' read -r sip srule; do
    [ -z "$sip" ] || [ -z "$srule" ] && continue
    case ",${lfd_rules_map[$sip]:-}," in
        *,"$srule",*) ;;
        *) lfd_rules_map["$sip"]="${lfd_rules_map[$sip]:+${lfd_rules_map[$sip]},}$srule" ;;
    esac
done < "$WORK/lfd_norm_pairs.txt"

while read -r cnt sip; do
    [ -n "$sip" ] && apache_hits_map["$sip"]="$cnt"
done < "$WORK/apache_attacks.txt"

while read -r cnt sip; do
    [ -n "$sip" ] && service_hits_map["$sip"]=$(( ${service_hits_map[$sip]:-0} + cnt ))
done < <(cat "$WORK/smtp_brute.txt" "$WORK/dovecot_brute.txt" "$WORK/bind_axfr.txt")

# 1. Top 50 from kern.log
all_raw=$(KERN_TODAY \
    | grep "SRC=" \
    | sed -E 's/.*SRC=([0-9a-fA-F:.]+).*/\1/' \
    | grep -E '^[0-9a-fA-F:.]+$' \
    | grep -vE "$EXCLUDE_RE" \
    | sort | uniq -c | sort -nr | head -50)

																		   
																						 
canon_list=$(awk '{print $2}' <<<"$all_raw" | python3 "$ENRICH" --norm)
paste -d' ' <(awk '{print $1" "$2}' <<<"$all_raw") <(printf '%s\n' "$canon_list") > "$WORK/kern_ips.txt"

# 2. Merge with actual total hits (kern + Apache + Mail + Dovecot + BIND, fallback LFD) — cap at 80
awk '
    FILENAME == ARGV[1] {
        if ($3 != "") {
            order[++n] = $3
            seen[$3] = 1
            raw[$3] = $2
            hits[$3] += $1
        }
        next
    }
    FILENAME == ARGV[2] {
        # lfd_bans.txt: append IP to queue if missing, keep ban count as fallback
        if ($2 != "") {
            if (!seen[$2]++) {
                order[++n] = $2
                raw[$2] = $2
            }
            lfd_cnt[$2] += $1
        }
        next
    }
    {
        # apache_attacks.txt, smtp_brute.txt, dovecot_brute.txt, bind_axfr.txt: actual hits
        if ($2 != "") {
            if (!seen[$2]++) {
                order[++n] = $2
                raw[$2] = $2
            }
            hits[$2] += $1
        }
    }
    END {
        limit = (n < 80 ? n : 80)
        for (i = 1; i <= limit; i++) {
            ip = order[i]
            c = (hits[ip] > 0 ? hits[ip] : lfd_cnt[ip])
            print c, raw[ip], ip
        }
    }
' "$WORK/kern_ips.txt" "$WORK/lfd_bans.txt" "$WORK/apache_attacks.txt" "$WORK/smtp_brute.txt" "$WORK/dovecot_brute.txt" "$WORK/bind_axfr.txt" \
> "$WORK/merged_ips.txt"

all_ips=$(cat "$WORK/merged_ips.txt")

# Enrich ALL candidate IPs in a single Python batch call (loads DBs and cache once)
enrich_list=$(awk '{print $3}' <<<"$all_ips" | while read -r x; do
    [ -z "$x" ] && continue
    if is_local_ip "$x"; then ensure_local_entry "$x"; else echo "$x"; fi
done)
printf '%s\n' "$enrich_list" | python3 "$ENRICH" --batch "$CACHE" >/dev/null 2>"$WORK/enrich.err"
[ -s "$WORK/enrich.err" ] && sed 's/^/[syslog_telemetry] ip_enrich: /' "$WORK/enrich.err" >&2

# Extract cache fields for all IPs in a single jq call (\037 delimiter: no escaping or empty-field collapse)
ips_json=$(awk '{print $3}' <<<"$all_ips" | jq -Rn '[inputs | select(length > 0)]')
jq -r --argjson ips "$ips_json" '
    def nz: if (. == null or . == "") then "UNKNOWN" else . end;
    . as $c | $ips[]

    | [ ., ($c[.].asn_country | nz), ($c[.].org | nz), ($c[.].asn | nz), ($c[.].asn_org | nz),
        ($c[.].rbl_count // 0), ($c[.].abuse_score // 0), ($c[.].abuse_tor // false), ($c[.].in_csf_deny // false) ]

    | map(tostring) | join("\u001f")' "$CACHE" > "$WORK/fields.tsv"

# Targeted ports per IP with EXACT normalized IP matching — single pass over kern.log
KERN_TODAY | awk '
    /SRC=/ && /DPT=/ {
        match($0, /SRC=[^ ]+/); s = substr($0, RSTART + 4, RLENGTH - 4)
        match($0, /DPT=[0-9]+/); p = substr($0, RSTART + 4, RLENGTH - 4)
        print s "\t" p
    }' | sort -u > "$WORK/ip_ports_raw.txt"

if [ -s "$WORK/ip_ports_raw.txt" ]; then
    paste -d$'\t' \
        <(cut -f1 "$WORK/ip_ports_raw.txt" | python3 "$ENRICH" --norm) \
        <(cut -f2 "$WORK/ip_ports_raw.txt") \
        | sort -u > "$WORK/ip_ports.txt"
else
    : > "$WORK/ip_ports.txt"
fi

while read -r count ip_raw ip; do
    [ -z "$ip" ] && continue

    abuse_score=0; abuse_tor="false"; in_deny_cache="false"
    if echo "$ip" | grep -Eq "$EXCLUDE_RE"; then
        country="EXCLUDED"; org="EXCLUDED"; asn="EXCLUDED"
        asn_org="EXCLUDED"; asn_country="EXCLUDED"; rbl_count=0
    else
        IFS=$'\037' read -r _k asn_country org asn asn_org rbl_count abuse_score abuse_tor in_deny_cache \
            < <(awk -F'\037' -v ip="$ip" '$1 == ip {print; exit}' "$WORK/fields.tsv")
        country="${asn_country:-UNKNOWN}"
        [[ ! "$country" =~ ^[A-Z]{2}$ ]] && country="UNKNOWN"
        org="${org:-UNKNOWN}"; asn="${asn:-UNKNOWN}"; asn_org="${asn_org:-UNKNOWN}"
        asn_country="${asn_country:-UNKNOWN}"; rbl_count="${rbl_count:-0}"
        abuse_score="${abuse_score:-0}"; abuse_tor="${abuse_tor:-false}"; in_deny_cache="${in_deny_cache:-false}"
    fi

    # Targeted ports for this IP (exact normalized match from $WORK/ip_ports.txt)
    ports=$(awk -F'\t' -v ip="$ip" '$1 == ip {print $2}' "$WORK/ip_ports.txt" | sort -n | uniq)
    lfd_tags="${lfd_rules_map[$ip]:-}"

    # Map non-kern LFD rules to unambiguous ports (e.g., 53) or service names (never raw rule tags)
    svc_labels=""
    if [ -n "$lfd_tags" ]; then
        while IFS= read -r tag; do
            case "$tag" in
                bindcache|bindaxfr|LF_BIND) ports=$(printf '%s\n53\n' "$ports" | grep -E '^[0-9]+$' | sort -n | uniq) ;;
                apache_bad_bot|LF_HTACCESS|LF_MODSEC) svc_labels=$(printf '%s\napache\n' "$svc_labels") ;;
                mysaslmatch|postfix_rate_limit|postfix_tls_abuse|LF_SMTPAUTH) svc_labels=$(printf '%s\npostfix\n' "$svc_labels") ;;
                dovecot_auth_bruteforce|LF_POP3D|LF_IMAPD) svc_labels=$(printf '%s\ndovecot\n' "$svc_labels") ;;
                LF_SSHD) svc_labels=$(printf '%s\nsshd\n' "$svc_labels") ;;
                LF_WEBMIN) svc_labels=$(printf '%s\nwebmin\n' "$svc_labels") ;;
            esac
        done < <(printf '%s\n' "$lfd_tags" | tr ',' '\n')
        svc_labels=$(printf '%s\n' "$svc_labels" | grep -v '^$' | sort -u)
    fi

    if [ -z "$ports" ]; then
        unique_ports=0
        if [ -n "$svc_labels" ]; then
            ports_json=$(printf '%s\n' "$svc_labels" | jq -Rn '[inputs | select(length > 0)]')
        else
            ports_json="[]"
        fi
    else
        unique_ports=$(echo "$ports" | wc -l)
        ports_json=$( { echo "$ports"; [ -n "$svc_labels" ] && echo "$svc_labels"; } | jq -Rn '[inputs | select(length > 0) | (tonumber? // .)]' )
    fi

    # ============================================================
    # THREAT ENGINE v2 (kern.log + LFD + Apache + Mail/Auth/DNS)
    # Scoring criteria:
    #   1. Port risk weight (SSH/RDP/DB = high, web = low)
    #   2. Hit frequency
    #   3. RBL count
    #   4. Cloud/hosting ASN
    #   5. Known scanner ASN
    #   6. Port spread (port scan indicator)
    #   7. Malware ports
    # ============================================================
    risk=0
    threat="UNKNOWN"
    threat_reasons=""

    lfd_h="${lfd_hits_map[$ip]:-0}"
    web_h="${apache_hits_map[$ip]:-0}"
    srv_h="${service_hits_map[$ip]:-0}"

    if [ "$lfd_h" -gt 0 ]; then
        risk=$((risk+30))
        threat="LFD_BAN"
        threat_reasons="${threat_reasons}lfd_ban;"
    fi

    if [ "$web_h" -ge 10 ]; then
        risk=$((risk+35))
        [ "$threat" = "UNKNOWN" ] && threat="WEB_ATTACK"
        threat_reasons="${threat_reasons}web_attack_high;"
    elif [ "$web_h" -ge 2 ]; then
        risk=$((risk+20))
        [ "$threat" = "UNKNOWN" ] && threat="WEB_ATTACK"
        threat_reasons="${threat_reasons}web_attack;"
    fi

    if [ "$srv_h" -gt 0 ]; then
        risk=$((risk+25))
        [ "$threat" = "UNKNOWN" ] && threat="SERVICE_ABUSE"
        threat_reasons="${threat_reasons}service_abuse;"
    fi

    # --- AbuseIPDB score (from cache) ---
    # abuse_score / abuse_tor / in_deny are already loaded from $WORK/fields.tsv

    if [ "$abuse_score" -ge 80 ] 2>/dev/null; then
        risk=$((risk+40)); threat="ABUSE_HIGH"
        threat_reasons="${threat_reasons}abuse_high;"
    elif [ "$abuse_score" -ge 50 ] 2>/dev/null; then
        risk=$((risk+25)); [ "$threat" = "UNKNOWN" ] && threat="ABUSE_MEDIUM"
        threat_reasons="${threat_reasons}abuse_med;"
    elif [ "$abuse_score" -ge 20 ] 2>/dev/null; then
        risk=$((risk+10))
        threat_reasons="${threat_reasons}abuse_low;"
    fi

    if [ "$abuse_tor" = "true" ]; then
        risk=$((risk+15))
        threat_reasons="${threat_reasons}tor_exit;"
    fi

    # --- RBL ---
    if [ "$rbl_count" -ge 3 ]; then
        risk=$((risk+40)); threat="RBL_HIGH"
        threat_reasons="${threat_reasons}rbl_high;"
    elif [ "$rbl_count" -gt 1 ]; then
        risk=$((risk+20)); [ "$threat" = "UNKNOWN" ] && threat="RBL_MEDIUM"
        threat_reasons="${threat_reasons}rbl_medium;"
    elif [ "$rbl_count" -gt 0 ]; then
        risk=$((risk+8)); [ "$threat" = "UNKNOWN" ] && threat="RBL_LOW"
        threat_reasons="${threat_reasons}rbl_low;"
    fi

    # --- Known scanner ASNs ---
    if echo "$asn_org" | grep -qiE "Shodan|Censys|Shadowserver|BinaryEdge|DeepField|Rapid7|InternetMeasurement"; then
        threat="SCANNER"; risk=$((risk+35))
        threat_reasons="${threat_reasons}scanner_asn;"
    fi

    # --- Cloud/Hosting (higher risk when scanning) ---
    if echo "$asn_org" | grep -qiE "Hetzner|OVH|DigitalOcean|Linode|Leaseweb|Contabo|Vultr|i3D|Servers\.com|Microsoft|Amazon|Google|Alibaba|Tencent|HostPapa|Scaleway"; then
        risk=$((risk+15))
        [ "$threat" = "UNKNOWN" ] && threat="HOSTING"
        threat_reasons="${threat_reasons}cloud_asn;"
    fi

    # --- CDN (typically false positive) ---
    if echo "$asn_org" | grep -qiE "Cloudflare|Akamai|Fastly" && ! echo "$asn_org" | grep -qiE "Linode|Connected Cloud"; then
        threat="CDN"; risk=$((risk-20))
        threat_reasons="${threat_reasons}cdn;"
    fi

    # --- PORT RISK WEIGHTS ---
    # High risk: SSH, RDP, DB, admin panels
    port_risk=0
    ssh_hits=0; rdp_hits=0; db_hits=0; malware_hits=0; cpanel_hits=0

    for port in $ports; do
        case "$port" in
            22|2222)        ssh_hits=$((ssh_hits+1));     port_risk=$((port_risk+15)) ;;
            3389)           rdp_hits=$((rdp_hits+1));     port_risk=$((port_risk+20)) ;;
            3306|5432|6379|27017|9200) db_hits=$((db_hits+1)); port_risk=$((port_risk+20)) ;;
            23|2323|7547|5555|2577|1433) malware_hits=$((malware_hits+1)); port_risk=$((port_risk+25)) ;;
            2082|2083|2086|2087)  cpanel_hits=$((cpanel_hits+1)); port_risk=$((port_risk+10)) ;;
            5060|5061) port_risk=$((port_risk+12)) ;; # SIP / VoIP scanners
            21|990)         port_risk=$((port_risk+8))  ;;
            110|143|993|995) port_risk=$((port_risk+5)) ;;
            8080|8443)      port_risk=$((port_risk+3))  ;;
            80|443)         port_risk=$((port_risk+1))  ;;  # mostly benign
        esac
    done

    risk=$((risk+port_risk))

    # Threat classification based on targeted ports
    if [ "$malware_hits" -gt 0 ]; then
        threat="MALWARE"; threat_reasons="${threat_reasons}malware_port;"
    elif [ "$rdp_hits" -gt 0 ] || [ "$db_hits" -gt 0 ]; then
        [ "$threat" = "UNKNOWN" ] && threat="EXPLOIT"
        threat_reasons="${threat_reasons}exploit_port;"
    elif [ "$ssh_hits" -gt 0 ] && [ "$count" -gt 5 ]; then
        [ "$threat" = "UNKNOWN" ] && threat="BRUTEFORCE"
        threat_reasons="${threat_reasons}ssh_bf;"
    fi

    # cPanel port scan (Microsoft pattern)
    if [ "$cpanel_hits" -ge 4 ] && [ "$unique_ports" -ge 4 ]; then
        [ "$threat" = "UNKNOWN" ] && threat="CPANEL_SCAN"
        threat_reasons="${threat_reasons}cpanel_scan;"
        risk=$((risk+10))
    fi

    # --- HIT FREQUENCY ---
    if [ "$count" -gt 200 ]; then
        risk=$((risk+40)); threat_reasons="${threat_reasons}high_freq;"
    elif [ "$count" -gt 100 ]; then
        risk=$((risk+25)); threat_reasons="${threat_reasons}med_freq;"
    elif [ "$count" -gt 50 ]; then
        risk=$((risk+15))
    elif [ "$count" -gt 20 ]; then
        risk=$((risk+8))
    fi

    # --- PORT SPREAD (port scan indicator) ---
    if [ "$unique_ports" -gt 15 ]; then
        risk=$((risk+30)); threat="PORT_SCAN"
        threat_reasons="${threat_reasons}port_scan;"
    elif [ "$unique_ports" -gt 8 ]; then
        risk=$((risk+15)); [ "$threat" = "UNKNOWN" ] && threat="PORT_SCAN"
        threat_reasons="${threat_reasons}port_spread;"
    elif [ "$unique_ports" -gt 4 ]; then
        risk=$((risk+8))
    fi

    # Cap score at 100
    [ "$risk" -gt 100 ] && risk=100
    [ "$risk" -lt 0 ]   && risk=0

    # --- /24 Range candidate ---
    # If risk >= 50 and IPv4, add to block suggestions		   
    if [ "$risk" -ge 50 ] && echo "$ip" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
        range24=$(get_range24 "$ip")
        if [ -n "$range24" ]; then
            range_candidates+=("$range24|$ip|$risk")
        fi
    fi

    # Check if already listed in csf.deny
    in_deny="false"
    [ "$in_deny_cache" = "true" ] && in_deny="true"

    threat_reasons="${threat_reasons%;}"
    jq -nc --arg ip "$ip" --argjson hits "$count" --arg country "$country" --arg org "$org" \
        --arg asn "$asn" --arg asn_org "$asn_org" --arg asn_country "$asn_country" \
        --argjson ports "$ports_json" --argjson unique_ports "$unique_ports" \
        --argjson rbl_count "${rbl_count:-0}" --argjson abuse_score "${abuse_score:-0}" \
        --argjson risk "$risk" --arg threat "$threat" --arg reasons "$threat_reasons" \
        --argjson in_deny "$in_deny" \
        '{ip:$ip, hits:$hits, country:$country, org:$org, asn:$asn, asn_org:$asn_org, asn_country:$asn_country,
          ports:$ports, unique_ports:$unique_ports, rbl_count:$rbl_count, abuse_score:$abuse_score,
          risk:$risk, threat:$threat, reasons:$reasons, in_deny:$in_deny}' >> "$WORK/ipobj.jsonl"

done <<< "$all_ips"

ip_enriched=$(jq -s '.' "$WORK/ipobj.jsonl" 2>/dev/null)
[ -z "$ip_enriched" ] && ip_enriched="[]"

# ============================================================
# /24 RANGE SUGGESTIONS
# Identify subnets with multiple offending IPs  
# ============================================================
declare -A range_ip_count
declare -A range_max_risk
declare -A range_sample_ip

for entry in "${range_candidates[@]}"; do
    range="${entry%%|*}"
    rest="${entry#*|}"
    sample_ip="${rest%%|*}"
    r="${rest##*|}"

    range_ip_count[$range]=$(( ${range_ip_count[$range]:-0} + 1 ))
    if [ "${range_max_risk[$range]:-0}" -lt "$r" ]; then
        range_max_risk[$range]="$r"
        range_sample_ip[$range]="$sample_ip"
    fi
done

sug_list=()
for range in "${!range_ip_count[@]}"; do
    count_ips="${range_ip_count[$range]}"
    max_risk="${range_max_risk[$range]}"
    sample="${range_sample_ip[$range]}"

    # Suggest /24 only when >= 2 offending IPs share the same /24 (hosting /24s contain unrelated tenants).
    # For a single IP with risk >= 70, suggest only the individual IP (/32).
    if [ "$count_ips" -gt 1 ]; then
        sug_list+=("${range}.0/24|$count_ips|$max_risk|$sample")
    elif [ "$max_risk" -ge 70 ]; then
        sug_list+=("${sample}/32|$count_ips|$max_risk|$sample")
    fi
done

# Already blocked? (exact IP/CIDR match against csf.deny in a single call)
declare -A already_map
if [ "${#sug_list[@]}" -gt 0 ]; then
    while IFS=$'\t' read -r item flag; do
        [ -n "$item" ] && already_map[$item]="$flag"
    done < <(printf '%s\n' "${sug_list[@]%%|*}" | python3 "$ENRICH" --in-deny)
fi

: > "$WORK/sug.jsonl"
for entry in "${sug_list[@]}"; do
    IFS='|' read -r s_range s_count s_max s_sample <<<"$entry"
    jq -nc --arg range "$s_range" --argjson n "$s_count" --argjson m "$s_max" --arg sample "$s_sample" \
        --argjson already "${already_map[$s_range]:-false}" \
        '{range:$range, ips_in_range:$n, max_risk:$m, sample_ip:$sample, already_blocked:$already}' >> "$WORK/sug.jsonl"
done
block_suggestions=$(jq -s '.' "$WORK/sug.jsonl" 2>/dev/null)
[ -z "$block_suggestions" ] && block_suggestions="[]"

# ============================================================
# SPIKES
# ============================================================
spikes=$(KERN_TODAY \
    | grep "DPT=" \
    | sed -E 's/.*DPT=([0-9]+).*/\1/' \
    | sort -n | uniq -c | sort -nr \
    | awk '$1 > 5000 {printf "{\"port\":%s,\"hits\":%s},", $2, $1}')
[ -z "$spikes" ] && spikes="[]" || spikes="[${spikes%,}]"

# ============================================================
# BRUTE FORCE (kern.log — high volume)
# ============================================================
bruteforce=$(KERN_TODAY \
    | grep "SRC=" \
    | sed -E 's/.*SRC=([0-9a-fA-F:.]+).*/\1/' \
    | grep -vE "$EXCLUDE_RE" \
    | sort | uniq -c | sort -nr \
    | awk '$1 > 200 {printf "{\"ip\":\"%s\",\"hits\":%s},", $2, $1}')
[ -z "$bruteforce" ] && bruteforce="[]" || bruteforce="[${bruteforce%,}]"

# ============================================================
# SCAN DETECTION
# ============================================================
scan_alert="none"
KERN_TODAY | grep -q "masscan\|zmap\|Nmap\|zgrab" && scan_alert="scanner_detected"
[ "$bind_zone_xfr" -gt 0 ] && scan_alert="zone_transfer_attempt"

# ============================================================
# TREND TODAY
# ============================================================
trend=$(KERN_TODAY | grep "Blocked" | wc -l)

# ============================================================
# SEVERITY
# ============================================================
severity="normal"
if [ "$scan_alert" != "none" ] || [ "$bruteforce" != "[]" ] || [ "$spikes" != "[]" ]; then
    severity="high"
elif [ "$tcp_in" -gt 5000 ] || [ "$udp6_in" -gt 10000 ]; then
    severity="elevated"
elif [ "$smtp_auth_failures" -gt 10 ] || [ "$dovecot_failures" -gt 10 ]; then
    severity="elevated"
fi

# ============================================================
# HISTORY
# ============================================================
if [ -f "$HISTORY" ]; then
    history=$(cat "$HISTORY")
else
    history='{"timestamps":[],"tcp_in":[],"udp_in":[],"blocked":[],"wg":[]}'
fi

new_history=$(echo "$history" | jq \
    --arg t "$NOW" \
    --argjson tcp "$tcp_in" \
    --argjson udp "$udp_in" \
    --argjson blk "$trend" \
    --argjson wg "$wg_udp_out" '
    .timestamps += [$t] |
    .tcp_in += [$tcp] |
    .udp_in += [$udp] |
    .blocked += [$blk] |
    .wg += [$wg]
')

echo "$new_history" | jq '
    .timestamps |= .[-84:] |
    .tcp_in     |= .[-84:] |
    .udp_in     |= .[-84:] |
    .blocked    |= .[-84:] |
    .wg         |= .[-84:]
' > "$HISTORY.tmp" && jq -e . "$HISTORY.tmp" >/dev/null 2>&1 && mv -f "$HISTORY.tmp" "$HISTORY"

# ============================================================
# 90-DAY ARCHIVE COUNTS
# ============================================================
archive_start="N/A"
if [ -f "$STAMP_FILE" ]; then
    raw_ts=$(tr -d '[:space:]' < "$STAMP_FILE")
    [[ "$raw_ts" =~ ^[0-9]+$ ]] && archive_start=$(date -d "@$raw_ts" '+%Y-%m-%d')
fi

archive_tracked=0
[ -f "$MASTER_90D" ] && archive_tracked=$(jq 'length' "$MASTER_90D" 2>/dev/null || echo 0)

archive_ready=0
[ -f "$READY_DENY" ] && archive_ready=$(grep -vcE '^(#|$)' "$READY_DENY" 2>/dev/null || echo 0)

# ============================================================
# OUTPUT JSON
# ============================================================
cat <<EOF2 > "$OUTPUT.tmp"
{
  "generated": "$NOW",
  "tcp_in": $tcp_in,
  "tcp6_in": $tcp6_in,
  "udp_in": $udp_in,
  "udp6_in": $udp6_in,
  "wg_udp_out": $wg_udp_out,
  "archive": {
    "start_date": "$archive_start",
    "tracked_90d": $archive_tracked,
    "ready_for_deny": $archive_ready
  },
  "severity": "$severity",
  "trend_today": $trend,
  "scan_alert": "$scan_alert",
  "mail": {
    "tls_errors": $tls_errors,
    "smtp_attempts": $smtp_attempts,
    "smtp_auth_failures": $smtp_auth_failures,
    "smtp_rate_limit": $smtp_rate_limit,
    "smtp_brute_ips": $smtp_brute_ips
  },
  "auth": {
    "dovecot_failures": $dovecot_failures,
    "dovecot_brute_ips": $dovecot_brute_ips
  },
  "dns": {
    "bind_denied": $bind_denied,
    "bind_zone_transfer_attempts": $bind_zone_xfr,
    "bind_lame_servers": $bind_lame,
    "bind_axfr_ips": $bind_axfr_ips
  },
  "apache": {
    "fpm_errors": $apache_fpm_errors,
    "authz_denied": $apache_authz_denied,
    "ssl_errors": $apache_ssl_errors,
    "invalid_method": $apache_invalid_method,
    "attack_ips": $apache_attack_ips
  },
  "lfd": {
    "total_bans": $lfd_total_bans,
    "rules": $lfd_rules
  },
  "top_ports": $top_ports,
  "bruteforce": $bruteforce,
  "spikes": $spikes,
  "block_suggestions": $block_suggestions,
  "auto_ban": [],
  "ip_enriched": $ip_enriched
}
EOF2

# Validate JSON before replacing report (keeps previous valid report on failure so dashboard never breaks)
if jq -e . "$OUTPUT.tmp" >/dev/null 2>&1; then
    mv -f "$OUTPUT.tmp" "$OUTPUT"
else
    echo "[syslog_telemetry] ERROR: invalid JSON generated, keeping previous report (see $OUTPUT.invalid)" >&2
    mv -f "$OUTPUT.tmp" "$OUTPUT.invalid"
    exit 1
fi

chmod 0644 /opt/csf-toolkit/data/json/syslog_report.json
chmod 0644 /opt/csf-toolkit/data/json/syslog_history.json
