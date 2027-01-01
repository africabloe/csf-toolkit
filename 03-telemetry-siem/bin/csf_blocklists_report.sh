#!/bin/bash
# ==============================================================================
# CSF Blocklists Telemetry & Report Generator
# CSF Toolkit - Copyright (C) 2024-2027 africabloe
# Licensed under GNU AGPLv3 (https://github.com/africabloe/csf-toolkit)
#
# Requirements & Setup:
# 1. Dependencies : jq, ipset, iptables (and ip6tables if IPv6 is enabled)
# 2. Cron Job     : */5 * * * * /opt/csf-toolkit/bin/csf_blocklists_report.sh > /dev/null 2>&1
# 3. Web Access   : Ensure csf_blocklists_report.html and csf_blocklists_report.json
#                   are located in (or symlinked to) the same web-accessible directory.
# ==============================================================================
set -euo pipefail


mapfile -t lists < <(ipset list -n 2>/dev/null | grep -E '^bl_' | grep -vE '^bl_6_' | sort)
if [ "${#lists[@]}" -eq 0 ]; then
  exit 0
fi

json="/opt/csf-toolkit/data/json/csf_blocklists_report.json"
tmp_json="${json}.tmp"

if ! command -v jq &> /dev/null; then
    echo "Error: jq is not installed"
    exit 1
fi

exec 200>/var/lock/csf_blocklists_report.lock
flock -n 200 || exit 0

if [ -f /var/log/csf_counters_start ]; then
  start=$(date -d "$(cat /var/log/csf_counters_start)" +%s)
else
  start=$(date -d "$(uptime -s)" +%s)
fi

now=$(date +%s)
hour_bucket=$(date -d "@$now" +%F_%H:00)
today=$(date -d "@$now" +%F)
diff=$((now - start))
days=$((diff / 86400))
hours=$(((diff % 86400) / 3600))
minutes=$(((diff % 3600) / 60))

prev_json="{}"
if [ -f "$json" ] && jq empty "$json" >/dev/null 2>&1; then
  prev_json=$(cat "$json")
fi

has_state=$(echo "$prev_json" | jq 'has("state")')
if [ "$has_state" != "true" ]; then
  prev_json=$(echo "$prev_json" | jq '
    .state = (
      reduce (.lists // [])[] as $l ({};
        .[$l.name] = {
          raw_hits: ($l.hits // 0),
          cumulative_hits: ($l.hits // 0),
          resets: 0
        }
      )
    )
    | .history = []
  ')
fi

ipt4_dump=$(iptables-save -c 2>/dev/null || true)
ipt6_dump=$(ip6tables-save -c 2>/dev/null || true)

declare -A CUR_RAW_HITS CUR_IPS DISPLAY LIST_DELTA LIST_CUMULATIVE LIST_RESETS

TOTAL_CUMULATIVE=0
TOTAL_RESETS=0
RUN_RESETS=0
PREV_CSF_RESTARTS=$(echo "$prev_json" | jq -r '.csf_restarts // 0')

for list in "${lists[@]}"; do
  display_name="${list#bl_}"
  DISPLAY["$list"]="$display_name"

  v4_ips=0
  v6_ips=0

  if v4_output=$(ipset list "$list" 2>/dev/null); then
    v4_ips=$(awk '/Number of entries:/ { n=$4 } END { print n+0 }' <<< "$v4_output")
  fi

  v6_set="bl_6_${display_name}"
  if v6_output=$(ipset list "$v6_set" 2>/dev/null); then
    v6_ips=$(awk '/Number of entries:/ { n=$4 } END { print n+0 }' <<< "$v6_output")
  fi

  CUR_IPS["$list"]=$(( v4_ips + v6_ips ))

  v4_hits=$({ grep -F -- "--match-set $list src" <<< "$ipt4_dump" || true; } | awk -F'[][]' '{ sum += $2 } END { print sum+0 }')
  v6_hits=$({ grep -F -- "--match-set $v6_set src" <<< "$ipt6_dump" || true; } | awk -F'[][]' '{ sum += $2 } END { print sum+0 }')

  cur_raw=$(( v4_hits + v6_hits ))
  CUR_RAW_HITS["$list"]=$cur_raw

  prev_raw=$(echo "$prev_json" | jq -r --arg k "$display_name" '.state[$k].raw_hits // 0')
  prev_cum=$(echo "$prev_json" | jq -r --arg k "$display_name" '.state[$k].cumulative_hits // 0')
  prev_rst=$(echo "$prev_json" | jq -r --arg k "$display_name" '.state[$k].resets // 0')

  if [ "$cur_raw" -lt "$prev_raw" ]; then
    delta=$cur_raw
    rst=$(( prev_rst + 1 ))
    RUN_RESETS=$(( RUN_RESETS + 1 ))
  else
    delta=$(( cur_raw - prev_raw ))
    rst=$prev_rst
  fi

  cum=$(( prev_cum + delta ))

  LIST_DELTA["$list"]=$delta
  LIST_CUMULATIVE["$list"]=$cum
  LIST_RESETS["$list"]=$rst

  TOTAL_CUMULATIVE=$(( TOTAL_CUMULATIVE + cum ))
  TOTAL_RESETS=$(( TOTAL_RESETS + rst ))
done

restart_threshold=$(( (${#lists[@]} + 1) / 2 ))
[ "$restart_threshold" -lt 1 ] && restart_threshold=1

if [ "$RUN_RESETS" -ge "$restart_threshold" ]; then
  CSF_RESTARTS=$(( PREV_CSF_RESTARTS + 1 ))
else
  CSF_RESTARTS=$PREV_CSF_RESTARTS
fi

run_deltas_json=$(jq -n '{}')
for list in "${lists[@]}"; do
  k="${DISPLAY[$list]}"
  d="${LIST_DELTA[$list]}"
  run_deltas_json=$(echo "$run_deltas_json" | jq --arg k "$k" --argjson d "$d" '.[$k] = $d')
done

history=$(echo "$prev_json" | jq --arg hb "$hour_bucket" --argjson rd "$run_deltas_json" '
  (.history // []) as $h |
  ($h | map(.date == $hb) | index(true)) as $idx |
  if $idx != null then
    [ range(0; $h | length) as $i |
      if $i == $idx then
        ($h[$i] | reduce ($rd | keys_unsorted[]) as $k (.; .[$k] = ((.[$k] // 0) + $rd[$k])))
      else
        $h[$i]
      end
    ]
  else
    $h + [ ($rd + {date: $hb}) ]
  end
  | sort_by(.date)
  | .[-720:]
')

lists_json=$(jq -n '[]')
new_state_json=$(jq -n '{}')

for list in "${lists[@]}"; do
  k="${DISPLAY[$list]}"
  ips="${CUR_IPS[$list]}"
  cum="${LIST_CUMULATIVE[$list]}"
  raw="${CUR_RAW_HITS[$list]}"
  rst="${LIST_RESETS[$list]}"

# SYSTEM C: Rolling 24h window (last 24 hours vs previous 24 hours)
# Ignores the current incomplete hour for full accuracy
  sliding_stats=$(echo "$history" | jq -r --arg k "$k" '
    (if length > 1 then .[0:-1] else . end) as $closed |
    ($closed[-24:] | map(.[$k] // 0) | add // 0) as $last24 |
    ($closed[-48:-24] | map(.[$k] // 0) | add // 0) as $prev24 |
    "\($last24) \($prev24)"
  ')
  read -r last24_hits prev24_hits <<< "$sliding_stats"

  today_hits=$(echo "$history" | jq -r --arg d "$today" --arg k "$k" '
    [ .[] | select(.date | startswith($d)) | (.[$k] // 0) ] | add // 0
  ')

  if [ "$prev24_hits" -eq 0 ]; then
    change="n/a"
  else
    change=$(( ((last24_hits - prev24_hits) * 100) / prev24_hits ))
  fi

  list_url=$(awk -F'|' -v name="$k" '$1 == name { print $4; exit }' /etc/csf/csf.blocklists 2>/dev/null || true)
  lists_json=$(echo "$lists_json" | jq \
    --arg name "$k" \
    --arg url "$list_url" \
    --arg ips "$ips" \
    --argjson hits "$cum" \
    --argjson today_hits "$today_hits" \
    --argjson last24_hits "$last24_hits" \
    --argjson prev24_hits "$prev24_hits" \
    --arg change "$change" \
    --argjson delta "$today_hits" \
    '. + [{name:$name, url:$url, ips:$ips, hits:$hits, today_hits:$today_hits, last24_hits:$last24_hits, prev24_hits:$prev24_hits, change:$change, delta:$delta}]')

  new_state_json=$(echo "$new_state_json" | jq \
    --arg k "$k" \
    --argjson raw "$raw" \
    --argjson cum "$cum" \
    --argjson rst "$rst" \
    '.[$k] = {raw_hits:$raw, cumulative_hits:$cum, resets:$rst}')
done

printf '%s\n' "$history" | jq \
  --arg duration "$days days, $hours hours, $minutes minutes" \
  --argjson uptime_seconds "$diff" \
  --argjson lists "$lists_json" \
  --argjson state "$new_state_json" \
  --argjson cumulative_total "$TOTAL_CUMULATIVE" \
  --argjson total_resets "$TOTAL_RESETS" \
  --argjson csf_restarts "$CSF_RESTARTS" \
  '{
    duration: $duration,
    uptime_seconds: $uptime_seconds,
    lists: $lists,
    history: .,
    state: $state,
    cumulative_total: $cumulative_total,
    total_resets: $total_resets,
    csf_restarts: $csf_restarts
  }' > "$tmp_json" && mv "$tmp_json" "$json" && chmod 644 "$json"

echo "File updated successfully: $json"
