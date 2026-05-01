#!/usr/bin/env bash
set -euo pipefail

TARGET="$1"
MODDIR="$2"
REPORT_JSON="$3"
JSON="$4"
TIMEOUT="${5:-10}"
WORDLIST="${6:-}"
OPEN_PORTS="${7:-}"
NMAP_XML="${8:-}"
NMAP_TXT="${9:-}"

source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib/utils.sh"

RPT="$MODDIR/report.txt"
RAW="$MODDIR/raw"
mkdir -p "$RAW"

section_open "RSYNC ENUMERATION" >"$RPT"
kv "Target" "$TARGET" >>"$RPT"
kv "Port" "873/tcp" >>"$RPT"
hr >>"$RPT"

if command -v rsync >/dev/null 2>&1; then
  LIST="$RAW/module_list.txt"
  timeout "$TIMEOUT" rsync "rsync://$TARGET/" >"$LIST" 2>&1 || true

  if [[ -s "$LIST" ]] && ! grep -Eqi "Connection refused|No route|failed" "$LIST"; then
    echo "[FINDING] Rsync module listing returned output (possible exposure)" >>"$RPT"
    echo "Severity: MEDIUM" >>"$RPT"
    echo "Output (snippet):" >>"$RPT"
    sed -n '1,80p' "$LIST" >>"$RPT"
    echo "Recommendation: Require auth; restrict by IP allowlist; avoid public exposure." >>"$RPT"
    [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "RSYNC" "medium" \
      "Rsync module listing exposed" \
      "rsync:// listing returned output without authentication." \
      "Require auth; restrict modules; allowlist IPs; avoid exposing publicly."
  else
    echo "Rsync listing: Not confirmed / not accessible." >>"$RPT"
    sed -n '1,20p' "$LIST" >>"$RPT"
  fi
else
  echo "[WARN] rsync not installed. Install: sudo apt-get install rsync" >>"$RPT"
fi
