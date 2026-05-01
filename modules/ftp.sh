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

section_open "FTP ENUMERATION" >"$RPT"
kv "Target" "$TARGET" >>"$RPT"
kv "Port" "21/tcp" >>"$RPT"
hr >>"$RPT"

# 1) Nmap snippet
if [[ -n "${NMAP_TXT:-}" && -f "$NMAP_TXT" ]]; then
  SNIP="$RAW/nmap_ftp_snippet.txt"
  awk '
    BEGIN{inblock=0}
    /21\/tcp/ {inblock=1}
    inblock==1 {print}
    inblock==1 && /^[0-9]+\/tcp/ && $0 !~ /^21\/tcp/ {exit}
  ' "$NMAP_TXT" > "$SNIP" || true

  if [[ -s "$SNIP" ]]; then
    echo "Nmap evidence (snippet):" >>"$RPT"
    sed -n '1,120p' "$SNIP" >>"$RPT"
    hr >>"$RPT"
  fi

  if grep -Eqi "ftp-anon: Anonymous FTP login allowed|Anonymous FTP login allowed" "$SNIP" 2>/dev/null; then
    echo "[FINDING] Anonymous FTP login allowed (Nmap confirmed)" >>"$RPT"
    echo "Severity: HIGH" >>"$RPT"
    echo "Recommendation: Disable anonymous FTP; require authentication; restrict via firewall/VPN." >>"$RPT"
    hr >>"$RPT"
    [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "FTP" "high" \
      "Anonymous FTP login allowed" \
      "Nmap ftp-anon indicates anonymous login is allowed." \
      "Disable anonymous FTP; require auth; restrict exposure."
  fi
fi

# 2) Banner
BANNER="$RAW/banner.txt"
timeout "$TIMEOUT" bash -c "echo -e 'QUIT\r\n' | nc -nv $TARGET 21" >"$BANNER" 2>&1 || true
echo "Banner (first lines):" >>"$RPT"
sed -n '1,20p' "$BANNER" >>"$RPT"
hr >>"$RPT"

# 3) Anonymous socket check (safe)
ANON="$RAW/anon_check.txt"
timeout "$TIMEOUT" bash -c "printf 'USER anonymous\r\nPASS anonymous@\r\nQUIT\r\n' | nc -nv $TARGET 21" >"$ANON" 2>&1 || true

if grep -Eqi "230 |Login successful|logged in" "$ANON"; then
  echo "[FINDING] Anonymous login appears allowed (socket check)" >>"$RPT"
  echo "Severity: HIGH" >>"$RPT"
  echo "Evidence: server returned success code 230 for anonymous." >>"$RPT"
  echo "Recommendation: Disable anonymous login and review access controls." >>"$RPT"
  [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "FTP" "high" \
    "Anonymous FTP login allowed (socket check)" \
    "FTP server returned successful login response (230) for anonymous user." \
    "Disable anonymous; require authenticated users; restrict exposure."
else
  echo "Anonymous login: Not confirmed (denied/unknown)." >>"$RPT"
fi
