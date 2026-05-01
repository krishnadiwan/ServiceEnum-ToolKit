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
require_cmd curl

RPT="$MODDIR/report.txt"
RAW="$MODDIR/raw"
mkdir -p "$RAW"

section_open "HTTP/HTTPS ENUMERATION" >"$RPT"
kv "Target" "$TARGET" >>"$RPT"
kv "Detected ports" "$OPEN_PORTS" >>"$RPT"
hr >>"$RPT"

SCHEMES=()
has_port "$OPEN_PORTS" 80  && SCHEMES+=("http")
has_port "$OPEN_PORTS" 443 && SCHEMES+=("https")
[[ ${#SCHEMES[@]} -eq 0 ]] && SCHEMES=("http")

# Nmap snippet
if [[ -n "${NMAP_TXT:-}" && -f "$NMAP_TXT" ]]; then
  SNIP="$RAW/nmap_http_snippet.txt"
  awk '
    BEGIN{inblock=0}
    /80\/tcp|443\/tcp/ {if(inblock==0) inblock=1}
    inblock==1 {print}
    inblock==1 && /^[0-9]+\/tcp/ && $0 !~ /^(80|443)\/tcp/ {exit}
  ' "$NMAP_TXT" > "$SNIP" || true

  if [[ -s "$SNIP" ]]; then
    echo "Nmap evidence (snippet):" >>"$RPT"
    sed -n '1,220p' "$SNIP" >>"$RPT"
    hr >>"$RPT"

    if grep -Eqi "http-methods:" "$SNIP" && grep -Eqi "\bPUT\b|\bTRACE\b" "$SNIP"; then
      echo "[FINDING] Risky HTTP methods exposed (PUT/TRACE)" >>"$RPT"
      echo "Severity: MEDIUM" >>"$RPT"
      echo "Recommendation: Disable TRACE; restrict PUT/WebDAV unless explicitly required." >>"$RPT"
      hr >>"$RPT"
      [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "HTTP" "medium" \
        "Risky HTTP methods exposed" \
        "Nmap http-methods suggests PUT and/or TRACE enabled." \
        "Disable TRACE; restrict PUT/WebDAV; enforce auth and least privilege."
    fi
  fi
fi

# Wordlist
PATHS="$RAW/paths.txt"
if [[ -n "${WORDLIST:-}" && -f "$WORDLIST" ]]; then
  cp "$WORDLIST" "$PATHS"
else
  cat >"$PATHS" <<EOF
robots.txt
sitemap.xml
admin
login
uploads
backup
test
phpinfo.php
server-status
EOF
fi

for scheme in "${SCHEMES[@]}"; do
  BASE="$scheme://$TARGET"

  echo "Target URL: $BASE" >>"$RPT"
  HDR="$RAW/${scheme}_headers.txt"
  timeout "$TIMEOUT" curl -k -sS -I "$BASE/" >"$HDR" || true

  echo "Response headers (first lines):" >>"$RPT"
  sed -n '1,30p' "$HDR" >>"$RPT"

  missing=()
  [[ "$scheme" == "https" ]] && grep -qi "^Strict-Transport-Security:" "$HDR" || [[ "$scheme" != "https" ]] || missing+=("HSTS")
  grep -qi "^Content-Security-Policy:" "$HDR" || missing+=("CSP")
  grep -qi "^X-Frame-Options:" "$HDR" || missing+=("X-Frame-Options")
  grep -qi "^X-Content-Type-Options:" "$HDR" || missing+=("X-Content-Type-Options")

  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "[FINDING] Missing common security headers: ${missing[*]}" >>"$RPT"
    echo "Severity: LOW" >>"$RPT"
    echo "Recommendation: Configure headers at web server/app (CSP/HSTS/XFO/XCTO)." >>"$RPT"
    [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "HTTP" "low" \
      "Missing common security headers" \
      "Missing: ${missing[*]} from response headers." \
      "Add recommended security headers suitable for the application."
  fi

  hr >>"$RPT"
  echo "Path checks (rate-limited, non-intrusive):" >>"$RPT"
  OUT="$RAW/${scheme}_paths_scan.txt"
  : >"$OUT"

  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    p="${p#/}"
    code="$(timeout "$TIMEOUT" curl -k -sS -o /dev/null -w "%{http_code}" "$BASE/$p" || echo "000")"
    printf "  %-24s -> %s\n" "/$p" "$code" | tee -a "$OUT" >>"$RPT"
    sleep 0.08
  done < "$PATHS"

  hr >>"$RPT"
done

echo "Note: Toolkit does NOT attempt exploitation or intrusive payloads." >>"$RPT"
