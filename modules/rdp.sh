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

section_open "RDP ENUMERATION" >"$RPT"
kv "Target" "$TARGET" >>"$RPT"
kv "Port" "3389/tcp" >>"$RPT"
hr >>"$RPT"

if [[ -n "${NMAP_TXT:-}" && -f "$NMAP_TXT" ]]; then
  SNIP="$RAW/nmap_rdp_snippet.txt"
  awk '
    BEGIN{inblock=0}
    /3389\/tcp/ {inblock=1}
    inblock==1 {print}
    inblock==1 && /^[0-9]+\/tcp/ && $0 !~ /^3389\/tcp/ {exit}
  ' "$NMAP_TXT" > "$SNIP" || true

  if [[ -s "$SNIP" ]]; then
    echo "Nmap evidence (snippet):" >>"$RPT"
    sed -n '1,200p' "$SNIP" >>"$RPT"
    hr >>"$RPT"

    if grep -Eqi "rdp-enum-encryption:" "$SNIP" && grep -Eqi "RC4|40-bit|56-bit|Low" "$SNIP"; then
      echo "[FINDING] RDP encryption appears weak/legacy" >>"$RPT"
      echo "Severity: MEDIUM" >>"$RPT"
      echo "Recommendation: Enforce NLA/TLS + strong encryption; restrict RDP exposure." >>"$RPT"
      [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "RDP" "medium" \
        "Weak/legacy RDP encryption indicated" \
        "rdp-enum-encryption suggests legacy/low encryption settings." \
        "Enable NLA/TLS; enforce strong encryption; restrict to VPN/jump host."
    fi
  fi
fi

if command -v openssl >/dev/null 2>&1; then
  CERT="$RAW/tls_cert.txt"
  timeout "$TIMEOUT" bash -c "echo | openssl s_client -connect $TARGET:3389 -servername $TARGET -showcerts" >"$CERT" 2>&1 || true
  if grep -qi "BEGIN CERTIFICATE" "$CERT"; then
    echo "TLS certificate (snippet):" >>"$RPT"
    grep -E "subject=|issuer=|Verify return code" -m 6 "$CERT" >>"$RPT" || true
  else
    echo "TLS certificate: Not confirmed (could be blocked or non-TLS negotiation)." >>"$RPT"
  fi
else
  echo "openssl: Not installed." >>"$RPT"
fi

hr >>"$RPT"
echo "Note: No password testing performed." >>"$RPT"
