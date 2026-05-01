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

section_open "SMB ENUMERATION" >"$RPT"
kv "Target" "$TARGET" >>"$RPT"
kv "Ports" "139/445" >>"$RPT"
hr >>"$RPT"

if [[ -n "${NMAP_TXT:-}" && -f "$NMAP_TXT" ]]; then
  SNIP="$RAW/nmap_smb_snippet.txt"
  awk '
    BEGIN{inblock=0}
    /139\/tcp|445\/tcp/ {if(inblock==0) inblock=1}
    inblock==1 {print}
    inblock==1 && /^[0-9]+\/tcp/ && $0 !~ /^(139|445)\/tcp/ {exit}
  ' "$NMAP_TXT" > "$SNIP" || true

  if [[ -s "$SNIP" ]]; then
    echo "Nmap evidence (snippet):" >>"$RPT"
    sed -n '1,180p' "$SNIP" >>"$RPT"
    hr >>"$RPT"
  fi

  if grep -Eqi "message_signing: disabled|signing: disabled|enabled but not required|not required" "$SNIP" 2>/dev/null; then
    echo "[FINDING] SMB signing not enforced" >>"$RPT"
    echo "Severity: MEDIUM" >>"$RPT"
    echo "Recommendation: Require SMB signing where feasible; restrict SMB to trusted networks." >>"$RPT"
    hr >>"$RPT"
    [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "SMB" "medium" \
      "SMB signing not enforced" \
      "Nmap smb-security-mode/smb2-security-mode indicates signing not required/disabled." \
      "Require SMB signing where possible; limit SMB exposure; harden permissions."
  fi

  if grep -Eqi "smb-enum-shares:" "$SNIP" && grep -Eqi "READ|WRITE|Anonymous|Guest|everyone" "$SNIP"; then
    echo "[FINDING] SMB shares may be accessible/listable to guest/anonymous" >>"$RPT"
    echo "Severity: HIGH" >>"$RPT"
    echo "Recommendation: Disable guest; enforce authentication; review and tighten share ACLs." >>"$RPT"
    hr >>"$RPT"
    [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "SMB" "high" \
      "SMB guest/anonymous share exposure suspected" \
      "Nmap smb-enum-shares suggests shares/permissions visible to unauthenticated users." \
      "Disable guest; enforce auth; restrict shares; review permissions."
  fi
fi

if command -v smbclient >/dev/null 2>&1; then
  LIST="$RAW/smbclient_list.txt"
  timeout "$TIMEOUT" smbclient -L "//$TARGET" -N >"$LIST" 2>&1 || true

  if grep -qi "Sharename" "$LIST"; then
    echo "[FINDING] Anonymous SMB share listing allowed (smbclient -L -N succeeded)" >>"$RPT"
    echo "Severity: HIGH" >>"$RPT"
    echo "Shares (snippet):" >>"$RPT"
    sed -n '1,140p' "$LIST" >>"$RPT"
    echo "Recommendation: Disable guest listing; require auth; limit SMB to LAN/VPN." >>"$RPT"
    [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "SMB" "high" \
      "Anonymous SMB share listing allowed" \
      "smbclient -L returned shares without credentials." \
      "Disable guest/anon listing; enforce auth; restrict SMB exposure."
  else
    echo "Anonymous SMB share listing: Not confirmed." >>"$RPT"
    sed -n '1,30p' "$LIST" >>"$RPT"
  fi
else
  echo "[WARN] smbclient not installed. Install: sudo apt-get install smbclient" >>"$RPT"
fi
