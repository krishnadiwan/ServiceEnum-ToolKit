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

section_open "SSH ENUMERATION" >"$RPT"
kv "Target" "$TARGET" >>"$RPT"
kv "Port" "22/tcp" >>"$RPT"
hr >>"$RPT"

# -------------------- Nmap snippet + weak algo heuristic --------------------
if [[ -n "${NMAP_TXT:-}" && -f "$NMAP_TXT" ]]; then
  SNIP="$RAW/nmap_ssh_snippet.txt"
  awk '
    BEGIN{inblock=0}
    /^22\/tcp/ {inblock=1}
    inblock==1 {print}
    inblock==1 && /^[0-9]+\/tcp/ && $0 !~ /^22\/tcp/ {exit}
  ' "$NMAP_TXT" >"$SNIP" 2>/dev/null || true

  if [[ -s "$SNIP" ]]; then
    echo "Nmap evidence (snippet):" >>"$RPT"
    sed -n '1,160p' "$SNIP" >>"$RPT"
    hr >>"$RPT"

    if grep -Eqi "ssh2-enum-algos:" "$SNIP" && grep -Eqi "diffie-hellman-group1-sha1|ssh-rsa|3des-cbc" "$SNIP"; then
      echo "[FINDING] SSH supports legacy/weak algorithms" >>"$RPT"
      echo "Severity: MEDIUM" >>"$RPT"
      echo "Recommendation: Disable legacy algorithms; enforce modern KEX/ciphers/MACs." >>"$RPT"
      hr >>"$RPT"
      [[ "$JSON" -eq 1 ]] && json_add_finding "$REPORT_JSON" "SSH" "medium" \
        "Legacy/weak SSH algorithms detected" \
        "ssh2-enum-algos includes legacy algorithms (group1-sha1 / ssh-rsa / 3des-cbc)." \
        "Disable legacy algorithms; enforce modern crypto; keep OpenSSH updated."
    fi
  fi
fi

# -------------------- Banner grab (safe) --------------------
BANNER="$RAW/banner.txt"
timeout "$TIMEOUT" bash -c "echo | nc -nv $TARGET 22" >"$BANNER" 2>&1 || true
echo "Banner (best-effort):" >>"$RPT"
grep -E "SSH-|OpenSSH" -m 1 "$BANNER" >>"$RPT" || sed -n '1,12p' "$BANNER" >>"$RPT"
hr >>"$RPT"

# -------------------- Host keys (safe) --------------------
if command -v ssh-keyscan >/dev/null 2>&1; then
  KEYSCAN="$RAW/hostkeys.txt"
  timeout "$TIMEOUT" ssh-keyscan -T 5 "$TARGET" >"$KEYSCAN" 2>/dev/null || true
  if [[ -s "$KEYSCAN" ]]; then
    echo "Host keys (ssh-keyscan snippet):" >>"$RPT"
    sed -n '1,5p' "$KEYSCAN" >>"$RPT"
  else
    echo "Host keys: Not retrieved." >>"$RPT"
  fi
else
  echo "ssh-keyscan: Not installed." >>"$RPT"
fi

hr >>"$RPT"

# -------------------- No-auth (none) login check (safe, no passwords) --------------------
# This checks a rare but critical misconfiguration where SSH allows "none" authentication.
# No password, no key, no brute forcing. Expected result is denial.
if command -v ssh >/dev/null 2>&1; then
  NOAUTH_LOG="$RAW/noauth_check.log"

  timeout "$TIMEOUT" ssh \
    -o BatchMode=yes \
    -o PreferredAuthentications=none \
    -o PubkeyAuthentication=no \
    -o PasswordAuthentication=no \
    -o KbdInteractiveAuthentication=no \
    -o ChallengeResponseAuthentication=no \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout="$TIMEOUT" \
    "test@$TARGET" "exit" \
    >"$NOAUTH_LOG" 2>&1 || true

  if grep -Eqi "Authentication succeeded|Welcome|Last login|Authenticated to" "$NOAUTH_LOG"; then
    echo "[FINDING] SSH allows login without authentication (none auth) — critical misconfiguration" >>"$RPT"
    echo "Severity: CRITICAL" >>"$RPT"
    echo "Evidence: SSH client indicates authentication success without password/keys." >>"$RPT"
    echo "Recommendation: Review sshd_config (AuthenticationMethods), PAM, and any custom auth hooks; ensure none-auth is not allowed." >>"$RPT"
    hr >>"$RPT"

    if [[ "$JSON" -eq 1 ]]; then
      json_add_finding "$REPORT_JSON" "SSH" "critical" \
        "SSH no-auth (none) login allowed" \
        "SSH appeared to authenticate without password/keys using PreferredAuthentications=none." \
        "Fix sshd_config/PAM/custom auth; enforce proper AuthenticationMethods; disable unintended no-auth access."
    fi
  else
    echo "No-auth (none) login: Not allowed (expected)." >>"$RPT"
    # Short evidence snippet for debugging, if present
    grep -E "Permission denied|Authentications that can continue|denied|no supported authentication methods" -m 2 "$NOAUTH_LOG" >>"$RPT" || true
    hr >>"$RPT"
  fi
else
  echo "ssh client not installed (cannot run no-auth check)." >>"$RPT"
  hr >>"$RPT"
fi

echo "Note: No password testing performed (enumeration only)." >>"$RPT"
