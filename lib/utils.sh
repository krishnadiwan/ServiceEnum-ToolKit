#!/usr/bin/env bash
set -euo pipefail

# ============================================================
#  ServiceEnum-ToolKit Utility Library
# ============================================================

# -------- Formatting (auto-disable colors if not TTY) --------
_is_tty=0
[[ -t 1 ]] && _is_tty=1

if [[ $_is_tty -eq 1 ]]; then
  C_RESET=$'\033[0m'
  C_DIM=$'\033[2m'
  C_BOLD=$'\033[1m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'
else
  C_RESET='' 
  C_DIM='' 
  C_BOLD='' 
  C_RED='' 
  C_GREEN='' 
  C_YELLOW='' 
  C_BLUE=''
fi

# -------- Horizontal Rule --------
hr() { 
  printf "%s\n" "------------------------------------------------------------"
}

# -------- Banner (Figlet Style) --------
banner() {
  cat <<'EOF'
 ____                  _          _____                       
/ ___|  ___ _ ____   _(_) ___ ___| ____|_ __  _   _ _ __ ___  
\___ \ / _ \ '__\ \ / / |/ __/ _ \  _| | '_ \| | | | '_ ` _ \ 
 ___) |  __/ |   \ V /| | (_|  __/ |___| | | | |_| | | | | | |
|____/ \___|_|    \_/ |_|\___\___|_____|_| |_|\__,_|_| |_| |_|
EOF
}

# -------- Timestamp --------
ts() { 
  date +"%Y-%m-%d %H:%M:%S"
}

# -------- Logging Helpers --------
log()  { echo -e "${C_BLUE}[INFO]${C_RESET} $*"; }
ok()   { echo -e "${C_GREEN}[OK]${C_RESET}   $*"; }
warn() { echo -e "${C_YELLOW}[WARN]${C_RESET} $*"; }
err()  { echo -e "${C_RED}[ERR]${C_RESET}  $*"; }

# -------- Dependency Checker --------
require_cmd() {
  local c
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || { 
      err "Missing dependency: $c"
      exit 1
    }
  done
}

# ============================================================
#  Parsing Helpers
# ============================================================

# Parse open ports from .gnmap
# Output: comma-separated list (21,22,80)
parse_open_ports() {
  local gnmap="$1"

  awk '
    /Ports:/{
      split($0,a,"Ports:")
      gsub(/ /,"",a[2])
      n=split(a[2],p,",")
      for(i=1;i<=n;i++){
        split(p[i],f,"/")
        if(f[2]=="open") ports[f[1]]=1
      }
    }
    END{
      first=1
      for (k in ports){
        if(!first) printf ","
        printf "%s", k
        first=0
      }
      printf "\n"
    }
  ' "$gnmap" 2>/dev/null | tr -d ' ' || true
}

# Check if specific port is in list
has_port() {
  local open_ports="$1"
  local p="$2"
  [[ ",$open_ports," == *",$p,"* ]]
}

# ============================================================
#  Report Formatting Helpers
# ============================================================

section_open() {
  local title="$1"
  hr
  echo -e "${C_BOLD}${title}${C_RESET}"
  hr
}

# Key-value aligned output
kv() {
  local key="$1"; shift
  printf "%-20s : %s\n" "$key" "$*"
}

# ============================================================
#  JSON Helpers (requires jq)
# ============================================================

json_init() {
  local file="$1"
  local target="$2"
  local timestamp="$3"

  cat >"$file" <<EOF
{
  "target": "$(printf "%s" "$target")",
  "timestamp": "$(printf "%s" "$timestamp")",
  "findings": []
}
EOF
}

json_add_finding() {
  local json_file="$1"
  local service="$2"
  local severity="$3"
  local title="$4"
  local evidence="$5"
  local recommendation="$6"

  local tmp
  tmp="$(mktemp)"

  jq --arg service "$service" \
     --arg severity "$severity" \
     --arg title "$title" \
     --arg evidence "$evidence" \
     --arg recommendation "$recommendation" \
     '.findings += [{
        service:$service,
        severity:$severity,
        title:$title,
        evidence:$evidence,
        recommendation:$recommendation
     }]' "$json_file" >"$tmp" && mv "$tmp" "$json_file"
}

# ============================================================
#  HTML Report Generator
# ============================================================

gen_html_report() {
  local report_txt="$1"
  local report_html="$2"
  local target="$3"
  local timestamp="$4"

  {
    echo "<html><head>"
    echo "<meta charset='utf-8'>"
    echo "<title>ServiceEnum-ToolKit Report</title>"
    echo "<style>"
    echo "body { font-family: monospace; background:#111; color:#eee; }"
    echo "h2 { color:#4CAF50; }"
    echo "pre { white-space: pre-wrap; }"
    echo "</style>"
    echo "</head><body>"
    echo "<h2>ServiceEnum-ToolKit Report</h2>"
    echo "<p><b>Target:</b> ${target}<br><b>Timestamp:</b> ${timestamp}</p>"
    echo "<hr>"
    echo "<pre>"
    sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' "$report_txt"
    echo "</pre>"
    echo "</body></html>"
  } >"$report_html"
}
