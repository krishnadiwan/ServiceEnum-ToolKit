#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$ROOT_DIR/lib/utils.sh"

TARGET=""

MODE="fast"     # fast | deep
JSON=0
HTML=0
THREADS=4
TIMEOUT=10
WORDLIST="$ROOT_DIR/wordlists/small.txt"
PORTS_FAST="21,22,80,139,445,873,3389,443"
TOP_PORTS=2000

NO_PARALLEL=0
ONLY_LIST=""     # e.g. "http,smb"
SILENT=0
VERBOSE=0

usage() {
  cat <<EOF
Usage: $0 <IP> [--fast|--deep] [--json] [--html] [--threads N] [--timeout SEC] [--wordlist FILE]
             [--no-parallel] [--only ftp,ssh,http,smb,rsync,rdp] [--silent|--verbose]

Examples:
  $0 192.168.56.101 --fast --json
  $0 192.168.56.101 --deep --json --html --threads 6
  $0 10.10.10.10 --only http,smb --no-parallel --verbose
  $0 10.10.10.10 --only ssh --silent
EOF
  exit 0
}

# Parse arguments first
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      ;;
    --fast)
      MODE="fast"
      ;;
    --deep)
      MODE="deep"
      ;;
    --json)
      JSON=1
      ;;
    --html)
      HTML=1
      ;;
    --threads)
      [[ $# -lt 2 ]] && { err "--threads requires a value"; exit 1; }
      THREADS="$2"
      shift
      ;;
    --timeout)
      [[ $# -lt 2 ]] && { err "--timeout requires a value"; exit 1; }
      TIMEOUT="$2"
      shift
      ;;
    --wordlist)
      [[ $# -lt 2 ]] && { err "--wordlist requires a file path"; exit 1; }
      WORDLIST="$2"
      shift
      ;;
    --no-parallel)
      NO_PARALLEL=1
      ;;
    --only)
      [[ $# -lt 2 ]] && { err "--only requires a comma-separated module list"; exit 1; }
      ONLY_LIST="$2"
      shift
      ;;
    --silent)
      SILENT=1
      VERBOSE=0
      ;;
    --verbose)
      VERBOSE=1
      SILENT=0
      ;;
    --*)
      err "Unknown option: $1"
      exit 1
      ;;
    *)
      if [[ -z "$TARGET" ]]; then
        TARGET="$1"
      else
        err "Unexpected extra argument: $1"
        exit 1
      fi
      ;;
  esac
  shift
done

[[ -z "$TARGET" ]] && usage

require_cmd nmap awk sed grep wc date

if [[ -n "${WORDLIST:-}" && ! -f "$WORDLIST" ]]; then
  warn "Wordlist not found: $WORDLIST (HTTP will fallback to built-in list)." >/dev/null || true
fi

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUTDIR="$ROOT_DIR/reports/$TARGET/$TIMESTAMP"
mkdir -p "$OUTDIR"

REPORT_TXT="$OUTDIR/report.txt"
REPORT_JSON="$OUTDIR/report.json"
REPORT_HTML="$OUTDIR/report.html"

say() {
  # Console logger controlled by --silent/--verbose
  # say <level> <message>
  local lvl="$1"; shift
  if [[ "$SILENT" -eq 1 ]]; then
    return 0
  fi
  case "$lvl" in
    info) log "$@" ;;
    ok) ok "$@" ;;
    warn) warn "$@" ;;
    err) err "$@" ;;
    *)
      log "$lvl $*"
      ;;
  esac
}

# Validate ONLY list (if provided)
normalize_only_list() {
  local in="$1"
  [[ -z "$in" ]] && { echo ""; return; }
  # lower, remove spaces
  in="$(echo "$in" | tr '[:upper:]' '[:lower:]' | tr -d ' ')"
  # Validate tokens
  local valid="ftp ssh http smb rsync rdp"
  IFS=',' read -r -a items <<<"$in"
  local out=()
  local it
  for it in "${items[@]}"; do
    [[ -z "$it" ]] && continue
    if [[ " $valid " == *" $it "* ]]; then
      out+=("$it")
    else
      err "Invalid module in --only: '$it' (valid: ftp,ssh,http,smb,rsync,rdp)"
      exit 1
    fi
  done
  (IFS=,; echo "${out[*]}")
}

ONLY_LIST="$(normalize_only_list "$ONLY_LIST")"

module_selected() {
  # module_selected <name>
  local name="$1"
  [[ -z "$ONLY_LIST" ]] && return 0
  [[ ",$ONLY_LIST," == *",$name,"* ]]
}

# Header
{
  banner
  kv "Generated" "$(ts)"
  kv "Target" "$TARGET"
  kv "Mode" "$MODE"
  kv "Threads" "$THREADS"
  kv "Timeout" "${TIMEOUT}s"
  kv "No-parallel" "$NO_PARALLEL"
  kv "Only" "${ONLY_LIST:-ALL}"
  kv "Console" "$( [[ $SILENT -eq 1 ]] && echo silent || ( [[ $VERBOSE -eq 1 ]] && echo verbose || echo normal ) )"
  kv "Outputs" "TXT$( [[ $JSON -eq 1 ]] && echo ', JSON' )$( [[ $HTML -eq 1 ]] && echo ', HTML' )"
  hr
} >"$REPORT_TXT"

if [[ $JSON -eq 1 ]]; then
  require_cmd jq
  json_init "$REPORT_JSON" "$TARGET" "$TIMESTAMP"
fi

# -------------------- Phase 1: Discovery --------------------
{
  section_open "PHASE 1 — DISCOVERY"
  echo "Running discovery scan to identify open ports in scope."
} >>"$REPORT_TXT"
say info "Phase 1: Discovery scan..."

NMAP_GNMAP1="$OUTDIR/nmap_discovery.gnmap"
NMAP_XML1="$OUTDIR/nmap_discovery.xml"

if [[ "$MODE" == "deep" ]]; then
  nmap -sS -Pn --top-ports "$TOP_PORTS" -oG "$NMAP_GNMAP1" -oX "$NMAP_XML1" "$TARGET" >/dev/null
else
  nmap -sS -Pn -p "$PORTS_FAST" -oG "$NMAP_GNMAP1" -oX "$NMAP_XML1" "$TARGET" >/dev/null
fi

OPEN_PORTS="$(parse_open_ports "$NMAP_GNMAP1" || true)"
OPEN_PORTS="${OPEN_PORTS//[[:space:]]/}"

if [[ -z "$OPEN_PORTS" ]]; then
  {
    warn "No open ports found in scan scope."
    kv "Report" "$OUTDIR"
  } >>"$REPORT_TXT"
  say warn "No open ports found."
  exit 0
fi

{
  ok "Open ports discovered."
  kv "Open ports" "$OPEN_PORTS"
} >>"$REPORT_TXT"
say ok "Open ports: $OPEN_PORTS"

# -------------------- Phase 2: Service + Safe NSE --------------------
{
  section_open "PHASE 2 — SERVICE/VERSION + SAFE NSE"
  echo "Running service/version detection and safe NSE scripts only on discovered ports."
} >>"$REPORT_TXT"
say info "Phase 2: Service/version + safe NSE..."

NMAP_XML2="$OUTDIR/nmap_services.xml"
NMAP_TXT2="$OUTDIR/nmap_services.txt"

script_exists() { [[ -f "/usr/share/nmap/scripts/$1.nse" || -f "/usr/share/nmap/scripts/$1" ]]; }

declare -a WANT=()
has_port "$OPEN_PORTS" 21   && WANT+=("ftp-anon" "ftp-syst" "ftp-bounce")
has_port "$OPEN_PORTS" 22   && WANT+=("ssh2-enum-algos" "ssh-hostkey")
( has_port "$OPEN_PORTS" 80 || has_port "$OPEN_PORTS" 443 ) && WANT+=("http-title" "http-server-header" "http-security-headers" "http-methods" "http-robots.txt")
( has_port "$OPEN_PORTS" 139 || has_port "$OPEN_PORTS" 445 ) && WANT+=("smb-os-discovery" "smb-security-mode" "smb2-security-mode" "smb-enum-shares")
has_port "$OPEN_PORTS" 3389 && WANT+=("rdp-enum-encryption" "rdp-ntlm-info")

declare -a SCRIPTS=()
for s in "${WANT[@]}"; do
  script_exists "$s" && SCRIPTS+=("$s") || true
done

SCRIPT_ARG=""
if [[ ${#SCRIPTS[@]} -gt 0 ]]; then
  SCRIPT_ARG="--script $(IFS=,; echo "${SCRIPTS[*]}")"
fi

set +e
nmap -sS -sV -Pn -p "$OPEN_PORTS" --version-light $SCRIPT_ARG -oX "$NMAP_XML2" -oN "$NMAP_TXT2" "$TARGET" >/dev/null
NMAP_RC=$?
set -e
[[ $NMAP_RC -ne 0 ]] && { warn "Nmap phase 2 returned code $NMAP_RC (continuing)."; } >>"$REPORT_TXT"

{
  echo
  echo "[Nmap service summary — first 220 lines]"
  sed -n '1,220p' "$NMAP_TXT2"
} >>"$REPORT_TXT"

# -------------------- Phase 3: Modules (isolated outputs) --------------------
{
  section_open "PHASE 3 — SERVICE ENUMERATION MODULES"
  echo "Each module writes to its own report file, then the main report is merged in a fixed order (no overlaps)."
} >>"$REPORT_TXT"

MODULES_DIR="$OUTDIR/modules"
mkdir -p "$MODULES_DIR"

run_module() {
  local script="$1"
  local name="${script%.sh}"
  local moddir="$MODULES_DIR/$name"
  mkdir -p "$moddir"

  if [[ ! -x "$ROOT_DIR/modules/$script" ]]; then
    warn "Missing or not executable module: $script" >>"$REPORT_TXT"
    say warn "Module missing: $name"
    return 0
  fi

  say info "Running module: $name"
  if [[ "$VERBOSE" -eq 1 ]]; then
    "$ROOT_DIR/modules/$script" \
      "$TARGET" "$moddir" \
      "$REPORT_JSON" "$JSON" \
      "$TIMEOUT" "$WORDLIST" "$OPEN_PORTS" "$NMAP_XML2" "$NMAP_TXT2" \
      >"$moddir/stdout.log" 2> >(tee "$moddir/stderr.log" >&2)
  else
    "$ROOT_DIR/modules/$script" \
      "$TARGET" "$moddir" \
      "$REPORT_JSON" "$JSON" \
      "$TIMEOUT" "$WORDLIST" "$OPEN_PORTS" "$NMAP_XML2" "$NMAP_TXT2" \
      >"$moddir/stdout.log" 2>"$moddir/stderr.log"
  fi

  say ok "Completed module: $name"
}

run_module_bg() {
  local script="$1"
  local name="${script%.sh}"
  local moddir="$MODULES_DIR/$name"
  mkdir -p "$moddir"

  if [[ ! -x "$ROOT_DIR/modules/$script" ]]; then
    warn "Missing or not executable module: $script" >>"$REPORT_TXT"
    say warn "Module missing: $name"
    return 0
  fi

  "$ROOT_DIR/modules/$script" \
    "$TARGET" "$moddir" \
    "$REPORT_JSON" "$JSON" \
    "$TIMEOUT" "$WORDLIST" "$OPEN_PORTS" "$NMAP_XML2" "$NMAP_TXT2" \
    >"$moddir/stdout.log" 2>"$moddir/stderr.log" &
}

wait_for_slot() {
  while [[ "$(jobs -rp | wc -l | tr -d ' ')" -ge "$THREADS" ]]; do
    sleep 0.15
  done
}

declare -a TO_RUN=()
declare -a ORDER=("ftp" "ssh" "http" "smb" "rsync" "rdp")

if module_selected "ftp"  && has_port "$OPEN_PORTS" 21; then TO_RUN+=("ftp.sh"); fi
if module_selected "ssh"  && has_port "$OPEN_PORTS" 22; then TO_RUN+=("ssh.sh"); fi
if module_selected "http" && ( has_port "$OPEN_PORTS" 80 || has_port "$OPEN_PORTS" 443 ); then TO_RUN+=("http.sh"); fi
if module_selected "smb"  && ( has_port "$OPEN_PORTS" 139 || has_port "$OPEN_PORTS" 445 ); then TO_RUN+=("smb.sh"); fi
if module_selected "rsync" && has_port "$OPEN_PORTS" 873; then TO_RUN+=("rsync.sh"); fi
if module_selected "rdp"  && has_port "$OPEN_PORTS" 3389; then TO_RUN+=("rdp.sh"); fi

if [[ ${#TO_RUN[@]} -eq 0 ]]; then
  {
    warn "No modules selected/runnable for discovered ports."
    kv "Selected (--only)" "${ONLY_LIST:-ALL}"
    kv "Open ports" "$OPEN_PORTS"
  } >>"$REPORT_TXT"
  say warn "No modules to run (check ports or --only)."
else
  if [[ "$NO_PARALLEL" -eq 1 ]]; then
    say info "Module execution: sequential (--no-parallel)"
    for m in "${TO_RUN[@]}"; do
      run_module "$m"
    done
  else
    say info "Module execution: parallel (threads=$THREADS)"
    for m in "${TO_RUN[@]}"; do
      wait_for_slot
      run_module_bg "$m"
    done
    wait || true
    say ok "All modules finished."
  fi
fi

merge_module() {
  local name="$1"
  local rpt="$MODULES_DIR/$name/report.txt"
  if [[ -s "$rpt" ]]; then
    {
      echo
      section_open "MODULE — ${name^^}"
      cat "$rpt"
    } >>"$REPORT_TXT"
  fi
}

for name in "${ORDER[@]}"; do
  if [[ -d "$MODULES_DIR/$name" ]]; then
    merge_module "$name"
  fi
done

{
  echo
  section_open "DONE"
  ok "Report generated successfully."
  kv "Output directory" "$OUTDIR"
  kv "TXT report" "$REPORT_TXT"
  [[ $JSON -eq 1 ]] && kv "JSON report" "$REPORT_JSON"
} >>"$REPORT_TXT"

if [[ $HTML -eq 1 ]]; then
  gen_html_report "$REPORT_TXT" "$REPORT_HTML" "$TARGET" "$TIMESTAMP"
  echo "HTML: $REPORT_HTML" >>"$REPORT_TXT"
fi

say ok "Done. Report saved: $REPORT_TXT"
