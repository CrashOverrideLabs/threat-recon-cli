#!/usr/bin/env bash
# =============================================================================
# osint.sh — IP / Domain OSINT Recon
# https://github.com/yourusername/osint.sh
#
# Usage:  ./osint.sh [options] <ip-address|domain>
#         ./osint.sh --setup        # configure API keys
#         ./osint.sh --demo         # test with sample data
#         ./osint.sh --help         # full usage
#
# Free data sources (no key required):
#   ipinfo.io            — geolocation, ASN, org, privacy flags
#   ip-api.com           — VPN/proxy/hosting/mobile detection
#   ipapi.is             — VPN provider name, abuser flag
#   proxycheck.io        — VPN provider name (residential exit node detection)
#   internetdb.shodan.io — open ports, CVEs, tags
#   rdap / whois         — domain registration, registrar, expiry
#   crt.sh               — certificate transparency, subdomain enumeration
#   dig                  — DNS records (local resolver)
#
# Optional API keys — store in ~/.osint_keys (see --setup or .osint_keys.example):
#   ABUSEIPDB_KEY    — https://www.abuseipdb.com/register      (free, 1k/day)
#   VIRUSTOTAL_KEY   — https://www.virustotal.com/gui/join-us   (free, 4/min)
#   PROXYCHECK_KEY   — https://proxycheck.io                    (free, 1k/day)
#
# Requirements: bash 3.2+, curl, dig, python3
# Optional:     nmap (active scanning), jq (faster JSON parsing)
#
# License: MIT
# =============================================================================

set -uo pipefail

# ── safe key loader — parse only, never exec ──────────────────────────────────
load_keys_file() {
    local keyfile="$1"
    [[ ! -f "$keyfile" ]] && return 0
    while IFS='=' read -r key value; do
        key="${key%%[[:space:]]*}"
        value="${value#\"}"; value="${value%\"}"
        value="${value#\'}"; value="${value%\'}"
        [[ -z "$key" || "$key" =~ ^# ]] && continue
        case "$key" in
            ABUSEIPDB_KEY|VIRUSTOTAL_KEY|PROXYCHECK_KEY)
                printf -v "$key" '%s' "$value" ;;
        esac
    done < "$keyfile"
}
ABUSEIPDB_KEY="${ABUSEIPDB_KEY:-}"
VIRUSTOTAL_KEY="${VIRUSTOTAL_KEY:-}"
PROXYCHECK_KEY="${PROXYCHECK_KEY:-}"
load_keys_file "$(dirname "$0")/.osint_keys"
load_keys_file "$HOME/.osint_keys"

# ── colours ───────────────────────────────────────────────────────────────────
RED=$'\033[0;31m'        # Malicious / Critical
YELLOW=$'\033[1;33m'     # Suspicious / Medium Risk
GREEN=$'\033[0;32m'      # Positive / Trust
CYAN=$'\033[0;36m'       # Categories / Labels
WHITE=$'\033[1;37m'      # Important Values
GRAY=$'\033[38;5;245m'   # Secondary Details
STEEL=$'\033[38;5;110m'  # Raw Evidence / Logs
ORANGE=$'\033[38;5;214m' # Warnings
BOLD=$'\033[1m'
DIM=$'\033[2m'
RESET=$'\033[0m'

# ── progress ──────────────────────────────────────────────────────────────────
PROGRESS_STEP=0
PROGRESS_TOTAL=9
NO_PROGRESS=0

progress() {
    (( NO_PROGRESS == 1 )) && return 0
    local label="$1"
    PROGRESS_STEP=$(( PROGRESS_STEP + 1 ))
    local pct=$(( PROGRESS_STEP * 100 / PROGRESS_TOTAL ))
    local filled=$(( PROGRESS_STEP * 30 / PROGRESS_TOTAL ))
    local empty=$(( 30 - filled ))
    local bar="" i
    for (( i=0; i<filled; i++ )); do bar="${bar}█"; done
    for (( i=0; i<empty;  i++ )); do bar="${bar}░"; done
    printf "\r  ${CYAN}[${bar}]${RESET} %3d%%  ${GRAY}%-38s${RESET}" "$pct" "$label" >&2
}

progress_done() {
    (( NO_PROGRESS == 1 )) && return 0
    printf "\r  ${GREEN}[██████████████████████████████]${RESET} 100%%  ${GRAY}%-38s${RESET}\n\n" "Complete" >&2
}

# ── output helpers ────────────────────────────────────────────────────────────
section()     { echo -e "\n${BOLD}${WHITE}▌ $*${RESET}"; echo -e "  ${GRAY}$(printf '─%.0s' {1..58})${RESET}"; }
field()       { printf "  ${GRAY}%-26s${RESET} ${WHITE}%s${RESET}\n" "$1" "$2"; }
field_color() { printf "  ${GRAY}%-26s${RESET} %b\n" "$1" "$2"; }
bullet()      { echo -e "  ${CYAN}•${RESET} $*"; }
risk()        { echo -e "  ${RED}⚑${RESET}  ${RED}$*${RESET}"; }
good()        { echo -e "  ${GREEN}✔${RESET}  $*"; }
warn_line()   { echo -e "  ${YELLOW}⚠${RESET}   ${YELLOW}$*${RESET}"; }
sep()         { echo -e "\n  ${GRAY}$(printf '─%.0s' {1..60})${RESET}"; }

# ── dependency check ──────────────────────────────────────────────────────────
need() { command -v "$1" &>/dev/null || { echo "Missing dependency: $1"; exit 1; }; }

# ── CLI args ──────────────────────────────────────────────────────────────────
ACTIVE_SCAN=0
UDP_SCAN=0
VERBOSE=0
DEMO_MODE=0
SETUP_MODE=0
NO_COLOR=0
JSON_OUT=0
OUTPUT_FILE=""
ASSUME_YES=0
NO_CACHE=0
TARGET=""
PORT_LIST="21,22,23,25,53,80,110,143,443,445,465,587,993,1433,3306,3389,5432,6379,8080,8443,9200,27017"
UDP_PORT_LIST="53,123,161,162,500,1194,1900,4500,5060,11211"
CACHE_TTL=3600

usage() {
    cat << 'USAGE'

  ╔══════════════════════════════════════════════════════════════╗
  ║  osint.sh — IP / Domain OSINT Recon                          ║
  ╚══════════════════════════════════════════════════════════════╝

  USAGE
    ./osint.sh [options] <ip-address|domain>

  DESCRIPTION
    Passive and active OSINT recon for IP addresses and domains.
    All API calls run in parallel. Results cached (1hr TTL).

  SCAN MODES
    Passive (default)  — queries public APIs only, no target contact
    Active TCP         — TCP port probes (--active-scan, requires auth)
    Active UDP         — UDP probes (--udp-scan, requires nmap + sudo)

  OPTIONS
    Scanning:
      --active-scan          TCP port scan (requires authorization)
      --udp-scan             UDP port scan (requires nmap + sudo)
      --ports=LIST           Override TCP port list  e.g. 80,443,8080
      --udp-ports=LIST       Override UDP port list
      -y, --yes              Skip authorization prompt

    Output:
      --output=FILE          Save plain-text copy to FILE
      --json                 Machine-readable JSON output
      --no-color             Strip ANSI color codes
      --no-progress          Hide progress bar
      --verbose              Show confidence drivers + raw log samples

    Performance:
      --no-cache             Bypass cache, always re-query all APIs
      --demo                 Run with sample data (no API calls needed)
      --setup                Interactive API key setup wizard

    General:
      -h, --help             Show this help

  API KEYS  (~/.osint_keys or .osint_keys in script dir)
    ABUSEIPDB_KEY=your_key    https://www.abuseipdb.com/register
    VIRUSTOTAL_KEY=your_key   https://www.virustotal.com/gui/join-us
    PROXYCHECK_KEY=your_key   https://proxycheck.io (optional)

  EXAMPLES
    ./osint.sh 8.8.8.8
    ./osint.sh suspicious-domain.ru
    ./osint.sh --active-scan --udp-scan -y 10.0.0.1
    ./osint.sh --active-scan --ports=80,443,8080 example.com
    ./osint.sh --output=report.txt --no-cache 1.2.3.4
    ./osint.sh --json 8.8.8.8 | jq '.verdict'
    ./osint.sh --verbose 8.8.8.8
    ./osint.sh --demo

  COLOR SCHEME
    RED      Malicious / Critical          ORANGE   Warnings / Report types
    YELLOW   Suspicious / Medium Risk      STEEL    Raw evidence / Logs
    GREEN    Positive / Trust signals      GRAY     Secondary labels
    CYAN     Categories / Labels / Bullets WHITE    Important values

  NOTES
    - Active scanning without authorization may be illegal.
    - UDP scan requires nmap + sudo/root privileges.
    - Install nmap on macOS: brew install nmap
    - Cache stored in ~/.osint_cache (TTL 3600s)

USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --active-scan)   ACTIVE_SCAN=1; shift ;;
        --udp-scan)      UDP_SCAN=1; ACTIVE_SCAN=1; shift ;;
        --ports=*)       PORT_LIST="${1#*=}"; shift ;;
        --udp-ports=*)   UDP_PORT_LIST="${1#*=}"; shift ;;
        --output=*)      OUTPUT_FILE="${1#*=}"; shift ;;
        --json)          JSON_OUT=1; NO_PROGRESS=1; shift ;;
        --no-color)      NO_COLOR=1; shift ;;
        --no-progress)   NO_PROGRESS=1; shift ;;
        --no-cache)      NO_CACHE=1; shift ;;
        --verbose)       VERBOSE=1; shift ;;
        --demo)          DEMO_MODE=1; NO_PROGRESS=1; shift ;;
        --setup)         SETUP_MODE=1; shift ;;
        -y|--yes)        ASSUME_YES=1; shift ;;
        -h|--help)       usage; exit 0 ;;
        --*)             echo "Unknown option: $1"; usage; exit 1 ;;
        *)
            if [[ -z "$TARGET" ]]; then TARGET="$1"; shift
            else echo "Unexpected argument: $1"; usage; exit 1; fi ;;
    esac
done

[[ -z "$TARGET" && "$DEMO_MODE" != "1" && "$SETUP_MODE" != "1" ]] && { usage; exit 1; }

# ── Setup wizard helper (defined at top level for bash -n compatibility) ──────
_prompt_key() {
    local label="$1" url="$2" existing="$3" varname="$4" input
    echo -e "${BOLD}${label}${RESET}"
    echo -e "  ${GRAY}Sign up: ${RESET}${url}"
    if [[ -n "$existing" ]]; then
        echo -e "  ${GRAY}Current: ${RESET}${existing:0:8}...  (press enter to keep)"
    else
        echo -e "  ${GRAY}Press enter to skip${RESET}"
    fi
    printf "  > "
    read -r input
    if [[ -n "$input" ]]; then
        printf -v "$varname" '%s' "$input"
    elif [[ -n "$existing" ]]; then
        printf -v "$varname" '%s' "$existing"
    else
        printf -v "$varname" '%s' ""
    fi
    echo ""
}

# ── Setup wizard ──────────────────────────────────────────────────────────────
if (( SETUP_MODE == 1 )); then
    KEYS_FILE="$HOME/.osint_keys"
    echo ""
    echo -e "${BOLD}${CYAN}osint.sh — API Key Setup${RESET}"
    echo -e "${GRAY}$(printf '─%.0s' {1..50})${RESET}"
    echo ""
    echo -e "Keys are saved to ${WHITE}${KEYS_FILE}${RESET}"
    echo -e "All keys are ${GREEN}free${RESET} and optional — the script works"
    echo -e "without them but reputation data requires keys."
    echo ""

    existing_abuse=""; existing_vt=""; existing_proxy=""
    if [[ -f "$KEYS_FILE" ]]; then
        while IFS='=' read -r k v; do
            k="${k%%[[:space:]]*}"
            v=$(echo "$v" | sed "s/^[\"']//;s/[\"']$//")
            [[ "$k" == "ABUSEIPDB_KEY"  ]] && existing_abuse="$v"
            [[ "$k" == "VIRUSTOTAL_KEY" ]] && existing_vt="$v"
            [[ "$k" == "PROXYCHECK_KEY" ]] && existing_proxy="$v"
        done < "$KEYS_FILE"
    fi

    NEW_ABUSE=""; NEW_VT=""; NEW_PROXY=""
    _prompt_key "AbuseIPDB  (IP reputation, abuse reports)"         "https://www.abuseipdb.com/register"         "$existing_abuse" "NEW_ABUSE"
    _prompt_key "VirusTotal  (multi-engine malware scanning)"         "https://www.virustotal.com/gui/join-us"         "$existing_vt" "NEW_VT"
    _prompt_key "Proxycheck.io  (VPN/proxy detection, optional)"         "https://proxycheck.io"         "$existing_proxy" "NEW_PROXY"

    {
        echo "# osint.sh API keys — $(date '+%Y-%m-%d')"
        echo "# Excluded from git via .gitignore — do not commit this file"
        echo "ABUSEIPDB_KEY=${NEW_ABUSE}"
        echo "VIRUSTOTAL_KEY=${NEW_VT}"
        echo "PROXYCHECK_KEY=${NEW_PROXY}"
    } > "$KEYS_FILE"
    chmod 600 "$KEYS_FILE"

    echo -e "${GREEN}✔${RESET}  Saved to ${WHITE}${KEYS_FILE}${RESET}  (chmod 600)"
    echo ""
    [[ -n "$NEW_ABUSE" ]]         && echo -e "  ${GREEN}✔${RESET}  AbuseIPDB key set"         || echo -e "  ${GRAY}–${RESET}  AbuseIPDB skipped"
    [[ -n "$NEW_VT" ]]         && echo -e "  ${GREEN}✔${RESET}  VirusTotal key set"         || echo -e "  ${GRAY}–${RESET}  VirusTotal skipped"
    [[ -n "$NEW_PROXY" ]]         && echo -e "  ${GREEN}✔${RESET}  Proxycheck.io key set"         || echo -e "  ${GRAY}–${RESET}  Proxycheck.io skipped"
    echo ""
    echo -e "  Test:   ${WHITE}./osint.sh --demo${RESET}"
    echo -e "  Scan:   ${WHITE}./osint.sh 8.8.8.8${RESET}"
    echo ""
    exit 0
fi
[[ "$DEMO_MODE" == "1" && -z "$TARGET"  ]] && TARGET="demo.example.com"
need curl; need dig; need python3

if (( NO_COLOR == 1 || JSON_OUT == 1 )); then
    RED=''; YELLOW=''; GREEN=''; CYAN=''; BOLD=''; DIM=''
    RESET=''; WHITE=''; ORANGE=''; GRAY=''; STEEL=''
fi

if [[ -n "$OUTPUT_FILE" ]]; then
    exec > >(tee >(sed 's/\x1b\[[0-9;]*m//g' > "$OUTPUT_FILE")) 2>&1
fi

if   (( UDP_SCAN == 1 ));    then PROGRESS_TOTAL=11
elif (( ACTIVE_SCAN == 1 )); then PROGRESS_TOTAL=10
else                               PROGRESS_TOTAL=9
fi

if (( ACTIVE_SCAN == 1 && ASSUME_YES == 0 && DEMO_MODE == 0 )); then
    echo -e "${YELLOW}⚠  Active scan will perform TCP connections to the target.${RESET}"
    (( UDP_SCAN == 1 )) && \
        echo -e "${YELLOW}⚠  UDP scan will send UDP probes (requires sudo for nmap).${RESET}"
    echo -e "   Only scan systems you own or have explicit written permission to test."
    printf "   Confirm authorization? [y/N] "
    read -r confirm
    [[ "${confirm,,}" == "y" || "${confirm,,}" == "yes" ]] || { echo "Aborted."; exit 1; }
fi

# Normalize target
TARGET=$(python3 - "$TARGET" <<'PYEOF'
import ipaddress, sys
from urllib.parse import urlparse
raw = sys.argv[1].strip()
raw_for_parse = '//' + raw if '://' not in raw else raw
p = urlparse(raw_for_parse)
host = (p.hostname or raw).strip().rstrip('.')
try:
    print(str(ipaddress.ip_address(host)))
except ValueError:
    print(host.lower())
PYEOF
)

# ── helpers ───────────────────────────────────────────────────────────────────
is_ip() {
    python3 - "$1" <<'PYEOF' >/dev/null 2>&1
import ipaddress, sys
ipaddress.ip_address(sys.argv[1])
PYEOF
}

is_ipv6() {
    python3 - "$1" <<'PYEOF' >/dev/null 2>&1
import ipaddress, sys
a = ipaddress.ip_address(sys.argv[1])
if not isinstance(a, ipaddress.IPv6Address): raise ValueError
PYEOF
}

is_domain() {
    local d="$1"
    [[ ${#d} -le 253 ]] || return 1
    [[ "$d" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || return 1
}

urlencode() {
    python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1],safe=""))' "$1"
}

sanitize() {
    printf '%s' "$1" | sed 's/\x1b\[[0-9;]*[mGKHF]//g' | tr -d '\000-\010\013\014\016-\037'
}

API_WARNINGS=()

fetch() {
    local tmp body http_code curl_rc url msg
    tmp=$(mktemp "${TMPDIR:-/tmp}/osint_fetch.XXXXXX")
    http_code=$(curl -sS --max-time 12 -w '%{http_code}' -o "$tmp" "$@" 2>/dev/null)
    curl_rc=$?
    body=$(cat "$tmp" 2>/dev/null || true)
    rm -f "$tmp"
    url=$(printf '%s ' "$@" | grep -oE 'https?://[^ ]+' | head -1 \
        | sed 's/key=[^&]*/key=REDACTED/g; s/apikey=[^&]*/apikey=REDACTED/g' || echo "[url]")
    if (( curl_rc != 0 )); then
        case "$curl_rc" in
            28) msg="timeout" ;; 6) msg="DNS failed" ;;
            7)  msg="connection refused" ;; *) msg="curl error ${curl_rc}" ;;
        esac
        API_WARNINGS+=("Fetch failed (${msg}): ${url}")
        echo "{}"; return 0
    fi
    case "$http_code" in
        2*) printf '%s' "$body" ;;
        401|403) API_WARNINGS+=("Auth error (${http_code}) -- check API key: ${url}"); echo "{}" ;;
        404)     API_WARNINGS+=("Not found (${http_code}): ${url}"); echo "{}" ;;
        429)     API_WARNINGS+=("Rate limited (${http_code}): ${url}"); echo "{}" ;;
        5*)      API_WARNINGS+=("Server error (${http_code}): ${url}"); echo "{}" ;;
        *)       API_WARNINGS+=("HTTP ${http_code}: ${url}"); echo "{}" ;;
    esac
}

jq_safe() {
    local json="$1" path="$2" val
    if command -v jq &>/dev/null; then
        val=$(printf '%s' "$json" | jq -r "$path" 2>/dev/null)
    else
        val=$(printf '%s' "$json" | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    path = sys.argv[1]
    for key in path.strip('.').split('.'):
        if isinstance(d, dict): d = d.get(key, '')
        else: d = ''; break
    print('' if d is None else str(d))
except: print('')
" "$path" 2>/dev/null)
    fi
    [[ "$val" == "null" || -z "$val" ]] && echo "N/A" || echo "$val"
}

days_since() {
    local raw="$1" date_part epoch_then
    date_part=$(echo "$raw" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)
    [[ -z "$date_part" ]] && echo "-1" && return
    if date --version &>/dev/null 2>&1; then
        epoch_then=$(date -d "$date_part" +%s 2>/dev/null) || { echo "-1"; return; }
    else
        epoch_then=$(date -j -f "%Y-%m-%d" "$date_part" +%s 2>/dev/null) || { echo "-1"; return; }
    fi
    echo $(( ( $(date +%s) - epoch_then ) / 86400 ))
}

age_label() {
    local days="$1" date_str="$2"
    (( days < 0 )) && echo "unknown" && return
    local years=$(( days / 365 )) months=$(( (days % 365) / 30 ))
    (( years > 0 )) && echo "${date_str}  (~${years}y ${months}m old)" \
                    || echo "${date_str}  (~${days} days old)"
}

# dedupe_array: NUL-delimited temp file, bash 3 compatible
# Uses ${!ref} indirect expansion for reads. Two eval calls remain in the
# write-back (arr=()/arr+=()) — unavoidable in bash 3.2 without local -n
# nameref (bash 4.3+). Safe: arr_name is always a hardcoded internal array
# name (RISK_FLAGS, GOOD_FLAGS, API_WARNINGS), never user-supplied input.
dedupe_array() {
    # Deduplicates a named array in-place.
    # Uses indirect expansion for reads, eval only for write-back.
    # No NUL bytes — avoids bash command substitution stripping them.
    # Two eval write-back calls unavoidable in bash 3.2 without local -n.
    # Safe: arr_name is always a hardcoded internal name, never user input.
    local arr_name="$1"
    local len_ref="${arr_name}[@]"
    local arr_copy; arr_copy=("${!len_ref}")
    local arr_len=${#arr_copy[@]}
    (( arr_len == 0 )) && return 0

    local seen="|" item
    local out=()
    for item in "${arr_copy[@]}"; do
        [[ -z "$item" ]] && continue
        local key="|${item}|"
        if [[ "$seen" != *"$key"* ]]; then
            out+=("$item")
            seen+="$key"
        fi
    done

    eval "${arr_name}=()"
    local i=0
    while (( i < ${#out[@]} )); do
        eval "${arr_name}+=(\"${out[$i]}\")"
        (( i++ )) || true
    done
}

# ── cache ─────────────────────────────────────────────────────────────────────
CACHE_DIR="${HOME}/.osint_cache"
mkdir -p "$CACHE_DIR" 2>/dev/null || true

cache_get() {
    local key="$1"
    (( NO_CACHE == 1 )) && return 1
    local cf="${CACHE_DIR}/${key}"
    [[ ! -f "$cf" ]] && return 1
    local age=$(( $(date +%s) - $(date -r "$cf" +%s 2>/dev/null || echo 0) ))
    (( age > CACHE_TTL )) && return 1
    cat "$cf"
}

cache_set() {
    local key="$1" data="$2"
    (( NO_CACHE == 1 )) && return 0
    local cf="${CACHE_DIR}/${key}"
    printf '%s' "$data" > "${cf}.tmp" && mv "${cf}.tmp" "$cf" || true
}

cache_key() { printf '%s' "$1" | tr -cs 'a-zA-Z0-9._-' '_'; }

# =============================================================================
# SCORING FUNCTIONS — centralized, easier to tune and test
# =============================================================================

calculate_verdict() {
    # Args: abuse_num vt_num
    local a="$1" v="$2"
    if [[ "$ABUSE_SCORE" == "N/A" && "$VT_MALICIOUS" == "N/A" && \
          "$GEO_TOR" != "true" && "$IPAPIIS_TOR" != "true" && \
          "$SHODAN_TAGS" != *"malware"* ]]; then
        echo "UNKNOWN"
    elif (( a >= 80 || v >= 10 )) || [[ "$SHODAN_TAGS" == *"malware"* ]]; then
        echo "MALICIOUS"
    elif (( a >= 25 || v >= 3 )) || \
         [[ "$GEO_TOR" == "true" || "$IPAPIIS_TOR" == "true" ]]; then
        echo "SUSPICIOUS"
    elif [[ "$ABUSE_SCORE" != "N/A" || "$VT_MALICIOUS" != "N/A" ]]; then
        echo "CLEAN"
    else
        echo "UNKNOWN"
    fi
}

calculate_confidence() {
    # Populates CONFIDENCE_SCORE and CONF_DRIVERS array
    CONFIDENCE_SCORE=0
    CONF_DRIVERS=()

    # Source availability
    [[ "$ABUSE_SCORE"  != "N/A" ]] && (( CONFIDENCE_SCORE += 10 )) && CONF_DRIVERS+=("AbuseIPDB responded (+10)")
    [[ "$VT_MALICIOUS" != "N/A" ]] && (( CONFIDENCE_SCORE += 10 )) && CONF_DRIVERS+=("VirusTotal responded (+10)")
    [[ -n "$IPAPIIS_IS_VPN"     ]] && (( CONFIDENCE_SCORE += 3  ))
    [[ -n "$PROXYCHECK_IS_VPN"  ]] && (( CONFIDENCE_SCORE += 3  ))

    # Source agreement
    local sources_flagging=0
    (( abuse_num >= 25 ))             && (( sources_flagging++ ))
    (( vt_num >= 3 ))                 && (( sources_flagging++ ))
    [[ "$IPAPIIS_ABUSER" == "true" ]] && (( sources_flagging++ ))
    [[ "$SHODAN_TAGS" == *"malware"* ]] && (( sources_flagging++ ))
    [[ "$GEO_TOR" == "true" || "$IPAPIIS_TOR" == "true" ]] && (( sources_flagging++ ))
    if   (( sources_flagging >= 4 )); then
        (( CONFIDENCE_SCORE += 45 )); CONF_DRIVERS+=("Strong multi-source agreement (+45)")
    elif (( sources_flagging >= 3 )); then
        (( CONFIDENCE_SCORE += 35 )); CONF_DRIVERS+=("Multi-source agreement (+35)")
    elif (( sources_flagging >= 2 )); then
        (( CONFIDENCE_SCORE += 20 )); CONF_DRIVERS+=("Two sources agree (+20)")
    fi

    # VT+AbuseIPDB directional agreement
    if [[ "$VT_MALICIOUS" != "N/A" && "$ABUSE_SCORE" != "N/A" ]]; then
        if (( vt_num >= 3 && abuse_num >= 25 )); then
            (( CONFIDENCE_SCORE += 15 )); CONF_DRIVERS+=("VT + AbuseIPDB both flag (+15)")
        elif (( vt_num == 0 && abuse_num == 0 )); then
            (( CONFIDENCE_SCORE += 10 )); CONF_DRIVERS+=("Both sources agree: clean (+10)")
        fi
    fi

    # Report volume
    if [[ "$ABUSE_REPORTS" =~ ^[0-9]+$ ]]; then
        if   (( ABUSE_REPORTS >= 10000 )); then
            (( CONFIDENCE_SCORE += 20 )); CONF_DRIVERS+=("Very high report volume 10k+ (+20)")
        elif (( ABUSE_REPORTS >= 1000  )); then
            (( CONFIDENCE_SCORE += 15 )); CONF_DRIVERS+=("High report volume 1k+ (+15)")
        elif (( ABUSE_REPORTS >= 100   )); then
            (( CONFIDENCE_SCORE += 10 )); CONF_DRIVERS+=("Moderate report volume 100+ (+10)")
        elif (( ABUSE_REPORTS >= 10    )); then
            (( CONFIDENCE_SCORE += 5  ))
        fi
    fi

    # VT engine ratio
    if [[ "$VT_TOTAL_ENGINES" =~ ^[0-9]+$ && "$VT_TOTAL_ENGINES" -gt 0 ]]; then
        local vt_ratio=$(( vt_num * 100 / VT_TOTAL_ENGINES ))
        if   (( vt_ratio >= 80 )); then
            (( CONFIDENCE_SCORE += 30 )); CONF_DRIVERS+=("VT engine ratio 80%+ (+30)")
        elif (( vt_ratio >= 50 )); then
            (( CONFIDENCE_SCORE += 20 )); CONF_DRIVERS+=("VT engine ratio 50%+ (+20)")
        elif (( vt_ratio >= 20 )); then
            (( CONFIDENCE_SCORE += 10 )); CONF_DRIVERS+=("VT engine ratio 20%+ (+10)")
        elif (( vt_ratio >= 5  )); then
            (( CONFIDENCE_SCORE += 5  ))
        fi
    fi

    # Recency
    if [[ "$ABUSE_LAST" != "N/A" && -n "$ABUSE_LAST" ]]; then
        local last_days; last_days=$(days_since "$ABUSE_LAST")
        if   (( last_days >= 0 && last_days <= 1  )); then
            (( CONFIDENCE_SCORE += 20 )); CONF_DRIVERS+=("Reported today (+20)")
        elif (( last_days >= 0 && last_days <= 7  )); then
            (( CONFIDENCE_SCORE += 10 )); CONF_DRIVERS+=("Recent activity — this week (+10)")
        elif (( last_days >= 0 && last_days <= 30 )); then
            (( CONFIDENCE_SCORE += 5  )); CONF_DRIVERS+=("Recent activity — this month (+5)")
        fi
    fi

    # Corroborating signals
    [[ "$IPAPIIS_ABUSER"    == "true" ]] && (( CONFIDENCE_SCORE += 8  ))
    [[ "$VPN_CONFIRMED"     == "true" ]] && (( CONFIDENCE_SCORE += 5  ))
    [[ "$IPAPIIS_TOR"       == "true" ]] && (( CONFIDENCE_SCORE += 8  ))
    [[ "$SHODAN_TAGS" == *"malware"*  ]] && (( CONFIDENCE_SCORE += 10 )) && CONF_DRIVERS+=("Shodan malware tag (+10)")
    [[ "$SHODAN_TAGS" == *"honeypot"* ]] && (( CONFIDENCE_SCORE += 5  ))

    # Penalties
    [[ "$VERDICT" == "UNKNOWN" ]] && CONFIDENCE_SCORE=$(( CONFIDENCE_SCORE / 2 ))
    [[ -z "$ABUSEIPDB_KEY" && -z "$VIRUSTOTAL_KEY" ]] && \
        (( CONFIDENCE_SCORE > 20 )) && CONFIDENCE_SCORE=20

    # Map to label
    local display=$(( CONFIDENCE_SCORE > 100 ? 100 : CONFIDENCE_SCORE ))
    CONFIDENCE_DISPLAY=$display
    if   (( CONFIDENCE_SCORE >= 70 )); then
        CONFIDENCE_LABEL="High";             CONFIDENCE_COLOR="$WHITE"
    elif (( CONFIDENCE_SCORE >= 45 )); then
        CONFIDENCE_LABEL="Medium";           CONFIDENCE_COLOR="$CYAN"
    elif (( CONFIDENCE_SCORE >= 15 )); then
        CONFIDENCE_LABEL="Low";              CONFIDENCE_COLOR="$ORANGE"
    else
        CONFIDENCE_LABEL="Insufficient Data"; CONFIDENCE_COLOR="$GRAY"
    fi
}

# =============================================================================
# TARGET RESOLUTION
# =============================================================================
if is_ip "$TARGET"; then
    IP="$TARGET"; DOMAIN=""
elif is_domain "$TARGET"; then
    DOMAIN="$TARGET"
    IP=$(dig +short A "$TARGET" 2>/dev/null | grep -E '^[0-9]+\.' | head -1 || true)
    [[ -z "$IP" ]] && IP=$(dig +short AAAA "$TARGET" 2>/dev/null | grep -E ':' | head -1 || true)
    IP="${IP:-}"
else
    echo "Invalid target: provide a valid IPv4/IPv6 address or domain name."
    exit 1
fi
LOOKUP_IP="${IP:-$TARGET}"
LOOKUP_IP_ENC=$(urlencode "$LOOKUP_IP")
TARGET_TYPE=$( [[ -n "$DOMAIN" ]] && echo "Domain" || echo "IP Address" )
IS_IPV6=0; is_ipv6 "$LOOKUP_IP" 2>/dev/null && IS_IPV6=1 || true

# =============================================================================
# DEMO MODE — inject sample data, skip all API calls
# =============================================================================
if (( DEMO_MODE == 1 )); then
    DOMAIN="${DOMAIN:-demo.example.com}"; IP="${IP:-198.51.100.42}"
    LOOKUP_IP="198.51.100.42"; LOOKUP_IP_ENC="198.51.100.42"
    TARGET_TYPE="Domain"; IS_IPV6=0
    GEO_CITY="San Francisco";   GEO_REGION="California"; GEO_COUNTRY="US"
    GEO_ORG="AS13335 Cloudflare"; GEO_ASN="AS13335"
    GEO_HOSTNAME="demo.example.com"; GEO_TZ="America/Los_Angeles"
    GEO_VPN="false"; GEO_TOR="false"; GEO_PROXY="false"; GEO_HOSTING="true"
    IPAPI_PROXY="false"; IPAPI_HOSTING="true"; IPAPI_MOBILE="false"
    IPAPI_ISP="Cloudflare"; IPAPI_ORG="AS13335 Cloudflare"
    PROXYCHECK_IS_VPN="false"; PROXYCHECK_NAME=""; PROXYCHECK_TYPE=""
    IPAPIIS_IS_VPN="false"; IPAPIIS_NAME=""; IPAPIIS_ABUSER="false"
    IPAPIIS_TOR="false"; IPAPIIS_DC="true"
    ABUSE_SCORE="85"; ABUSE_REPORTS="1247"; ABUSE_LAST="2026-06-03T14:22:00+00:00"
    ABUSE_USAGE="Data Center/Web Hosting/Transit"; ABUSE_TOR="false"; ABUSE_WHITE="false"
    ABUSE_CATEGORIES="Port Scan, SSH Abuse, Brute-Force"; ABUSE_COMMENTS=()
    ABUSE_COMMENTS+=("Jun  3 14:22:00 host sshd: Failed password for root from 198.51.100.42 port 44821")
    ABUSE_COMMENTS+=("Repeated port scanning activity observed")
    ABUSE_COMMENTS+=("Brute force attempts on multiple services")
    VT_MALICIOUS="12"; VT_SUSPICIOUS="2"; VT_HARMLESS="74"; VT_UNDETECTED="3"
    VT_CATEGORIES="malware, scanning"; VT_TOTAL_ENGINES=91
    SHODAN_PORTS="22, 80, 443"; SHODAN_VULNS="CVE-2021-44228, CVE-2022-0001"
    SHODAN_TAGS="cloud"; SHODAN_OS=""; SHODAN_CVE_COUNT=2
    DNS_A="198.51.100.42"; DNS_AAAA=""; DNS_MX="10 mail.example.com."
    DNS_NS="ns1.cloudflare.com.  ns2.cloudflare.com."; DNS_PTR="demo.example.com."
    DNS_SPF='"v=spf1 include:_spf.cloudflare.com ~all"'
    DNS_DMARC='"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'
    CDN_PROVIDER="Cloudflare"; MAIL_PROVIDER="Google Workspace"
    REG_DATE="2020-03-15"; REG_DAYS=1541; REG_DAYS_SAFE=1541
    EXP_DATE="2027-03-15"; UPDATED="2024-01-10"; REGISTRAR="Cloudflare Registrar"
    CT_COUNT=47; CT_EARLIEST="2020-03-16"; CT_EARLIEST_DAYS=1540
    CT_SUBDOMAINS=("api.demo.example.com" "mail.demo.example.com" "vpn.demo.example.com")
    OPEN_TCP_PORTS=("22" "80" "443"); OPEN_UDP_PORTS=()
    OPEN_PORTS=("tcp:22" "tcp:80" "tcp:443")
    KNOWN_VPN=""; VPN_CONFIRMED=""; VPN_DISPLAY_NAME=""
    CIDR="198.51.100.0/24"; NET_NAME="CLOUDFLARE"; API_WARNINGS=()
    echo -e "${YELLOW}⚠  Demo mode — sample data, no real API calls${RESET}" >&2
    echo "" >&2
    # Jump straight to scoring
else

# =============================================================================
# PARALLEL DATA COLLECTION
# =============================================================================
PTMP=$(mktemp -d "${TMPDIR:-/tmp}/osint_parallel.XXXXXX")
WARN_FILE="${PTMP}/warnings.txt"
touch "$WARN_FILE"
trap 'rm -rf "$PTMP"' EXIT

# fetch_warn: subshell-safe fetch — writes warnings to shared file
fetch_warn() {
    local out rc tmp http_code url msg
    tmp=$(mktemp "${TMPDIR:-/tmp}/osint_fw.XXXXXX")
    http_code=$(curl -sS --max-time 12 -w '%{http_code}' -o "$tmp" "$@" 2>/dev/null)
    rc=$?
    out=$(cat "$tmp" 2>/dev/null || true)
    rm -f "$tmp"
    url=$(printf '%s ' "$@" | grep -oE 'https?://[^ ]+' | head -1 \
        | sed 's/key=[^&]*/key=REDACTED/g; s/apikey=[^&]*/apikey=REDACTED/g' || echo "[url]")
    if (( rc != 0 )); then
        case "$rc" in
            28) msg="timeout" ;; 6) msg="DNS failed" ;;
            7)  msg="connection refused" ;; *) msg="curl error ${rc}" ;;
        esac
        printf '%s\n' "Fetch failed (${msg}): ${url}" >> "$WARN_FILE"
        echo "{}"; return 0
    fi
    case "$http_code" in
        2*) printf '%s' "$out" ;;
        401|403) printf '%s\n' "Auth error (${http_code}) -- check API key: ${url}" >> "$WARN_FILE"; echo "{}" ;;
        404)     printf '%s\n' "Not found (${http_code}): ${url}" >> "$WARN_FILE"; echo "{}" ;;
        429)     printf '%s\n' "Rate limited (${http_code}): ${url}" >> "$WARN_FILE"; echo "{}" ;;
        5*)      printf '%s\n' "Server error (${http_code}): ${url}" >> "$WARN_FILE"; echo "{}" ;;
        *)       printf '%s\n' "HTTP ${http_code}: ${url}" >> "$WARN_FILE"; echo "{}" ;;
    esac
}

# fetch_warn_cached: cache-aware version for subshells (FIX #3)
fetch_warn_cached() {
    local url="$1"; shift
    local ck; ck=$(cache_key "$url")
    local cf="${CACHE_DIR}/${ck}"
    if (( NO_CACHE != 1 )) && [[ -f "$cf" ]]; then
        local age=$(( $(date +%s) - $(date -r "$cf" +%s 2>/dev/null || echo 0) ))
        if (( age <= CACHE_TTL )); then cat "$cf"; return 0; fi
    fi
    local result; result=$(fetch_warn "$url" "$@")
    if (( NO_CACHE != 1 )) && [[ "$result" != "{}" && "$result" != "[]" ]]; then
        printf '%s' "$result" > "${cf}.tmp" && mv "${cf}.tmp" "$cf" 2>/dev/null || true
    fi
    printf '%s' "$result"
}

# ── DNS (synchronous — needed immediately) ────────────────────────────────────
progress "DNS records"
DNS_A="" DNS_AAAA="" DNS_MX="" DNS_NS="" DNS_TXT="" DNS_PTR="" DNS_SPF="" DNS_DMARC=""
if [[ -n "$DOMAIN" ]]; then
    DNS_A=$(dig    +short A    "$DOMAIN"           2>/dev/null | tr '\n' '  ' | sed 's/  $//')
    DNS_AAAA=$(dig +short AAAA "$DOMAIN"           2>/dev/null | tr '\n' '  ' | sed 's/  $//')
    DNS_MX=$(dig   +short MX   "$DOMAIN"           2>/dev/null | sort -n | tr '\n' '  ' | sed 's/  $//')
    DNS_NS=$(dig   +short NS   "$DOMAIN"           2>/dev/null | tr '\n' '  ' | sed 's/  $//')
    DNS_TXT=$(dig  +short TXT  "$DOMAIN"           2>/dev/null | tr '\n' '  ' | sed 's/  $//')
    DNS_SPF=$(dig  +short TXT  "$DOMAIN"           2>/dev/null | grep -i 'v=spf'   | head -1 || true)
    DNS_DMARC=$(dig +short TXT "_dmarc.${DOMAIN}" 2>/dev/null | head -1 || true)
    [[ -n "$IP" ]] && DNS_PTR=$(dig +short -x "$IP" 2>/dev/null | grep -v '^;;' | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)
else
    DNS_PTR=$(dig +short -x "$IP" 2>/dev/null | grep -v '^;;' | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true)
fi

CDN_PROVIDER=""
ns_lower=$(echo "${DNS_NS}${DNS_A}${DNS_PTR}" | tr '[:upper:]' '[:lower:]')
[[ "$ns_lower" == *"cloudflare"*    ]] && CDN_PROVIDER="Cloudflare"
[[ "$ns_lower" == *"fastly"*        ]] && CDN_PROVIDER="Fastly"
[[ "$ns_lower" == *"akamai"*        ]] && CDN_PROVIDER="Akamai"
[[ "$ns_lower" == *"awsdns"*        ]] && CDN_PROVIDER="${CDN_PROVIDER:+$CDN_PROVIDER + }AWS Route53"
[[ "$ns_lower" == *"azure"*         ]] && CDN_PROVIDER="${CDN_PROVIDER:+$CDN_PROVIDER + }Azure DNS"
[[ "$ns_lower" == *"googledomains"* || "$ns_lower" == *"google.com"* ]] \
    && CDN_PROVIDER="${CDN_PROVIDER:+$CDN_PROVIDER + }Google"

MAIL_PROVIDER=""
mx_lower=$(echo "$DNS_MX" | tr '[:upper:]' '[:lower:]')
[[ "$mx_lower" == *"google"*     || "$mx_lower" == *"gmail"*     ]] && MAIL_PROVIDER="Google Workspace"
[[ "$mx_lower" == *"outlook"*    || "$mx_lower" == *"microsoft"* ]] && MAIL_PROVIDER="Microsoft 365"
[[ "$mx_lower" == *"mimecast"*   ]] && MAIL_PROVIDER="Mimecast"
[[ "$mx_lower" == *"proofpoint"* ]] && MAIL_PROVIDER="Proofpoint"
[[ "$mx_lower" == *"barracuda"*  ]] && MAIL_PROVIDER="Barracuda"

# ── Launch parallel API jobs ───────────────────────────────────────────────────
progress "Fetching data"

( fetch_warn_cached "https://ipinfo.io/${LOOKUP_IP_ENC}/json" > "${PTMP}/geo.json" ) & JOB_GEO=$!

( fetch_warn_cached "http://ip-api.com/json/${LOOKUP_IP_ENC}?fields=proxy,hosting,mobile,isp,org,as" \
    > "${PTMP}/ipapi.json" ) & JOB_IPAPI=$!

(
    pc_url="https://proxycheck.io/v2/${LOOKUP_IP_ENC}?vpn=1&asn=1"
    [[ -n "$PROXYCHECK_KEY" ]] && pc_url="${pc_url}&key=${PROXYCHECK_KEY}"
    fetch_warn_cached "$pc_url" > "${PTMP}/proxycheck.json"
) & JOB_PROXYCHECK=$!

( fetch_warn_cached "https://api.ipapi.is/?ip=${LOOKUP_IP_ENC}" > "${PTMP}/ipapiis.json" ) & JOB_IPAPIIS=$!

(
    if [[ -n "$ABUSEIPDB_KEY" ]]; then
        fetch_warn_cached \
            "https://api.abuseipdb.com/api/v2/check?ipAddress=${LOOKUP_IP_ENC}&maxAgeInDays=90&verbose" \
            -H "Key: ${ABUSEIPDB_KEY}" -H "Accept: application/json" \
            > "${PTMP}/abuse.json"
    else
        echo "{}" > "${PTMP}/abuse.json"
    fi
) & JOB_ABUSE=$!

(
    if [[ -n "$VIRUSTOTAL_KEY" ]]; then
        vt_url=$( [[ -n "$DOMAIN" ]] \
            && echo "https://www.virustotal.com/api/v3/domains/${DOMAIN}" \
            || echo "https://www.virustotal.com/api/v3/ip_addresses/${LOOKUP_IP_ENC}" )
        fetch_warn_cached "$vt_url" -H "x-apikey: ${VIRUSTOTAL_KEY}" > "${PTMP}/vt.json"
    else
        echo "{}" > "${PTMP}/vt.json"
    fi
) & JOB_VT=$!

# InternetDB — free, no key; 404 = not indexed (not an error)
(
    idb=$(curl -sf --max-time 12 \
        "https://internetdb.shodan.io/${LOOKUP_IP_ENC}" 2>/dev/null || echo "{}")
    python3 -c "
import json, sys
try:
    d = json.loads(sys.argv[1])
    print(json.dumps({
        'ports': d.get('ports', []),
        'vulns': {v: {} for v in d.get('vulns', [])},
        'tags':  d.get('tags', []),
        'data':  [], 'os': None,
    }))
except:
    print('{}')
" "$idb" > "${PTMP}/shodan.json"
) & JOB_SHODAN=$!

# RDAP with expanded TLD coverage
(
    if [[ -n "$DOMAIN" ]]; then
        TLD="${DOMAIN##*.}"
        case "$TLD" in
            com|net)        RDAP_BASE="https://rdap.verisign.com/${TLD}/v1" ;;
            org)            RDAP_BASE="https://rdap.publicinterestregistry.org/rdap" ;;
            info)           RDAP_BASE="https://rdap.afilias.net/rdap/info" ;;
            biz)            RDAP_BASE="https://rdap.afilias.net/rdap/biz" ;;
            app|dev|page|web) RDAP_BASE="https://rdap.nic.google" ;;
            us)             RDAP_BASE="https://rdap.nic.us" ;;
            io)             RDAP_BASE="https://rdap.nic.io" ;;
            co)             RDAP_BASE="https://rdap.nic.co" ;;
            uk|co.uk)       RDAP_BASE="https://rdap.nominet.uk/uk" ;;
            au|com.au)      RDAP_BASE="https://rdap.auda.org.au" ;;
            de)             RDAP_BASE="https://rdap.denic.de" ;;
            fr)             RDAP_BASE="https://rdap.nic.fr" ;;
            nl)             RDAP_BASE="https://rdap.sidn.nl" ;;
            ca)             RDAP_BASE="https://rdap.cira.ca/rdap" ;;
            br)             RDAP_BASE="https://rdap.registro.br" ;;
            eu)             RDAP_BASE="https://rdap.eu" ;;
            se)             RDAP_BASE="https://rdap.iis.se" ;;
            no)             RDAP_BASE="https://rdap.norid.no" ;;
            ch|li)          RDAP_BASE="https://rdap.nic.ch" ;;
            ru|su)          RDAP_BASE="https://rdap.tcinet.ru" ;;
            cn)             RDAP_BASE="https://rdap.cnnic.cn" ;;
            jp)             RDAP_BASE="https://rdap.jprs.jp" ;;
            in)             RDAP_BASE="https://rdap.registry.in" ;;
            *)              RDAP_BASE="https://rdap.org" ;;
        esac
        rdap_result=$(fetch_warn_cached "${RDAP_BASE}/domain/${DOMAIN}")
        ecount=$(echo "$rdap_result" | python3 -c "
import json,sys
try: print(len(json.load(sys.stdin).get('events',[])))
except: print(0)" 2>/dev/null || echo 0)
        if [[ "$ecount" == "0" && "$RDAP_BASE" != "https://rdap.org" ]]; then
            fallback=$(fetch_warn_cached "https://rdap.org/domain/${DOMAIN}")
            fc=$(echo "$fallback" | python3 -c "
import json,sys
try: print(len(json.load(sys.stdin).get('events',[])))
except: print(0)" 2>/dev/null || echo 0)
            [[ "$fc" != "0" ]] && rdap_result="$fallback"
        fi
        printf '%s' "$rdap_result" > "${PTMP}/rdap.json"
    else
        curl -sfL --max-time 12 \
            "https://rdap.arin.net/registry/ip/${LOOKUP_IP_ENC}" \
            2>/dev/null > "${PTMP}/rdap.json" || echo "{}" > "${PTMP}/rdap.json"
    fi
) & JOB_RDAP=$!

(
    if [[ -n "$DOMAIN" ]]; then
        CT_Q=$(urlencode "$DOMAIN")
        ct_result=$(fetch_warn_cached "https://crt.sh/?q=${CT_Q}&output=json")
        # crt.sh returns [] for unknown domains; treat {} as empty too
        if [[ "$ct_result" == "{}" || -z "$ct_result" ]]; then
            echo "[]" > "${PTMP}/ct.json"
        else
            printf '%s' "$ct_result" > "${PTMP}/ct.json"
        fi
    else
        echo "[]" > "${PTMP}/ct.json"
    fi
) & JOB_CT=$!

progress "Waiting for responses"
ALL_JOBS=($JOB_GEO $JOB_IPAPI $JOB_PROXYCHECK $JOB_IPAPIIS $JOB_ABUSE $JOB_VT $JOB_SHODAN $JOB_RDAP $JOB_CT)
( sleep 25; for pid in "${ALL_JOBS[@]}"; do kill "$pid" 2>/dev/null; done ) &
WATCHDOG=$!
for pid in "${ALL_JOBS[@]}"; do wait "$pid" 2>/dev/null || true; done
kill "$WATCHDOG" 2>/dev/null || true; wait "$WATCHDOG" 2>/dev/null || true

while IFS= read -r _warn; do
    [[ -n "$_warn" ]] && API_WARNINGS+=("$_warn")
done < "$WARN_FILE"

# ── Parse results ─────────────────────────────────────────────────────────────
progress "Parsing results"

GEO_JSON=$(cat "${PTMP}/geo.json" 2>/dev/null || echo "{}")
GEO_CITY=$(jq_safe    "$GEO_JSON" '.city')
GEO_REGION=$(jq_safe  "$GEO_JSON" '.region')
GEO_COUNTRY=$(jq_safe "$GEO_JSON" '.country')
GEO_ORG=$(jq_safe     "$GEO_JSON" '.org')
GEO_ASN=$(echo "$GEO_ORG" | grep -oE 'AS[0-9]+' || echo "N/A")
GEO_HOSTNAME=$(jq_safe "$GEO_JSON" '.hostname')
GEO_TZ=$(jq_safe       "$GEO_JSON" '.timezone')
GEO_VPN=$(jq_safe      "$GEO_JSON" '.privacy.vpn')
GEO_TOR=$(jq_safe      "$GEO_JSON" '.privacy.tor')
GEO_PROXY=$(jq_safe    "$GEO_JSON" '.privacy.proxy')
GEO_HOSTING=$(jq_safe  "$GEO_JSON" '.privacy.hosting')
if [[ "$GEO_HOSTNAME" == "N/A" || -z "$GEO_HOSTNAME" ]]; then
    PTR_LOOKUP=$(dig +short -x "$LOOKUP_IP" 2>/dev/null | grep -v '^;;' | head -1 | sed 's/\.$//' || true)
    [[ -n "$PTR_LOOKUP" ]] && GEO_HOSTNAME="$PTR_LOOKUP"
fi

IPAPI_JSON=$(cat "${PTMP}/ipapi.json" 2>/dev/null || echo "{}")
IPAPI_PROXY=$(jq_safe   "$IPAPI_JSON" '.proxy')
IPAPI_HOSTING=$(jq_safe "$IPAPI_JSON" '.hosting')
IPAPI_MOBILE=$(jq_safe  "$IPAPI_JSON" '.mobile')
IPAPI_ISP=$(jq_safe     "$IPAPI_JSON" '.isp')
IPAPI_ORG=$(jq_safe     "$IPAPI_JSON" '.org')

KNOWN_VPN=""
org_lower=$(echo "${IPAPI_ORG}${IPAPI_ISP}${GEO_ORG}" | tr '[:upper:]' '[:lower:]')
for vpn_name in mullvad nordvpn expressvpn surfshark protonvpn ipvanish cyberghost \
                privateinternetaccess pia windscribe hidemyass purevpn torguard \
                tunnelbear hotspotshield astrill strongvpn; do
    [[ "$org_lower" == *"$vpn_name"* ]] && KNOWN_VPN="$vpn_name" && break
done

PROXYCHECK_JSON=$(cat "${PTMP}/proxycheck.json" 2>/dev/null || echo "{}")
PROXYCHECK_PARSED=$(LOOKUP_IP="$LOOKUP_IP" python3 -c "
import json, os, sys
try:
    d = json.load(sys.stdin)
    ip = os.environ.get('LOOKUP_IP','')
    ip_data = d.get(ip, {})
    if not ip_data:
        ip_data = next((v for v in d.values() if isinstance(v, dict) and 'proxy' in v), {})
    proxy    = ip_data.get('proxy', 'no')
    vpn_type = ip_data.get('type', '')
    provider = ip_data.get('provider', '') or ip_data.get('operator', {}).get('name', '')
    print(json.dumps({'vpn': proxy == 'yes', 'provider': provider, 'type': vpn_type}))
except: print('{}')
" <<< "$PROXYCHECK_JSON" 2>/dev/null || echo "{}")
PROXYCHECK_IS_VPN=$(echo "$PROXYCHECK_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(str(d.get('vpn','')).lower())"  2>/dev/null || echo "")
PROXYCHECK_NAME=$(echo   "$PROXYCHECK_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('provider',''))"           2>/dev/null || echo "")
PROXYCHECK_TYPE=$(echo   "$PROXYCHECK_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('type',''))"                2>/dev/null || echo "")

IPAPIIS_JSON=$(cat "${PTMP}/ipapiis.json" 2>/dev/null || echo "{}")
IPAPIIS_PARSED=$(python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    is_vpn = d.get('is_vpn', False); is_proxy = d.get('is_proxy', False)
    is_tor = d.get('is_tor', False); is_abuser = d.get('is_abuser', False)
    is_dc  = d.get('is_datacenter', False)
    cname  = d.get('company', {}).get('name', '')
    ctype  = d.get('company', {}).get('type', '')
    name = cname if (is_vpn or is_proxy or is_tor) and ctype in ('hosting','vpn','proxy','tor') \
           else (cname if is_vpn and cname else '')
    print(json.dumps({'vpn': is_vpn, 'name': name, 'abuser': is_abuser,
                      'datacenter': is_dc, 'proxy': is_proxy, 'tor': is_tor}))
except: print('{}')
" <<< "$IPAPIIS_JSON" 2>/dev/null || echo "{}")
IPAPIIS_IS_VPN=$(echo "$IPAPIIS_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(str(d.get('vpn','')).lower())"       2>/dev/null || echo "")
IPAPIIS_NAME=$(echo   "$IPAPIIS_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('name',''))"                    2>/dev/null || echo "")
IPAPIIS_ABUSER=$(echo "$IPAPIIS_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(str(d.get('abuser','')).lower())"    2>/dev/null || echo "")
IPAPIIS_TOR=$(echo    "$IPAPIIS_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(str(d.get('tor','')).lower())"        2>/dev/null || echo "")
IPAPIIS_DC=$(echo     "$IPAPIIS_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(str(d.get('datacenter','')).lower())"  2>/dev/null || echo "")

ABUSE_JSON=$(cat "${PTMP}/abuse.json" 2>/dev/null || echo "{}")
ABUSE_SCORE="N/A"; ABUSE_REPORTS="N/A"; ABUSE_LAST="N/A"
ABUSE_USAGE="N/A"; ABUSE_TOR="N/A";    ABUSE_WHITE="N/A"
ABUSE_CATEGORIES=""; ABUSE_COMMENTS=()
if [[ -n "$ABUSEIPDB_KEY" ]]; then
    ABUSE_SCORE=$(jq_safe   "$ABUSE_JSON" '.data.abuseConfidenceScore')
    ABUSE_REPORTS=$(jq_safe "$ABUSE_JSON" '.data.totalReports')
    ABUSE_LAST=$(jq_safe    "$ABUSE_JSON" '.data.lastReportedAt')
    ABUSE_USAGE=$(jq_safe   "$ABUSE_JSON" '.data.usageType')
    ABUSE_TOR=$(jq_safe     "$ABUSE_JSON" '.data.isTor')
    ABUSE_WHITE=$(jq_safe   "$ABUSE_JSON" '.data.isWhitelisted')
    ABUSE_CATEGORIES=$(python3 -c "
import json, sys
CATS = {
    1:'DNS Compromise', 2:'DNS Poisoning',   3:'Fraud Orders',
    4:'DDoS Attack',    5:'FTP Brute-Force', 6:'Ping of Death',
    7:'Phishing',       8:'Fraud VoIP',       9:'Open Proxy',
    10:'Web Spam',      11:'Email Spam',      12:'Blog Spam',
    13:'VPN IP',        14:'Port Scan',       15:'Hacking',
    16:'SQL Injection', 17:'Spoofing',        18:'Brute-Force',
    19:'Bad Web Bot',   20:'Exploited Host',  21:'Web App Attack',
    22:'SSH Abuse',     23:'IoT Targeted'
}
try:
    d = json.load(sys.stdin)
    seen = set(); cats = []
    for r in d.get('data', {}).get('reports', []):
        for code in r.get('categories', []):
            name = CATS.get(int(code), f'Unknown ({code})')
            if name not in seen: seen.add(name); cats.append(name)
    print(', '.join(cats))
except: print('')
" <<< "$ABUSE_JSON" 2>/dev/null || echo "")
    while IFS= read -r line; do
        [[ -n "$line" ]] && ABUSE_COMMENTS+=("$line")
    done < <(python3 -c "
import json, sys, re
try:
    d = json.load(sys.stdin)
    seen = set(); count = 0
    for r in d.get('data', {}).get('reports', []):
        c = r.get('comment', '').strip()
        c = re.sub(r'\x1b\[[0-9;]*m', '', c)
        c = re.sub(r'[\x00-\x1f\x7f]', ' ', c).strip()
        c = c[:120] + ('...' if len(c) > 120 else '')
        if c and c not in seen:
            seen.add(c); print(c); count += 1
            if count >= 3: break
except: pass
" <<< "$ABUSE_JSON" 2>/dev/null || true)
fi

VT_JSON=$(cat "${PTMP}/vt.json" 2>/dev/null || echo "{}")
VT_MALICIOUS="N/A"; VT_SUSPICIOUS="N/A"; VT_HARMLESS="N/A"
VT_UNDETECTED="N/A"; VT_CATEGORIES=""; VT_TOTAL_ENGINES=0
if [[ -n "$VIRUSTOTAL_KEY" ]]; then
    VT_MALICIOUS=$(jq_safe  "$VT_JSON" '.data.attributes.last_analysis_stats.malicious')
    VT_SUSPICIOUS=$(jq_safe "$VT_JSON" '.data.attributes.last_analysis_stats.suspicious')
    VT_HARMLESS=$(jq_safe   "$VT_JSON" '.data.attributes.last_analysis_stats.harmless')
    VT_UNDETECTED=$(jq_safe "$VT_JSON" '.data.attributes.last_analysis_stats.undetected')
    if command -v jq &>/dev/null; then
        VT_CATEGORIES=$(jq_safe "$VT_JSON" \
            '.data.attributes.categories // {} | to_entries | map(.value) | unique | join(", ")')
    else
        VT_CATEGORIES=$(python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
    cats=d.get('data',{}).get('attributes',{}).get('categories',{})
    print(', '.join(sorted(set(cats.values()))))
except: print('')
" <<< "$VT_JSON" 2>/dev/null || echo "")
    fi
    if [[ "$VT_MALICIOUS" =~ ^[0-9]+$ && "$VT_HARMLESS"   =~ ^[0-9]+$ && \
          "$VT_SUSPICIOUS" =~ ^[0-9]+$ && "$VT_UNDETECTED" =~ ^[0-9]+$ ]]; then
        VT_TOTAL_ENGINES=$(( VT_MALICIOUS + VT_SUSPICIOUS + VT_HARMLESS + VT_UNDETECTED ))
    fi
fi

SHODAN_JSON=$(cat "${PTMP}/shodan.json" 2>/dev/null || echo "{}")
SHODAN_PORTS=""; SHODAN_VULNS=""; SHODAN_TAGS=""; SHODAN_OS=""; SHODAN_CVE_COUNT=0
SHODAN_PARSED=$(python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    ports  = ', '.join(str(p) for p in sorted(d.get('ports', [])))
    vulns  = ', '.join(sorted(d.get('vulns', {}).keys())[:10])
    tags   = ', '.join(d.get('tags', []))
    os_str = d.get('os', '') or ''
    print(json.dumps({'ports': ports, 'vulns': vulns, 'tags': tags, 'os': os_str}))
except: print('{}')
" <<< "$SHODAN_JSON" 2>/dev/null || echo "{}")
SHODAN_PORTS=$(echo "$SHODAN_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('ports',''))" 2>/dev/null || echo "")
SHODAN_VULNS=$(echo "$SHODAN_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('vulns',''))" 2>/dev/null || echo "")
SHODAN_TAGS=$(echo  "$SHODAN_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('tags',''))"  2>/dev/null || echo "")
SHODAN_OS=$(echo    "$SHODAN_PARSED" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('os',''))"    2>/dev/null || echo "")
SHODAN_CVE_COUNT=$(echo "$SHODAN_VULNS" | python3 -c "
import sys; v=sys.stdin.read().strip()
print(len([x for x in v.split(',') if x.strip()]))" 2>/dev/null || echo "0")

RDAP_JSON=$(cat "${PTMP}/rdap.json" 2>/dev/null || echo "{}")
REG_DATE=""; REG_DAYS=-1; EXP_DATE="N/A"; UPDATED="N/A"
REG_STATUS="N/A"; REGISTRAR="N/A"; NS_LIST="N/A"; CIDR="N/A"; NET_NAME="N/A"

if [[ -n "$DOMAIN" ]]; then
    RDAP_TMP=$(mktemp "${TMPDIR:-/tmp}/osint_rdap.XXXXXX")
    printf '%s' "$RDAP_JSON" > "$RDAP_TMP"
    RDAP_PARSED=$(python3 - "$RDAP_TMP" <<'PYEOF'
import json, sys, re
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)
except:
    data = {}
reg_date = exp_date = updated = reg_status = registrar = ns_list = ""
for e in data.get("events", []):
    action = str(e.get("eventAction","")).lower().strip()
    date   = str(e.get("eventDate",""))
    if not reg_date and action in ("registration","domain registration"):
        reg_date = date
    if not exp_date and action in ("expiration","deletion"):
        exp_date = date
    if not updated and action in ("last changed","last update of rdap database","last update"):
        updated = date
reg_status = ", ".join(str(x) for x in data.get("status",[]) if x)
for ent in data.get("entities",[]):
    if "registrar" in ent.get("roles",[]):
        for card in ent.get("vcardArray",[[],[]])[1]:
            if card and card[0] == "fn":
                registrar = str(card[3]); break
ns_list = ", ".join(str(n.get("ldhName","")) for n in data.get("nameservers",[]) if n.get("ldhName"))
def clean(s):
    s = str(s).replace("\t"," ").replace("\n"," ").replace("\r","")
    return re.sub(r'\x1b\[[0-9;]*[mGKHF]', '', s) or "N/A"
print("\t".join(clean(x) for x in [reg_date, exp_date, updated, reg_status, registrar, ns_list]))
PYEOF
    )
    rm -f "$RDAP_TMP"
    IFS=$'\t' read -r REG_DATE EXP_DATE UPDATED REG_STATUS REGISTRAR NS_LIST <<< "$RDAP_PARSED"
    [[ "$REG_DATE"  == "N/A" ]] && REG_DATE=""
    [[ -z "$EXP_DATE"   ]] && EXP_DATE="N/A"
    [[ -z "$UPDATED"    ]] && UPDATED="N/A"
    [[ -z "$REGISTRAR"  ]] && REGISTRAR="N/A"
    [[ -z "$NS_LIST"    ]] && NS_LIST="N/A"
    if [[ -z "$REG_DATE" ]] && command -v whois &>/dev/null; then
        WHOIS_RAW=$(whois "$DOMAIN" 2>/dev/null || true)
        REG_DATE=$(echo "$WHOIS_RAW" | grep -iE "creation date|created|registered on" \
            | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1 || true)
        [[ -z "$EXP_DATE" || "$EXP_DATE" == "N/A" ]] && \
            EXP_DATE=$(echo "$WHOIS_RAW" | grep -iE "expir" \
                | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1 || echo "N/A")
        [[ -z "$REGISTRAR" || "$REGISTRAR" == "N/A" ]] && \
            raw_reg=$(echo "$WHOIS_RAW" | grep -iE "^registrar:" \
                | head -1 | sed 's/[Rr]egistrar:[[:space:]]*//' || echo "N/A") && \
            REGISTRAR=$(sanitize "$raw_reg")
    fi
    [[ -n "$REG_DATE" && "$REG_DATE" != "N/A" ]] && REG_DAYS=$(days_since "$REG_DATE")
else
    NET_NAME=$(jq_safe "$RDAP_JSON" '.name')
    CIDR=$(python3 -c "
import json, sys, ipaddress
result = 'N/A'
try:
    d = json.load(sys.stdin)
    c = d.get('cidr0_cidrs', [{}])[0]
    if c.get('v4prefix') and c.get('length'):
        result = '{}/{}'.format(c['v4prefix'], c['length'])
    else:
        start = d.get('startAddress','').strip(); end = d.get('endAddress','').strip()
        if start and end:
            nets = list(ipaddress.summarize_address_range(
                ipaddress.ip_address(start), ipaddress.ip_address(end)))
            if nets: result = str(nets[0])
    if result == 'N/A':
        handle = d.get('handle','')
        if '/' in handle: result = handle
except: pass
print(result)
" <<< "$RDAP_JSON" 2>/dev/null || echo "N/A")
    REG_DATE=$(python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
    for e in d.get('events',[]):
        if e.get('eventAction','').lower()=='registration':
            print(e.get('eventDate','')); break
except: pass
" <<< "$RDAP_JSON" 2>/dev/null || echo "")
    [[ -n "$REG_DATE" && "$REG_DATE" != "N/A" ]] && REG_DAYS=$(days_since "$REG_DATE")
fi

CT_JSON=$(cat "${PTMP}/ct.json" 2>/dev/null || echo "[]")
CT_COUNT=0; CT_EARLIEST=""; CT_EARLIEST_DAYS=-1; CT_SUBDOMAINS=()
if [[ -n "$DOMAIN" && "$CT_JSON" != "[]" && -n "$CT_JSON" ]]; then
    CT_COUNT=$(echo "$CT_JSON" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo 0)
    CT_EARLIEST=$(echo "$CT_JSON" | python3 -c "
import json,sys
try:
    data=json.load(sys.stdin)
    dates=[d.get('not_before','') for d in data if d.get('not_before')]
    print(sorted(dates)[0] if dates else '')
except: print('')
" 2>/dev/null || echo "")
    [[ -n "$CT_EARLIEST" ]] && CT_EARLIEST_DAYS=$(days_since "$CT_EARLIEST")
    while IFS= read -r line; do
        [[ -n "$line" ]] && CT_SUBDOMAINS+=("$line")
    done < <(echo "$CT_JSON" | python3 -c "
import json,sys
try:
    data=json.load(sys.stdin)
    names=set()
    domain=sys.argv[1]
    for d in data:
        for n in d.get('name_value','').split('\n'):
            n=n.strip().lstrip('*.')
            if n.startswith('www.'): n=n[4:]
            if n and n != domain: names.add(n)
    for n in sorted(names)[:15]: print(n)
except: pass
" "$DOMAIN" 2>/dev/null || true)
fi

# Active port scans
OPEN_PORTS=(); OPEN_TCP_PORTS=(); OPEN_UDP_PORTS=()

validate_portlist() {
    local list; list=$(echo "$1" | tr -d '[:space:]')
    [[ "$list" =~ ^[0-9]+(,[0-9]+)*$ ]] || { echo "Invalid port list: $list" >&2; exit 1; }
    echo "$list"
}

if (( ACTIVE_SCAN == 1 )); then
    progress "TCP port scan"
    PORT_LIST=$(validate_portlist "$PORT_LIST")
    IFS=',' read -ra PORTS <<< "$PORT_LIST"
    PORT_TMP=$(mktemp "${TMPDIR:-/tmp}/osint_ports.XXXXXX")
    if command -v nmap &>/dev/null; then
        nmap -Pn --open -sS -p "T:${PORT_LIST}" -oG - "$LOOKUP_IP" 2>/dev/null \
            | awk -F'Ports: ' '/Ports: /{print $2}' | tr ',' '\n' \
            | awk -F'/' '$2=="open" && $3=="tcp"{print $1}' \
            | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' \
            | sort -n -u > "$PORT_TMP" || true
    else
        warn_line "nmap not found — fallback TCP connect. Install: brew install nmap"
        PORT_PIDS=()
        for port in "${PORTS[@]}"; do
            ( LOOKUP_IP="$LOOKUP_IP" python3 -c "
import os,socket,sys
host=os.environ.get('LOOKUP_IP'); port=int(sys.argv[1])
try:
    for fam,stype,proto,_,addr in socket.getaddrinfo(
            host, port, socket.AF_UNSPEC, socket.SOCK_STREAM):
        s=socket.socket(fam,stype,proto); s.settimeout(3.0)
        if s.connect_ex(addr)==0: print(port)
        s.close(); break
except: pass
" "$port" >> "$PORT_TMP" 2>/dev/null ) &
            PORT_PIDS+=($!)
        done
        ( sleep 12; for pid in "${PORT_PIDS[@]}"; do kill "$pid" 2>/dev/null; done ) &
        WD_P=$!
        for pid in "${PORT_PIDS[@]}"; do wait "$pid" 2>/dev/null || true; done
        kill "$WD_P" 2>/dev/null || true; wait "$WD_P" 2>/dev/null || true
    fi
    while IFS= read -r p; do
        [[ -n "$p" ]] && OPEN_TCP_PORTS+=("$p") && OPEN_PORTS+=("tcp:${p}")
    done < <(sort -n -u "$PORT_TMP" 2>/dev/null)
    rm -f "$PORT_TMP"
fi

if (( UDP_SCAN == 1 )); then
    progress "UDP port scan"
    UDP_PORT_LIST=$(validate_portlist "$UDP_PORT_LIST")
    UDP_TMP=$(mktemp "${TMPDIR:-/tmp}/osint_udp.XXXXXX")
    if ! command -v nmap &>/dev/null; then
        printf '%s\n' "nmap not found -- UDP scan skipped. Install: brew install nmap" >> "$WARN_FILE"
    else
        HAS_ROOT=0
        [[ "$(id -u)" == "0" ]] && HAS_ROOT=1 || sudo -n true 2>/dev/null && HAS_ROOT=1 || true
        if (( HAS_ROOT == 0 )); then
            printf '%s\n' "UDP scan requires root/sudo -- skipped." >> "$WARN_FILE"
        else
            # FIX #1: array instead of eval
            NMAP_UDP=(nmap -Pn --open -sU -p "U:${UDP_PORT_LIST}" --host-timeout 30s --min-rate 200 -oG - "$LOOKUP_IP")
            [[ "$(id -u)" != "0" ]] && NMAP_UDP=(sudo "${NMAP_UDP[@]}")
            "${NMAP_UDP[@]}" 2>/dev/null \
                | awk -F'Ports: ' '/Ports: /{print $2}' | tr ',' '\n' \
                | awk -F'/' '$2=="open" && $3=="udp"{print $1}' \
                | sort -n -u > "$UDP_TMP" || true
            while IFS= read -r p; do
                [[ -n "$p" ]] && OPEN_UDP_PORTS+=("$p") && OPEN_PORTS+=("udp:${p}")
            done < <(cat "$UDP_TMP" 2>/dev/null)
        fi
    fi
    rm -f "$UDP_TMP"
fi

fi  # end of non-demo data collection block

# =============================================================================
# DERIVE VERDICT + RISK INDICATORS
# =============================================================================
RISK_FLAGS=(); GOOD_FLAGS=()
abuse_num=0; vt_num=0; cve_num=0
[[ "$ABUSE_SCORE"      =~ ^[0-9]+$ ]] && abuse_num=$ABUSE_SCORE
[[ "$VT_MALICIOUS"     =~ ^[0-9]+$ ]] && vt_num=$VT_MALICIOUS
[[ "$SHODAN_CVE_COUNT" =~ ^[0-9]+$ ]] && cve_num=$SHODAN_CVE_COUNT

VERDICT=$(calculate_verdict "$abuse_num" "$vt_num")
case "$VERDICT" in
    MALICIOUS)  VERDICT_COLOR="$RED" ;;
    SUSPICIOUS) VERDICT_COLOR="$YELLOW" ;;
    CLEAN)      VERDICT_COLOR="$GREEN" ;;
    *)          VERDICT_COLOR="$DIM" ;;
esac

# Validate REG_DAYS before arithmetic
REG_DAYS_SAFE=0
[[ "$REG_DAYS" =~ ^-?[0-9]+$ ]] && REG_DAYS_SAFE=$REG_DAYS || REG_DAYS=-1

VPN_CONFIRMED=""; VPN_DISPLAY_NAME=""
[[ "$PROXYCHECK_IS_VPN" == "true" ]] && VPN_CONFIRMED="true" && VPN_DISPLAY_NAME="$PROXYCHECK_NAME"
[[ "$IPAPIIS_IS_VPN"    == "true" ]] && VPN_CONFIRMED="true" && { [[ -z "$VPN_DISPLAY_NAME" ]] && VPN_DISPLAY_NAME="$IPAPIIS_NAME"; }
[[ "$IPAPI_PROXY"       == "true" ]] && VPN_CONFIRMED="true"
[[ -n "$KNOWN_VPN"               ]] && VPN_CONFIRMED="true"  && { [[ -z "$VPN_DISPLAY_NAME" ]] && VPN_DISPLAY_NAME="$KNOWN_VPN"; }

# Confidence scoring (populates CONFIDENCE_LABEL, CONFIDENCE_COLOR, CONFIDENCE_SCORE, CONF_DRIVERS)
CONFIDENCE_LABEL="Insufficient Data"; CONFIDENCE_COLOR="$GRAY"
CONFIDENCE_SCORE=0; CONFIDENCE_DISPLAY=0; CONF_DRIVERS=()
calculate_confidence

# Risk flags
(( REG_DAYS_SAFE >= 0 && REG_DAYS_SAFE <= 30 ))    && RISK_FLAGS+=("Newly registered (${REG_DAYS_SAFE} days ago)")
(( REG_DAYS_SAFE > 30 && REG_DAYS_SAFE <= 90 ))     && RISK_FLAGS+=("Recently registered (${REG_DAYS_SAFE} days ago)")
(( REG_DAYS_SAFE > 365 * 3 ))                        && GOOD_FLAGS+=("Long-established registration (~$(( REG_DAYS_SAFE / 365 ))y old)")
(( CT_EARLIEST_DAYS >= 0 && CT_EARLIEST_DAYS <= 7 )) && RISK_FLAGS+=("SSL cert issued within last 7 days")
(( abuse_num >= 80 ))  && RISK_FLAGS+=("High AbuseIPDB score: ${ABUSE_SCORE}%${ABUSE_CATEGORIES:+ — ${ABUSE_CATEGORIES}}")
(( abuse_num >= 25 && abuse_num < 80 )) && RISK_FLAGS+=("Elevated AbuseIPDB score: ${ABUSE_SCORE}%${ABUSE_CATEGORIES:+ — ${ABUSE_CATEGORIES}}")
(( vt_num >= 3 ))      && RISK_FLAGS+=("VirusTotal: ${VT_MALICIOUS}/${VT_TOTAL_ENGINES} engines flagged malicious")
[[ "$ABUSE_TOR" == "true" || "$GEO_TOR" == "true" || "$IPAPIIS_TOR" == "true" ]] && RISK_FLAGS+=("Known Tor exit node")
[[ "$GEO_VPN"         == "true" ]] && RISK_FLAGS+=("VPN / anonymising service (ipinfo)")
[[ "$IPAPI_PROXY"     == "true" ]] && RISK_FLAGS+=("VPN / proxy / anonymiser (ip-api)")
[[ -n "$KNOWN_VPN"              ]] && RISK_FLAGS+=("Org name matches known VPN: ${KNOWN_VPN}")
[[ "$IPAPIIS_IS_VPN"    == "true" ]] && RISK_FLAGS+=("VPN confirmed (ipapi.is)${IPAPIIS_NAME:+: ${IPAPIIS_NAME}}")
[[ "$PROXYCHECK_IS_VPN" == "true" ]] && RISK_FLAGS+=("VPN confirmed (proxycheck.io)${PROXYCHECK_NAME:+: ${PROXYCHECK_NAME}}")
[[ "$IPAPIIS_ABUSER"    == "true" ]] && RISK_FLAGS+=("Flagged as known abuser (ipapi.is)")
[[ -n "$SHODAN_VULNS" && $cve_num -gt 0 ]] && RISK_FLAGS+=("Shodan: ${cve_num} CVE(s) detected (see InternetDB section)")
[[ "$SHODAN_TAGS" == *"honeypot"* ]] && RISK_FLAGS+=("Shodan: flagged as honeypot")
[[ "$SHODAN_TAGS" == *"malware"*  ]] && RISK_FLAGS+=("Shodan: associated with malware")
[[ "$GEO_HOSTING" == "true" || "$IPAPI_HOSTING" == "true" || "$IPAPIIS_DC" == "true" ]] && RISK_FLAGS+=("Hosted on datacenter / VPS")
[[ "$IPAPI_MOBILE" == "true" ]] && GOOD_FLAGS+=("Mobile / cellular IP")

# FIX #11: port risk lookup tables
declare -A TCP_RISK_MSG=(
    [3389]="RDP (3389) exposed to internet"
    [23]="Telnet (23) open — unencrypted remote access"
    [9200]="Elasticsearch (9200) potentially exposed"
    [27017]="MongoDB (27017) potentially exposed"
    [6379]="Redis (6379) potentially exposed"
    [445]="SMB (445) exposed — potential ransomware vector"
    [1433]="MSSQL (1433) potentially exposed"
    [5432]="PostgreSQL (5432) potentially exposed"
    [3306]="MySQL (3306) potentially exposed"
    [21]="FTP (21) open — unencrypted, consider SFTP"
)
declare -A UDP_RISK_MSG=(
    [53]="Open DNS resolver (UDP 53) — potential DDoS amplifier"
    [123]="Open NTP (UDP 123) — amplification/monlist risk"
    [161]="SNMP (UDP 161) exposed — may leak device info"
    [1900]="UPnP (UDP 1900) internet-facing — misconfiguration risk"
    [11211]="Memcached (UDP 11211) — critical DDoS amplification risk"
)
declare -A UDP_GOOD_MSG=(
    [500]="IKE/IPSec VPN detected (UDP 500)"
    [4500]="IPSec NAT-T VPN detected (UDP 4500)"
    [1194]="OpenVPN detected (UDP 1194)"
)
for p in "${OPEN_TCP_PORTS[@]}"; do
    [[ -n "${TCP_RISK_MSG[$p]:-}" ]] && RISK_FLAGS+=("${TCP_RISK_MSG[$p]}")
done
for p in "${OPEN_UDP_PORTS[@]}"; do
    [[ -n "${UDP_RISK_MSG[$p]:-}"  ]] && RISK_FLAGS+=("${UDP_RISK_MSG[$p]}")
    [[ -n "${UDP_GOOD_MSG[$p]:-}"  ]] && GOOD_FLAGS+=("${UDP_GOOD_MSG[$p]}")
done

if [[ -n "$DOMAIN" ]]; then
    [[ -z "$DNS_DMARC" || "$DNS_DMARC" == "N/A" ]] && RISK_FLAGS+=("No DMARC policy found")
    [[ -z "$DNS_SPF"   || "$DNS_SPF"   == "N/A" ]] && RISK_FLAGS+=("No SPF record found")
    [[ -n "$DNS_SPF"                             ]] && GOOD_FLAGS+=("SPF configured")
    [[ -n "$DNS_DMARC" && "$DNS_DMARC" != "N/A" ]] && GOOD_FLAGS+=("DMARC policy present")
    [[ -n "$CDN_PROVIDER"  ]] && GOOD_FLAGS+=("CDN/WAF in front: ${CDN_PROVIDER}")
    [[ -n "$MAIL_PROVIDER" ]] && GOOD_FLAGS+=("Mail via ${MAIL_PROVIDER}")
fi
[[ "$ABUSE_WHITE" == "true"              ]] && GOOD_FLAGS+=("On AbuseIPDB whitelist")
(( vt_num == 0 && VT_TOTAL_ENGINES > 0 )) && GOOD_FLAGS+=("Clean across ${VT_TOTAL_ENGINES} VirusTotal engines")
[[ -n "$SHODAN_TAGS" && "$SHODAN_TAGS" != *"malware"* && "$SHODAN_TAGS" != *"honeypot"* ]] \
    && GOOD_FLAGS+=("Shodan tags: ${SHODAN_TAGS}")

dedupe_array RISK_FLAGS
dedupe_array GOOD_FLAGS
dedupe_array API_WARNINGS

# Count trust signals as shown in Reputation Overview trust signals block
# (Tor clean, VPN clean, hosting classification, whitelist)
TRUST_SIGNAL_COUNT=0
[[ "$GEO_TOR" != "true" && "$ABUSE_TOR" != "true" && "$IPAPIIS_TOR" != "true" ]]     && (( TRUST_SIGNAL_COUNT++ ))
[[ "$VPN_CONFIRMED" != "true" && "$IPAPIIS_TOR" != "true" ]]     && (( TRUST_SIGNAL_COUNT++ ))
[[ "$IPAPI_HOSTING" == "false" ]] && (( TRUST_SIGNAL_COUNT++ )) || true
[[ "$ABUSE_WHITE" == "true" ]] && (( TRUST_SIGNAL_COUNT++ ))

# =============================================================================
# JSON OUTPUT — FIX #2: env vars + json.dumps() for safe escaping
# =============================================================================
if (( JSON_OUT == 1 )); then
    export OSINT_TARGET="$TARGET"           OSINT_TYPE="$TARGET_TYPE"
    export OSINT_IP="$LOOKUP_IP"            OSINT_DOMAIN="${DOMAIN:-}"
    export OSINT_VERDICT="$VERDICT"         OSINT_REG_DATE="$REG_DATE"
    export OSINT_REG_DAYS="$REG_DAYS"       OSINT_REGISTRAR="$REGISTRAR"
    export OSINT_EXP_DATE="$EXP_DATE"       OSINT_REG_STATUS="$REG_STATUS"
    export OSINT_GEO_COUNTRY="$GEO_COUNTRY" OSINT_GEO_REGION="$GEO_REGION"
    export OSINT_GEO_CITY="$GEO_CITY"       OSINT_GEO_ASN="$GEO_ASN"
    export OSINT_GEO_ORG="$GEO_ORG"         OSINT_GEO_TZ="$GEO_TZ"
    export OSINT_VPN_DET="$VPN_CONFIRMED"   OSINT_VPN_PROV="$VPN_DISPLAY_NAME"
    export OSINT_VPN_TYPE="$PROXYCHECK_TYPE" OSINT_VPN_TOR="$IPAPIIS_TOR"
    export OSINT_ABUSE_SCORE="$ABUSE_SCORE" OSINT_ABUSE_RPTS="$ABUSE_REPORTS"
    export OSINT_VT_MAL="$VT_MALICIOUS"     OSINT_VT_ENG="$VT_TOTAL_ENGINES"
    export OSINT_VT_CATS="$VT_CATEGORIES"   OSINT_ABUSE_CATS="$ABUSE_CATEGORIES"
    export OSINT_DNS_A="$DNS_A"             OSINT_DNS_AAAA="$DNS_AAAA"
    export OSINT_DNS_MX="$DNS_MX"           OSINT_DNS_NS="$DNS_NS"
    export OSINT_DNS_PTR="$DNS_PTR"         OSINT_DNS_SPF="$DNS_SPF"
    export OSINT_DNS_DMARC="$DNS_DMARC"     OSINT_DNS_CDN="$CDN_PROVIDER"
    export OSINT_DNS_MAIL="$MAIL_PROVIDER"
    export OSINT_SH_PORTS="$SHODAN_PORTS"   OSINT_SH_VULNS="$SHODAN_VULNS"
    export OSINT_SH_TAGS="$SHODAN_TAGS"     OSINT_SH_CVE="$SHODAN_CVE_COUNT"
    export OSINT_CT_CNT="$CT_COUNT"         OSINT_CT_EARLY="$CT_EARLIEST"
    export OSINT_CONF_LABEL="$CONFIDENCE_LABEL" OSINT_CONF_SCORE="$CONFIDENCE_DISPLAY"
    export OSINT_TCP="$(printf '%s\x1f' "${OPEN_TCP_PORTS[@]:-}")"
    export OSINT_UDP="$(printf '%s\x1f' "${OPEN_UDP_PORTS[@]:-}")"
    export OSINT_RISK="$(printf '%s\x1f' "${RISK_FLAGS[@]:-}")"
    export OSINT_GOOD="$(printf '%s\x1f' "${GOOD_FLAGS[@]:-}")"
    export OSINT_WARN="$(printf '%s\x1f' "${API_WARNINGS[@]:-}")"
    export OSINT_SUBS="$(printf '%s\x1f' "${CT_SUBDOMAINS[@]:-}")"

    python3 << 'PYEOF'
import json, os
S = '\x1f'
e  = lambda k, d='': os.environ.get(k, d)
s  = lambda v: v.strip() if v and v.strip() not in ('', 'N/A') else None
b  = lambda v: str(v).lower() == 'true'
i  = lambda k, d=0: int(e(k,str(d))) if e(k,str(d)).lstrip('-').isdigit() else d
ar = lambda k: [x for x in e(k,'').split(S) if x]
data = {
    'target': e('OSINT_TARGET'),    'type': e('OSINT_TYPE'),
    'resolved_ip': e('OSINT_IP'),   'domain': s(e('OSINT_DOMAIN')),
    'verdict': e('OSINT_VERDICT'),
    'confidence': {'label': e('OSINT_CONF_LABEL'), 'score': i('OSINT_CONF_SCORE')},
    'registration': {
        'date': s(e('OSINT_REG_DATE')),   'days_old': i('OSINT_REG_DAYS',-1),
        'registrar': s(e('OSINT_REGISTRAR')), 'expires': s(e('OSINT_EXP_DATE')),
        'status': s(e('OSINT_REG_STATUS')),
    },
    'geo': {
        'country': s(e('OSINT_GEO_COUNTRY')), 'region': s(e('OSINT_GEO_REGION')),
        'city': s(e('OSINT_GEO_CITY')),       'asn': s(e('OSINT_GEO_ASN')),
        'org': s(e('OSINT_GEO_ORG')),         'timezone': s(e('OSINT_GEO_TZ')),
    },
    'vpn': {
        'detected': b(e('OSINT_VPN_DET')),  'provider': s(e('OSINT_VPN_PROV')),
        'type': s(e('OSINT_VPN_TYPE')),     'tor': b(e('OSINT_VPN_TOR')),
    },
    'reputation': {
        'abuseipdb_score': s(e('OSINT_ABUSE_SCORE')),
        'abuseipdb_reports': s(e('OSINT_ABUSE_RPTS')),
        'vt_malicious': s(e('OSINT_VT_MAL')),
        'vt_total_engines': i('OSINT_VT_ENG'),
        'vt_categories': s(e('OSINT_VT_CATS')),
        'abuse_categories': s(e('OSINT_ABUSE_CATS')),
    },
    'dns': {
        'a': s(e('OSINT_DNS_A')),       'aaaa': s(e('OSINT_DNS_AAAA')),
        'mx': s(e('OSINT_DNS_MX')),     'ns': s(e('OSINT_DNS_NS')),
        'ptr': s(e('OSINT_DNS_PTR')),   'spf': s(e('OSINT_DNS_SPF')),
        'dmarc': s(e('OSINT_DNS_DMARC')), 'cdn': s(e('OSINT_DNS_CDN')),
        'mail': s(e('OSINT_DNS_MAIL')),
    },
    'shodan_internetdb': {
        'ports': s(e('OSINT_SH_PORTS')), 'cve_count': i('OSINT_SH_CVE'),
        'vulns': s(e('OSINT_SH_VULNS')), 'tags': s(e('OSINT_SH_TAGS')),
    },
    'open_ports': {
        'tcp': [int(p) for p in ar('OSINT_TCP') if p.isdigit()],
        'udp': [int(p) for p in ar('OSINT_UDP') if p.isdigit()],
    },
    'risk_flags': ar('OSINT_RISK'),   'good_flags': ar('OSINT_GOOD'),
    'api_warnings': ar('OSINT_WARN'),
    'ct': {
        'cert_count': i('OSINT_CT_CNT'),
        'earliest_cert': s(e('OSINT_CT_EARLY')),
        'subdomains': ar('OSINT_SUBS'),
    },
}
print(json.dumps(data, indent=2, ensure_ascii=False))
PYEOF
    exit 0
fi

# =============================================================================
# FORMATTED REPORT
# =============================================================================
progress_done

REPORT_TS=$(date -u '+%Y-%m-%d %H:%M UTC' 2>/dev/null || date '+%Y-%m-%d %H:%M UTC')

echo ""
echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════╗"
printf  "║  OSINT REPORT  %-47s ║\n" "— ${TARGET}"
echo -e "╚══════════════════════════════════════════════════════════════╝${RESET}"

# ── Summary Scorecard (FIX #5) ────────────────────────────────────────────────
echo -e "\n  ${GRAY}$(printf '─%.0s' {1..60})${RESET}"
printf "  ${GRAY}%-22s${RESET} ${VERDICT_COLOR}${BOLD}%s${RESET}\n" "Verdict" "$VERDICT"
printf "  ${GRAY}%-22s${RESET} ${CONFIDENCE_COLOR}${BOLD}%s${RESET}${GRAY} (%d/100)${RESET}\n" "Confidence" "$CONFIDENCE_LABEL" "$CONFIDENCE_DISPLAY"
printf "  ${GRAY}%-22s${RESET} ${WHITE}%s${RESET}\n" "Risk indicators" "${#RISK_FLAGS[@]}"
printf "  ${GRAY}%-22s${RESET} ${WHITE}%s${RESET}\n" "Reputation signals" "$TRUST_SIGNAL_COUNT"
printf "  ${GRAY}%-22s${RESET} ${WHITE}%s${RESET}\n" "Structural signals" "${#GOOD_FLAGS[@]}"
[[ -n "$SHODAN_PORTS" ]] && {
    port_count=$(echo "$SHODAN_PORTS" | tr ',' '\n' | grep -c '[0-9]' || echo 0)
    printf "  ${GRAY}%-22s${RESET} ${WHITE}%s${RESET}\n" "Open ports (Shodan)" "$port_count"
}
(( ${#OPEN_TCP_PORTS[@]} + ${#OPEN_UDP_PORTS[@]} > 0 )) && \
    printf "  ${GRAY}%-22s${RESET} ${WHITE}TCP:%-3d UDP:%d${RESET}\n" \
        "Scanned open ports" "${#OPEN_TCP_PORTS[@]}" "${#OPEN_UDP_PORTS[@]}"
(( cve_num > 0 )) && printf "  ${ORANGE}%-22s${RESET} ${ORANGE}%d${RESET}\n" "CVEs (InternetDB)" "$cve_num"
echo -e "  ${GRAY}$(printf '─%.0s' {1..60})${RESET}"

# ── 1. Target Summary ─────────────────────────────────────────────────────────
section "Target Summary"
field "Target"         "$TARGET"
[[ -n "$IP" && -n "$DOMAIN" ]] && field "Resolved IP" "$LOOKUP_IP"
field "Type"           "$TARGET_TYPE"
(( IS_IPV6 == 1 )) && field "IP Version" "IPv6"
reg_label="N/A"
[[ -n "$REG_DATE" && "$REG_DATE" != "N/A" ]] && \
    reg_label=$(age_label "$REG_DAYS_SAFE" "$(echo "$REG_DATE" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)")
field "Registered"     "$reg_label"
[[ -n "$DOMAIN" ]] && field "Registrar"    "$(sanitize "$REGISTRAR")"
field "ASN / Provider" "${GEO_ASN}  ${GEO_ORG}"
field "Country/Region" "${GEO_COUNTRY} / ${GEO_REGION}, ${GEO_CITY}"

# ── 2. Reputation Overview ────────────────────────────────────────────────────
section "Reputation Overview"

echo -e "\n  ${GRAY}Verdict${RESET}                    ${BOLD}${VERDICT_COLOR}${VERDICT}${RESET}"
echo -e "  ${GRAY}Confidence${RESET}                 ${CONFIDENCE_COLOR}${BOLD}${CONFIDENCE_LABEL}${RESET}${GRAY} (score ${CONFIDENCE_DISPLAY}/100)${RESET}"
if (( VERBOSE == 1 && ${#CONF_DRIVERS[@]} > 0 )); then
    echo -e "  ${GRAY}Confidence drivers:${RESET}"
    for d in "${CONF_DRIVERS[@]}"; do echo -e "    ${GRAY}+ ${d}${RESET}"; done
fi
echo ""

[[ -z "$ABUSEIPDB_KEY" && -z "$VIRUSTOTAL_KEY" ]] && {
    warn_line "No API keys set — reputation data limited"
    warn_line "Add ABUSEIPDB_KEY and VIRUSTOTAL_KEY to ~/.osint_keys"
}

echo -e "  ${BOLD}Primary Findings${RESET}"
if [[ "$VT_MALICIOUS" != "N/A" ]]; then
    if (( vt_num > 0 )); then
        echo -e "  ${RED}⚑${RESET}  VirusTotal"
        echo -e "     ${GRAY}Malicious:  ${RESET}${RED}${VT_MALICIOUS}/${VT_TOTAL_ENGINES}${RESET}"
        [[ "$VT_SUSPICIOUS" =~ ^[0-9]+$ && "$VT_SUSPICIOUS" -gt 0 ]] &&             echo -e "     ${GRAY}Suspicious: ${RESET}${YELLOW}${VT_SUSPICIOUS}/${VT_TOTAL_ENGINES}${RESET}"
    else
        echo -e "  ${GREEN}✔${RESET}  VirusTotal: ${GREEN}0/${VT_TOTAL_ENGINES} engines — clean${RESET}"
    fi
    [[ -n "$VT_CATEGORIES" && "$VT_CATEGORIES" != "N/A" ]] \
        && echo -e "     ${GRAY}Categories: ${VT_CATEGORIES}${RESET}"
fi
if [[ "$ABUSE_SCORE" != "N/A" ]]; then
    if   (( abuse_num >= 80 )); then
        echo -e "  ${RED}⚑${RESET}  AbuseIPDB: ${RED}${ABUSE_SCORE}% confidence — HIGH RISK${RESET}"
    elif (( abuse_num >= 25 )); then
        echo -e "  ${YELLOW}⚑${RESET}  AbuseIPDB: ${YELLOW}${ABUSE_SCORE}% confidence — SUSPICIOUS${RESET}"
    else
        echo -e "  ${GREEN}✔${RESET}  AbuseIPDB: ${GREEN}${ABUSE_SCORE}% confidence — clean${RESET}"
    fi
    [[ -n "$ABUSE_CATEGORIES" ]] \
        && echo -e "     ${ORANGE}Report types: ${ABUSE_CATEGORIES}${RESET}"
fi
[[ "$IPAPIIS_ABUSER" == "true" ]] && echo -e "  ${RED}⚑${RESET}  Known abuser classification (ipapi.is)"

echo -e "\n  ${BOLD}Supporting Context${RESET}"
[[ -n "$REG_DATE" && "$REG_DATE" != "N/A" ]] && \
    echo -e "  ${CYAN}•${RESET}  $( [[ -n "$DOMAIN" ]] && echo "Domain" || echo "IP" ) age: $(age_label "$REG_DAYS_SAFE" "$(echo "$REG_DATE" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)")"
[[ "$ABUSE_LAST" != "N/A" && -n "$ABUSE_LAST" ]] && \
    echo -e "  ${CYAN}•${RESET}  Last reported: $(echo "$ABUSE_LAST" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)"
if   [[ "$IPAPI_HOSTING" == "true" || "$IPAPIIS_DC" == "true" ]]; then
    echo -e "  ${CYAN}•${RESET}  Usage: ${ABUSE_USAGE:-Datacenter / Hosting}"
elif [[ "$IPAPI_HOSTING" == "false" ]]; then
    echo -e "  ${CYAN}•${RESET}  Usage: ${ABUSE_USAGE:-Residential / ISP}"
elif [[ "$ABUSE_USAGE" != "N/A" && -n "$ABUSE_USAGE" ]]; then
    echo -e "  ${CYAN}•${RESET}  Usage: ${ABUSE_USAGE}"
fi
[[ -n "$GEO_ASN" && "$GEO_ASN" != "N/A" ]] && \
    echo -e "  ${CYAN}•${RESET}  Network: ${GEO_ASN} — ${GEO_ORG}"

echo -e "\n  ${BOLD}Reputation Signals${RESET}"
[[ "$GEO_TOR" == "true" || "$ABUSE_TOR" == "true" || "$IPAPIIS_TOR" == "true" ]] \
    && echo -e "  ${RED}⚑${RESET}  Tor exit node detected" \
    || echo -e "  ${GREEN}✔${RESET}  No Tor activity"
if [[ "$IPAPIIS_TOR" == "true" ]]; then
    echo -e "  ${RED}⚑${RESET}  Tor exit node"
elif [[ "$VPN_CONFIRMED" == "true" ]]; then
    [[ -n "$VPN_DISPLAY_NAME" ]] \
        && echo -e "  ${RED}⚑${RESET}  VPN detected: ${RED}${VPN_DISPLAY_NAME}${RESET}${PROXYCHECK_TYPE:+ (${PROXYCHECK_TYPE})}" \
        || echo -e "  ${RED}⚑${RESET}  VPN / proxy detected — provider unknown"
else
    echo -e "  ${GREEN}✔${RESET}  No VPN detected"
fi
[[ "$ABUSE_WHITE" == "true" ]] && echo -e "  ${GREEN}✔${RESET}  On AbuseIPDB whitelist"

# FIX #8: show both sources when they disagree on hosting
IPAPI_CLASS=""; IPAPIIS_CLASS=""
[[ "$IPAPI_HOSTING"  == "true"  ]] && IPAPI_CLASS="Datacenter"
[[ "$IPAPI_HOSTING"  == "false" ]] && IPAPI_CLASS="Residential"
[[ "$IPAPIIS_DC"     == "true"  ]] && IPAPIIS_CLASS="Datacenter"
[[ "$IPAPIIS_DC"     == "false" ]] && IPAPIIS_CLASS="Residential"
if [[ -n "$IPAPI_CLASS" && -n "$IPAPIIS_CLASS" && "$IPAPI_CLASS" != "$IPAPIIS_CLASS" ]]; then
    echo -e "  ${YELLOW}⚑${RESET}  Mixed hosting classification:"
    echo -e "     ${GRAY}ip-api:   ${RESET}${IPAPI_CLASS}"
    echo -e "     ${GRAY}ipapi.is: ${RESET}${IPAPIIS_CLASS}"
elif [[ "$IPAPI_CLASS" == "Datacenter" || "$IPAPIIS_CLASS" == "Datacenter" ]]; then
    echo -e "  ${YELLOW}⚑${RESET}  Datacenter / VPS infrastructure"
elif [[ "$IPAPI_CLASS" == "Residential" ]]; then
    echo -e "  ${GREEN}✔${RESET}  Residential / ISP range"
fi
[[ "$IPAPI_MOBILE" == "true" ]] && echo -e "  ${CYAN}•${RESET}  Mobile / cellular network"

# Threat Intelligence Evidence
HAVE_INTEL=0
[[ "$ABUSE_REPORTS" != "N/A" && "$ABUSE_REPORTS" != "0" ]] && HAVE_INTEL=1
(( ${#ABUSE_COMMENTS[@]} > 0 )) && HAVE_INTEL=1
if (( HAVE_INTEL == 1 )); then
    echo -e "\n  ${BOLD}Threat Intelligence Evidence${RESET}"
    if [[ "$ABUSE_REPORTS" != "N/A" && "$ABUSE_REPORTS" != "0" ]]; then
        fmt_reports=$(python3 -c "print(f'{int(\"${ABUSE_REPORTS}\"):,}')" 2>/dev/null || echo "$ABUSE_REPORTS")
        echo -e "  ${CYAN}•${RESET}  ${fmt_reports} AbuseIPDB reports in last 90 days"
    fi
    if [[ -n "$ABUSE_CATEGORIES" ]]; then
        [[ "$ABUSE_CATEGORIES" == *"SSH Abuse"*     || "$ABUSE_CATEGORIES" == *"Brute-Force"* ]] && echo -e "  ${CYAN}•${RESET}  SSH brute force activity observed"
        [[ "$ABUSE_CATEGORIES" == *"Port Scan"*     ]] && echo -e "  ${CYAN}•${RESET}  Port scanning activity reported"
        [[ "$ABUSE_CATEGORIES" == *"Phishing"*      ]] && echo -e "  ${CYAN}•${RESET}  Phishing campaigns associated"
        [[ "$ABUSE_CATEGORIES" == *"Email Spam"*    || "$ABUSE_CATEGORIES" == *"Web Spam"* ]] && echo -e "  ${CYAN}•${RESET}  Spam activity reported"
        [[ "$ABUSE_CATEGORIES" == *"DDoS"*          ]] && echo -e "  ${CYAN}•${RESET}  DDoS attack participation reported"
        [[ "$ABUSE_CATEGORIES" == *"Exploited"*     ]] && echo -e "  ${CYAN}•${RESET}  Host flagged as exploited / compromised"
        [[ "$ABUSE_CATEGORIES" == *"Hacking"*       || "$ABUSE_CATEGORIES" == *"Web App"* ]] && echo -e "  ${CYAN}•${RESET}  Web application attack activity reported"
        [[ "$ABUSE_CATEGORIES" == *"SQL Injection"* ]] && echo -e "  ${CYAN}•${RESET}  SQL injection attempts reported"
        [[ "$ABUSE_CATEGORIES" == *"Malware"*       ]] && echo -e "  ${CYAN}•${RESET}  Malware distribution activity"
        [[ "$ABUSE_CATEGORIES" == *"IoT"*           ]] && echo -e "  ${CYAN}•${RESET}  IoT device targeting reported"
    fi
    if (( ${#ABUSE_COMMENTS[@]} > 0 )); then
        if (( VERBOSE == 1 )); then
            echo -e "\n  ${STEEL}Recent log samples:${RESET}"
            for c in "${ABUSE_COMMENTS[@]}"; do echo -e "  ${STEEL}»${RESET}  ${c}"; done
        else
            echo -e "  ${GRAY}(${#ABUSE_COMMENTS[@]} log sample(s) — use --verbose to show)${RESET}"
        fi
    fi
fi

# ── 3. DNS & Infrastructure ───────────────────────────────────────────────────
section "DNS & Infrastructure"
if [[ -n "$DOMAIN" ]]; then
    [[ -n "$DNS_A"    ]] && field "A"    "$(sanitize "$DNS_A")"    || field "A"    "(none)"
    [[ -n "$DNS_AAAA" ]] && field "AAAA" "$(sanitize "$DNS_AAAA")" || field "AAAA" "(none)"
    [[ -n "$DNS_MX"   ]] && field "MX"   "$(sanitize "$DNS_MX")"   || field "MX"   "(none)"
    [[ -n "$DNS_NS"   ]] && field "NS"   "$(sanitize "$DNS_NS")"   || field "NS"   "(none)"
    [[ -n "$DNS_PTR"  ]] && field "PTR"  "$(sanitize "$DNS_PTR")"  || field "PTR"  "No reverse DNS"
    [[ -n "$DNS_SPF"  && "$DNS_SPF"  != "N/A" ]] \
        && field "SPF"   "$(sanitize "$DNS_SPF")" \
        || field "SPF"   "No SPF record — spoofing possible"
    [[ -n "$DNS_DMARC" && "$DNS_DMARC" != "N/A" ]] \
        && field "DMARC" "$(sanitize "$DNS_DMARC")" \
        || field "DMARC" "No DMARC policy found"
    [[ -n "$CDN_PROVIDER"  ]] && field "CDN / WAF"  "$CDN_PROVIDER"
    [[ -n "$MAIL_PROVIDER" ]] && field "Mail Stack" "$MAIL_PROVIDER"
else
    field "Target IP"         "$LOOKUP_IP"
    [[ -n "$DNS_PTR" && "$DNS_PTR" != " " ]] \
        && field "PTR (reverse DNS)" "$(sanitize "$DNS_PTR")" \
        || field "PTR (reverse DNS)" "No PTR record"
    field "Hostname"          "$GEO_HOSTNAME"
    echo -e "\n  ${GRAY}ℹ  No forward DNS for a bare IP. Run against the domain for full DNS data.${RESET}"
fi

# ── 4. Hosting / Network ──────────────────────────────────────────────────────
section "Hosting / Network Details"
field "IP"       "$LOOKUP_IP"
field "Hostname" "$GEO_HOSTNAME"
field "ASN"      "$GEO_ASN"
field "Provider" "$GEO_ORG"
[[ "$CIDR"     != "N/A" && -n "$CIDR"     ]] && field "CIDR Block" "$CIDR"
[[ "$NET_NAME" != "N/A" && -n "$NET_NAME" ]] && field "Net Name"   "$NET_NAME"
field "Country"  "$GEO_COUNTRY"
field "Region"   "$GEO_REGION / $GEO_CITY"
field "Timezone" "$GEO_TZ"

# ── 5. Shodan InternetDB ──────────────────────────────────────────────────────
section "Shodan InternetDB"
if [[ -n "$SHODAN_PORTS" ]]; then
    field "Open Ports" "$SHODAN_PORTS"
    [[ -n "$SHODAN_OS"   ]] && field "OS"   "$SHODAN_OS"
    [[ -n "$SHODAN_TAGS" ]] && field "Tags" "$SHODAN_TAGS"
    [[ -n "$SHODAN_VULNS" ]] && field_color "CVEs" "${RED}${SHODAN_VULNS}${RESET}"
else
    echo -e "  ${GRAY}No InternetDB data for this host (may not be indexed)${RESET}"
fi

# ── 6. Certificate Transparency ───────────────────────────────────────────────
if [[ -n "$DOMAIN" ]]; then
    section "Certificate Transparency"
    if (( CT_COUNT > 0 )); then
        field "Total certs" "$CT_COUNT"
        earliest_label="N/A"
        [[ -n "$CT_EARLIEST" ]] && earliest_label=$(age_label "$CT_EARLIEST_DAYS" \
            "$(echo "$CT_EARLIEST" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)")
        field "Earliest cert" "$earliest_label"
        if (( ${#CT_SUBDOMAINS[@]} > 0 )); then
            echo -e "\n  ${GRAY}Subdomains / SANs:${RESET}"
            for sub in "${CT_SUBDOMAINS[@]}"; do bullet "$sub"; done
        else
            echo -e "  ${GRAY}No additional subdomains in CT logs${RESET}"
        fi
    else
        echo -e "  ${GRAY}No certificate transparency records found${RESET}"
    fi
fi

# ── 7. Open Services ──────────────────────────────────────────────────────────
section "Open Services / Exposure"
declare -A TCP_SVC=([21]="FTP" [22]="SSH" [23]="Telnet" [25]="SMTP" [53]="DNS"
    [80]="HTTP" [110]="POP3" [143]="IMAP" [443]="HTTPS" [445]="SMB"
    [465]="SMTPS" [587]="Submission" [993]="IMAPS" [1433]="MSSQL"
    [3306]="MySQL" [3389]="RDP" [5432]="PostgreSQL" [6379]="Redis"
    [8080]="HTTP-alt" [8443]="HTTPS-alt" [9200]="Elasticsearch" [27017]="MongoDB")
declare -A UDP_SVC=([53]="DNS" [123]="NTP" [161]="SNMP" [162]="SNMP-trap"
    [500]="IKE" [1194]="OpenVPN" [1900]="UPnP" [4500]="IPSec-NAT"
    [5060]="SIP" [11211]="Memcached")
DANGER_TCP="23|445|1433|3389|6379|9200|27017"
DANGER_UDP="53|123|161|1900|11211"

if (( ACTIVE_SCAN != 1 )); then
    echo -e "  ${GRAY}Passive mode — use --active-scan to probe TCP ports${RESET}"
    echo -e "  ${GRAY}                use --udp-scan to probe high-value UDP ports${RESET}"
else
    ANY_OPEN=0
    if (( ${#OPEN_TCP_PORTS[@]} > 0 )); then
        ANY_OPEN=1; echo -e "  ${GRAY}TCP:${RESET}"
        for p in "${OPEN_TCP_PORTS[@]}"; do
            svc="${TCP_SVC[$p]:-unknown}"
            [[ "$p" =~ ^($DANGER_TCP)$ ]] \
                && echo -e "    ${RED}⚑${RESET}  ${BOLD}${p}/tcp${RESET}  ${RED}${svc} — EXPOSED${RESET}" \
                || echo -e "    ${GREEN}●${RESET}  ${BOLD}${p}/tcp${RESET}  ${svc}"
        done
    fi
    if (( ${#OPEN_UDP_PORTS[@]} > 0 )); then
        ANY_OPEN=1; echo -e "  ${GRAY}UDP:${RESET}"
        for p in "${OPEN_UDP_PORTS[@]}"; do
            svc="${UDP_SVC[$p]:-unknown}"
            [[ "$p" =~ ^($DANGER_UDP)$ ]] \
                && echo -e "    ${RED}⚑${RESET}  ${BOLD}${p}/udp${RESET}  ${RED}${svc} — EXPOSED${RESET}" \
                || echo -e "    ${GREEN}●${RESET}  ${BOLD}${p}/udp${RESET}  ${svc}"
        done
    elif (( UDP_SCAN == 1 )); then
        echo -e "  ${GRAY}UDP: no high-value ports responded${RESET}"
    fi
    (( ANY_OPEN == 0 )) && echo -e "  ${GRAY}No ports responded (host may be firewalled)${RESET}"
fi

# ── 8. Timeline / Age Signals ─────────────────────────────────────────────────
section "Timeline / Age Signals"
reg_raw=$(echo "$REG_DATE" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)
[[ -n "$reg_raw" ]] && field "Domain registered" "$(age_label "$REG_DAYS_SAFE" "$reg_raw")"
[[ "$EXP_DATE" != "N/A" && -n "$EXP_DATE" ]] && \
    field "Expires" "$(echo "$EXP_DATE" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)"
[[ "$UPDATED" != "N/A" && -n "$UPDATED" ]] && \
    field "Last updated" "$(echo "$UPDATED" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)"
if (( CT_EARLIEST_DAYS >= 0 )); then
    cert_raw=$(echo "$CT_EARLIEST" | grep -oE '[0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1)
    field "First cert seen" "$(age_label "$CT_EARLIEST_DAYS" "$cert_raw")"
fi
(( REG_DAYS_SAFE >= 0 && REG_DAYS_SAFE <= 7 )) && \
    echo -e "\n  ${RED}⚑  Domain registered within the last week — high phishing risk${RESET}"
(( REG_DAYS_SAFE > 7 && REG_DAYS_SAFE <= 30 )) && \
    echo -e "\n  ${YELLOW}⚠   Domain is less than 30 days old${RESET}"
(( CT_EARLIEST_DAYS >= 0 && CT_EARLIEST_DAYS <= 3 )) && \
    echo -e "  ${RED}⚑  SSL cert issued within 72 hours — possible new phishing infrastructure${RESET}"

# ── 9. Risk Indicators — FIX #7: separate trust signals from positive findings ─
section "Risk Indicators"
if (( ${#RISK_FLAGS[@]} == 0 && ${#GOOD_FLAGS[@]} == 0 )); then
    echo -e "  ${GRAY}Insufficient data — add API keys for full analysis${RESET}"
else
    if (( ${#RISK_FLAGS[@]} > 0 )); then
        echo -e "  ${RED}${BOLD}Risk signals:${RESET}"
        for f in "${RISK_FLAGS[@]}"; do risk "$f"; done
        echo ""
    fi
    TRUST_SIGNALS=(); POSITIVE_FINDINGS=()
    for f in "${GOOD_FLAGS[@]}"; do
        case "$f" in
            SPF*|DMARC*|CDN*|Mail\ via*|Long-established*|Mobile*)
                TRUST_SIGNALS+=("$f") ;;
            *)
                POSITIVE_FINDINGS+=("$f") ;;
        esac
    done
    if (( ${#TRUST_SIGNALS[@]} > 0 )); then
        echo -e "  ${CYAN}${BOLD}Structural signals:${RESET}  ${GRAY}(infrastructure properties — not proof of safety)${RESET}"
        for f in "${TRUST_SIGNALS[@]}"; do echo -e "  ${CYAN}✦${RESET}  $f"; done
        echo ""
    fi
    if (( ${#POSITIVE_FINDINGS[@]} > 0 )); then
        echo -e "  ${GREEN}${BOLD}Positive findings:${RESET}"
        for f in "${POSITIVE_FINDINGS[@]}"; do good "$f"; done
    fi
fi

# ── 10. Verdict Rationale ─────────────────────────────────────────────────────
section "Verdict Rationale"
field_color "Reputation Verdict" "${VERDICT_COLOR}${BOLD}${VERDICT}${RESET}"
echo ""
RATIONALE_LINES=()
if [[ "$VT_MALICIOUS" != "N/A" || "$ABUSE_SCORE" != "N/A" ]]; then
    if (( vt_num > 0 && abuse_num > 0 )); then
        RATIONALE_LINES+=("Flagged by ${VT_MALICIOUS}/${VT_TOTAL_ENGINES} VirusTotal engines and AbuseIPDB score of ${ABUSE_SCORE}%.")
    elif (( vt_num > 0 )); then
        RATIONALE_LINES+=("Flagged by ${VT_MALICIOUS}/${VT_TOTAL_ENGINES} VirusTotal engines; AbuseIPDB shows no reports.")
    elif (( abuse_num > 0 )); then
        RATIONALE_LINES+=("AbuseIPDB confidence ${ABUSE_SCORE}% (${ABUSE_REPORTS} reports); VirusTotal shows clean.")
    else
        RATIONALE_LINES+=("Clean across ${VT_TOTAL_ENGINES} VirusTotal engines and ${ABUSE_REPORTS:-0} AbuseIPDB reports.")
    fi
fi
(( cve_num > 0 )) && RATIONALE_LINES+=("Shodan InternetDB lists ${cve_num} CVE(s) — vulnerability exposure, not a reputation signal.")
[[ "$VPN_CONFIRMED" == "true" ]] && {
    [[ -n "$VPN_DISPLAY_NAME" ]] \
        && RATIONALE_LINES+=("Traffic routed through ${VPN_DISPLAY_NAME} — true origin IP is masked.") \
        || RATIONALE_LINES+=("VPN or proxy detected — true origin IP is masked.")
}
(( REG_DAYS_SAFE >= 0 && REG_DAYS_SAFE <= 30 )) && \
    RATIONALE_LINES+=("Domain is only ${REG_DAYS_SAFE} days old — common indicator of phishing infrastructure.")
(( REG_DAYS_SAFE > 365 * 3 )) && \
    if [[ "$VERDICT" == "CLEAN" || "$VERDICT" == "UNKNOWN" ]]; then
        RATIONALE_LINES+=("Domain registered ~$(( REG_DAYS_SAFE / 365 )) years ago — consistent with a legitimate entity.")
    else
        RATIONALE_LINES+=("Age is a trust signal, but reputation indicators remain concerning.")
    fi
if [[ -n "$DOMAIN" ]]; then
    missing_dns=()
    [[ -z "$DNS_SPF"   || "$DNS_SPF"   == "N/A" ]] && missing_dns+=("SPF")
    [[ -z "$DNS_DMARC" || "$DNS_DMARC" == "N/A" ]] && missing_dns+=("DMARC")
    (( ${#missing_dns[@]} > 0 )) && \
        RATIONALE_LINES+=("Missing email authentication: ${missing_dns[*]} — increases spoofing risk.")
fi
(( ${#RATIONALE_LINES[@]} == 0 )) && \
    RATIONALE_LINES+=("Insufficient data — add API keys for a fuller picture.")
for line in "${RATIONALE_LINES[@]}"; do echo -e "  ${GRAY}→${RESET}  ${line}"; done

# ── 11. Collection Notes ──────────────────────────────────────────────────────
section "Collection Notes"
if (( ${#API_WARNINGS[@]} > 0 )); then
    warn_line "Some sources failed — treat missing values as unknown, not clean"
    for w in "${API_WARNINGS[@]}"; do echo -e "  ${GRAY}- ${w}${RESET}"; done
else
    good "All sources responded without errors"
fi
(( NO_CACHE == 1 )) && good "Cache bypassed (--no-cache)" \
    || good "Results cached in ${CACHE_DIR} (TTL ${CACHE_TTL}s)"
if (( ACTIVE_SCAN == 1 )); then
    warn_line "Active scan performed — TCP ports probed: ${PORT_LIST}"
    (( UDP_SCAN == 1 )) \
        && warn_line "UDP scan performed — ports: ${UDP_PORT_LIST}" \
        || good "UDP scan not run — use --udp-scan for high-value UDP ports"
else
    good "Passive mode only — no active port probing"
fi
(( DEMO_MODE == 1 )) && warn_line "Demo mode — all data is sample data, not real"
[[ -z "$SHODAN_PORTS" ]] && echo -e "  ${GRAY}ℹ  No Shodan InternetDB data (host may not be indexed)${RESET}"
[[ -z "$ABUSEIPDB_KEY"  ]] && echo -e "  ${GRAY}ℹ  Add ABUSEIPDB_KEY for abuse reputation scoring${RESET}"
[[ -z "$VIRUSTOTAL_KEY" ]] && echo -e "  ${GRAY}ℹ  Add VIRUSTOTAL_KEY for multi-engine malware detection${RESET}"

sep
echo -e "  ${GRAY}External tools: shodan.io · censys.io · urlscan.io · threatfox.abuse.ch${RESET}"
echo ""