#!/usr/bin/env bash

set -euo pipefail

readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly MAGENTA='\033[0;35m'
readonly CYAN='\033[0;36m'
readonly WHITE='\033[1;37m'
readonly NC='\033[0m'

TARGET=""
OUTPUT_DIR="pentest_reports"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
PORTS=""
THREADS=20
RATE="10000"
PROXY=""
RESUME=0
STEALTH=0
DEBUG=0
SUBNET=""
EXTREME=0

DO_FAST=0
DO_FULL=0
DO_VULN=0
DO_WEB=0
DO_SERVICE=0
DO_BRUTE=0
DO_UDP=0
DO_ALL=0
DO_DISCOVER=0
DO_FUZZ=0
DO_SNMP=0
DO_SMB=0
DO_DNS=0
DO_SSL=0
DO_S3=0
DO_API=0
DO_CRAWL=0
DO_HEADLESS=0
DO_MARIADB=0
DO_MSSQL=0
DO_REDIS=0
DO_MONGO=0
DO_POSTGRES=0
DO_MYSQL=0
DO_LDAP=0
DO_RABBITMQ=0
DO_KAFKA=0
DO_ELASTIC=0
DO_DOCKER=0
DO_K8S=0
DO_JENKINS=0
DO_GRAPHQL=0
DO_SWAGGER=0
DO_RCE=0
DO_XSS=0
DO_SQLI=0
DO_LFI=0
DO_SSRF=0
DO_CORS=0
DO_SUBDOMAIN=0
DO_GIT=0
DO_S3_BUCKETS=0
FAILED=0

NMAP_FAST_TIMEOUT="180s"
NMAP_VULN_TIMEOUT="1800s"
NMAP_WEB_TIMEOUT="1800s"
NMAP_FULL_TIMEOUT="3600s"
NMAP_UDP_TIMEOUT="900s"
NMAP_SERVICE_TIMEOUT="900s"
NMAP_BRUTE_TIMEOUT="600s"
NMAP_DISCOVER_TIMEOUT="300s"
NMAP_SNMP_TIMEOUT="300s"
NMAP_SMB_TIMEOUT="300s"
NMAP_DNS_TIMEOUT="300s"
NMAP_SSL_TIMEOUT="300s"

# Tool paths (auto-resolved)
NMAP_BIN=""
WHATWEB_BIN=""
NUCLEI_BIN=""
FFUF_BIN=""
GOBUSTER_BIN=""
HYDRA_BIN=""
MEDUSA_BIN=""
ARPSCAN_BIN=""
SEARCHSPLOIT_BIN=""
CURL_BIN=""
WGET_BIN=""
WAFW00F_BIN=""
NIKTO_BIN=""
DIRB_BIN=""
JFROG_BIN=""
AMASS_BIN=""
SUBFINDER_BIN=""
HTTPX_BIN=""
HTPASSWD_BIN=""
JOHN_BIN=""
HASHCAT_BIN=""
SQLMAP_BIN=""
XSSTRIKE_BIN=""
LFISUIT_BIN=""
COMMIX_BIN=""
S3SCANNER_BIN=""
CLOUDFLARE_BIN=""
MASSCAN_BIN=""
RUSTSCAN_BIN=""
NAABU_BIN=""
UNFURL_BIN=""
GAU_BIN=""
HTTPROBE_BIN=""
CHROMIUM_BIN=""
GITHUB_BIN=""
TRUFFLEHOG_BIN=""
GITLEAKS_BIN=""

resolve_tools() {
  for candidate in /usr/bin/nmap /usr/local/bin/nmap /snap/bin/nmap; do
    if [[ -x "$candidate" ]]; then NMAP_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/whatweb /usr/local/bin/whatweb /snap/bin/whatweb; do
    if [[ -x "$candidate" ]]; then WHATWEB_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/nuclei /usr/local/bin/nuclei /snap/bin/nuclei ~/go/bin/nuclei; do
    if [[ -x "$candidate" ]]; then NUCLEI_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/ffuf /usr/local/bin/ffuf /snap/bin/ffuf ~/go/bin/ffuf; do
    if [[ -x "$candidate" ]]; then FFUF_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/gobuster /usr/local/bin/gobuster /snap/bin/gobuster ~/go/bin/gobuster; do
    if [[ -x "$candidate" ]]; then GOBUSTER_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/hydra /usr/local/bin/hydra /snap/bin/hydra; do
    if [[ -x "$candidate" ]]; then HYDRA_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/medusa /usr/local/bin/medusa /snap/bin/medusa; do
    if [[ -x "$candidate" ]]; then MEDUSA_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/arp-scan /usr/local/bin/arp-scan /snap/bin/arp-scan; do
    if [[ -x "$candidate" ]]; then ARPSCAN_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/searchsploit /usr/local/bin/searchsploit /opt/exploitdb/searchsploit; do
    if [[ -x "$candidate" ]]; then SEARCHSPLOIT_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/curl /usr/local/bin/curl /snap/bin/curl; do
    if [[ -x "$candidate" ]]; then CURL_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/wget /usr/local/bin/wget /snap/bin/wget; do
    if [[ -x "$candidate" ]]; then WGET_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/wafw00f /usr/local/bin/wafw00f /snap/bin/wafw00f; do
    if [[ -x "$candidate" ]]; then WAFW00F_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/nikto /usr/local/bin/nikto /snap/bin/nikto; do
    if [[ -x "$candidate" ]]; then NIKTO_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/dirb /usr/local/bin/dirb /snap/bin/dirb; do
    if [[ -x "$candidate" ]]; then DIRB_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/amass /usr/local/bin/amass ~/go/bin/amass; do
    if [[ -x "$candidate" ]]; then AMASS_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/subfinder /usr/local/bin/subfinder ~/go/bin/subfinder; do
    if [[ -x "$candidate" ]]; then SUBFINDER_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/httpx /usr/local/bin/httpx ~/go/bin/httpx; do
    if [[ -x "$candidate" ]]; then HTTPX_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/sqlmap /usr/local/bin/sqlmap; do
    if [[ -x "$candidate" ]]; then SQLMAP_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/masscan /usr/local/bin/masscan; do
    if [[ -x "$candidate" ]]; then MASSCAN_BIN="$candidate"; break; fi
  done
  for candidate in /usr/bin/naabu /usr/local/bin/naabu ~/go/bin/naabu; do
    if [[ -x "$candidate" ]]; then NAABU_BIN="$candidate"; break; fi
  done
}

print_banner() {
  cat << 'EOF'
===========================================================================================
   ╔═╗╦═╗╔═╗╔╦╗╦╔═╗╔═╗╔╦╗   ╔═╗╦ ╦╔═╗╔═╗╦╔═╗╔╗╔╔═╗╦═╗
   ╠═╣╠╦╝║╣  ║║║║╣ ╚═╗ ║    ╚═╗║ ║║  ║ ║║║ ║║║║║╣ ╠╦╝
   ╩ ╩╩╚═╚═╝═╩╝╩╚═╝╚═╝ ╩    ╚═╝╚═╝╚═╝╚═╝╩╚═╝╝╚╝╚═╝╩╚═
   Enterprise Edition v4.0 - TOTAL DOMINATION
   Every module | Every tool | Every technique | Maximum depth
===========================================================================================
EOF
}

usage() {
  cat << EOF >&2
Usage: $0 <target> [--all] [--extreme] [options]

Target formats: IP | Subnet/CIDR | Hostname | Range

--all         Run every available module (recommended)
--extreme     Run absolutely everything with maximum aggressiveness
--fast        Quick port scan only
--full        Comprehensive scan
--web         Web app scan
--vuln        Vulnerability scan
--brute       Brute force
--service     Service detection
--udp         UDP scan
--discover    Host discovery
--fuzz        Fuzzing
--snmp        SNMP enumeration
--smb         SMB enumeration
--dns         DNS enumeration
--ssl         SSL/TLS audit
--api         API testing
--crawl       Web crawling
--git         Git recon
--rce         RCE checks
--xss         XSS scanning
--sqli        SQLi scanning
--lfi         LFI scanning
--ssrf        SSRF checks
Options: --ports --threads --rate --proxy --stealth --resume --output-dir --debug
EOF
}

validate_target() {
  local target="$1"
  if [[ "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    IFS='.' read -r -a octets <<< "$target"
    for octet in "${octets[@]}"; do
      if (( octet < 0 || octet > 255 )); then echo -e "${RED}[!] Invalid IP${NC}" >&2; exit 1; fi
    done
    return 0
  fi
  if [[ "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; then
    local cidr="${target#*/}"; if (( cidr < 0 || cidr > 32 )); then echo -e "${RED}[!] Invalid CIDR${NC}" >&2; exit 1; fi
    SUBNET="$target"; return 0
  fi
  if [[ "$target" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}-[0-9]{1,3}$ ]]; then return 0; fi
  if command -v host >/dev/null 2>&1; then if host "$target" >/dev/null 2>&1; then return 0; fi; fi
  if command -v nslookup >/dev/null 2>&1; then if nslookup "$target" >/dev/null 2>&1; then return 0; fi; fi
  if command -v getent >/dev/null 2>&1; then if getent hosts "$target" >/dev/null 2>&1; then return 0; fi; fi
  echo -e "${RED}[!] Invalid target: $target${NC}" >&2; exit 1
}

validate_ports() {
  local ports="$1"
  if [[ -z "$ports" ]]; then return 0; fi
  if ! [[ "$ports" =~ ^[0-9]{1,5}([,-][0-9]{1,5})*$ ]]; then echo -e "${RED}[!] Invalid port format${NC}" >&2; exit 1; fi
}

check_dependencies() {
  resolve_tools
  local missing=0
  [[ -z "$NMAP_BIN" ]] && echo -e "${RED}[!] nmap required${NC}" >&2 && missing=1
  [[ -z "$CURL_BIN" ]] && echo -e "${RED}[!] curl required${NC}" >&2 && missing=1
  if (( missing )); then exit 1; fi
  echo -e "${GREEN}[+] Core tools resolved${NC}"
  echo -e "${GREEN}[+] nmap: ${NMAP_BIN:-not found}${NC}"
  echo -e "${GREEN}[+] curl: ${CURL_BIN:-not found}${NC}"
  echo -e "${GREEN}[+] whatweb: ${WHATWEB_BIN:-not found}${NC}"
  echo -e "${GREEN}[+] nuclei: ${NUCLEI_BIN:-not found}${NC}"
  echo -e "${GREEN}[+] ffuf: ${FFUF_BIN:-not found}${NC}"
  echo -e "${GREEN}[+] gobuster: ${GOBUSTER_BIN:-not found}${NC}"
  echo -e "${GREEN}[+] hydra: ${HYDRA_BIN:-not found}${NC}"
  echo -e "${GREEN}[+] masscan: ${MASSCAN_BIN:-not found}${NC}"
  echo -e "${GREEN}[+] naabu: ${NAABU_BIN:-not found}${NC}"
}

init_output() {
  REPORT_BASE="${OUTPUT_DIR}/${TARGET}_${TIMESTAMP}"
  mkdir -p "${REPORT_BASE}/nmap" "${REPORT_BASE}/web" "${REPORT_BASE}/web/screenshots" \
           "${REPORT_BASE}/exploits" "${REPORT_BASE}/brute" "${REPORT_BASE}/discovery" \
           "${REPORT_BASE}/logs" "${REPORT_BASE}/fuzz" "${REPORT_BASE}/snmp" "${REPORT_BASE}/smb" \
           "${REPORT_BASE}/dns" "${REPORT_BASE}/ssl" "${REPORT_BASE}/api" "${REPORT_BASE}/crawl" \
           "${REPORT_BASE}/git" "${REPORT_BASE}/s3" "${REPORT_BASE}/databases" "${REPORT_BASE}/subdomains" \
           "${REPORT_BASE}/cloud" "${REPORT_BASE}/recon" "${REPORT_BASE}/payloads"
  cat > "${REPORT_BASE}/scan_config.txt" <<- EOF
Target: $TARGET
Timestamp: $(date)
User: $(whoami 2>/dev/null || echo unknown)
PWD: $(pwd)
Ports: ${PORTS:-all}
Extreme: $EXTREME
EOF
}

run_logged_command() {
  local label="$1"; shift
  local output_file="$1"; shift
  echo -e "${CYAN}[*] ${label}...${NC}"
  if (( RESUME == 1 )) && [[ -f "$output_file" ]] && [[ -s "$output_file" ]]; then
    echo -e "${YELLOW}[*] Skipping ${label} (resume)${NC}"; return 0
  fi
  local cmd_log="${REPORT_BASE}/logs/commands.log"
  { echo "=== $(date) ==="; echo "LABEL: $label"; echo "CMD: $*"; } >> "$cmd_log"
  set +e
  "$@" 2>&1 | tee -a "$output_file"
  local st=${PIPESTATUS[0]}
  set -e
  if [[ "$st" -eq 124 ]]; then echo -e "${YELLOW}[WARN] ${label} timed out${NC}" | tee -a "$output_file"; echo "[TIMEOUT]" >> "$cmd_log"; FAILED=1; return 0; fi
  if [[ "$st" -ne 0 ]]; then echo -e "${YELLOW}[WARN] ${label} failed (code $st)${NC}" | tee -a "$output_file"; echo "[FAIL $st]" >> "$cmd_log"; FAILED=1; return 0; fi
  echo "[OK]" >> "$cmd_log"; return 0
}

build_nmap_opts() {
  local opts=""
  (( STEALTH == 1 )) && opts="$opts -T2 --max-retries 1 --min-rate 10 --max-rate 50" || opts="$opts -T4 --min-rate $RATE"
  [[ -n "$PROXY" ]] && opts="$opts --proxies $PROXY"
  (( DEBUG == 1 )) && opts="$opts -v"
  echo "$opts"
}

# ====================================================
# MODULE: DISCOVERY
# ====================================================
scan_discover() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] DISCOVERY${NC}"
  
  # DNS resolution
  run_logged_command "DISCOVER / host resolution" "${REPORT_BASE}/discovery/target_info.txt" \
    bash -c "host $target 2>&1 || nslookup $target 2>&1 || dig $target 2>&1 || true"
  
  # Ping sweep all methods
  run_logged_command "DISCOVER / ping sweep" "${REPORT_BASE}/discovery/ping_sweep.txt" \
    timeout "$NMAP_DISCOVER_TIMEOUT" "$NMAP_BIN" -sn -T4 "$target" -oN "${REPORT_BASE}/discovery/ping_sweep.txt"
  
  run_logged_command "DISCOVER / ping sweep no-ping" "${REPORT_BASE}/discovery/ping_sweep2.txt" \
    timeout "$NMAP_DISCOVER_TIMEOUT" "$NMAP_BIN" -sn -Pn -T4 "$target" -oN "${REPORT_BASE}/discovery/ping_sweep2.txt"
  
  # ARP scan
  [[ -n "$ARPSCAN_BIN" ]] && run_logged_command "DISCOVER / arp-scan" "${REPORT_BASE}/discovery/arp_scan.txt" \
    timeout "$NMAP_DISCOVER_TIMEOUT" "$ARPSCAN_BIN" --local --retry=3 2>/dev/null || true
  
  # Masscan for wide-range discovery
  [[ -n "$MASSCAN_BIN" ]] && run_logged_command "DISCOVER / masscan ping" "${REPORT_BASE}/discovery/masscan_discover.txt" \
    timeout 60 "$MASSCAN_BIN" --ping -p 80 "$target" --rate=1000 -oJ "${REPORT_BASE}/discovery/masscan_discover.json" 2>/dev/null || true
  
  grep -oP 'Nmap scan report for \K\S+' "${REPORT_BASE}/discovery/ping_sweep.txt" "${REPORT_BASE}/discovery/ping_sweep2.txt" 2>/dev/null | \
    tee "${REPORT_BASE}/discovery/live_hosts.txt" || true
}

# ====================================================
# MODULE: FAST / PORT SCAN
# ====================================================
scan_fast() {
  local nmap_target="$1"; local nmap_ports="$2"
  local nmap_opts; nmap_opts=$(build_nmap_opts)
  echo -e "${MAGENTA}${WHITE}[MODULE] PORT SCAN${NC}"
  
  # Full TCP port range
  run_logged_command "FAST / all TCP ports" "${REPORT_BASE}/nmap/fast.txt" \
    timeout 600 "$NMAP_BIN" $nmap_opts -sT -Pn -p- --open --reason \
    -oN "${REPORT_BASE}/nmap/fast.txt" -oX "${REPORT_BASE}/nmap/fast.xml" \
    "$nmap_target"
  
  # Masscan for speed
  [[ -n "$MASSCAN_BIN" ]] && run_logged_command "FAST / masscan all ports" "${REPORT_BASE}/nmap/masscan_scan.txt" \
    timeout 120 "$MASSCAN_BIN" -p1-65535 "$nmap_target" --rate=10000 -oJ "${REPORT_BASE}/nmap/masscan_scan.json" 2>/dev/null || true
  
  # Naabu
  [[ -n "$NAABU_BIN" ]] && run_logged_command "FAST / naabu scan" "${REPORT_BASE}/nmap/naabu_scan.txt" \
    timeout 120 "$NAABU_BIN" -host "$nmap_target" -p - -rate 1000 -o "${REPORT_BASE}/nmap/naabu_scan.txt" 2>/dev/null || true
  
  # Extract open ports
  grep '^[0-9]' "${REPORT_BASE}/nmap/fast.txt" 2>/dev/null | grep '/open/' | cut -d'/' -f1 | paste -sd, > "${REPORT_BASE}/discovered_ports.txt" || true
  local dp; dp=$(cat "${REPORT_BASE}/discovered_ports.txt" 2>/dev/null || echo "")
  [[ -n "$dp" ]] && echo -e "${GREEN}[+] Open ports: $dp${NC}" || echo -e "${YELLOW}[!] No open ports found${NC}"
}

# ====================================================
# MODULE: SERVICE DETECTION
# ====================================================
scan_service() {
  local nmap_target="$1"; local nmap_ports="$2"
  local nmap_opts; nmap_opts=$(build_nmap_opts)
  echo -e "${MAGENTA}${WHITE}[MODULE] SERVICE DETECTION${NC}"
  local dp; dp=$(cat "${REPORT_BASE}/discovered_ports.txt" 2>/dev/null || echo "${nmap_ports:-1-65535}")
  
  # Deep service scan
  run_logged_command "SERVICE / version + OS + scripts" "${REPORT_BASE}/nmap/service.txt" \
    timeout "$NMAP_SERVICE_TIMEOUT" "$NMAP_BIN" $nmap_opts -sT -Pn -sV -sC -O --traceroute \
    -p "$dp" --version-intensity 9 -A \
    -oN "${REPORT_BASE}/nmap/service.txt" -oX "${REPORT_BASE}/nmap/service.xml" \
    "$nmap_target"
  
  # All service-specific scripts
  run_logged_command "SERVICE / all default scripts" "${REPORT_BASE}/nmap/service_scripts.txt" \
    timeout "$NMAP_SERVICE_TIMEOUT" "$NMAP_BIN" $nmap_opts -sT -Pn -sV \
    -p "$dp" --script="default,banner,http-title,ssl-enum-ciphers,ftp-anon,ssh2-enum-algos,smtp-commands,pop3-capabilities,imap-capabilities" \
    -oN "${REPORT_BASE}/nmap/service_scripts.txt" \
    "$nmap_target"
}

# ====================================================
# MODULE: UDP SCAN
# ====================================================
scan_udp() {
  local nmap_target="$1"
  local nmap_opts; nmap_opts=$(build_nmap_opts)
  echo -e "${MAGENTA}${WHITE}[MODULE] UDP SCAN${NC}"
  
  # Top 1000 UDP ports
  run_logged_command "UDP / top 1000" "${REPORT_BASE}/nmap/udp.txt" \
    timeout "$NMAP_UDP_TIMEOUT" "$NMAP_BIN" $nmap_opts -sU -Pn --top-ports 1000 \
    -oN "${REPORT_BASE}/nmap/udp.txt" \
    "$nmap_target"
  
  # Common UDP services
  run_logged_command "UDP / common services" "${REPORT_BASE}/nmap/udp_common.txt" \
    timeout 300 "$NMAP_BIN" $nmap_opts -sU -Pn -p 53,67,68,69,123,135,137,138,139,161,162,500,514,520,631,1434,1900,4500,5353 \
    --script="dns-*,snmp-*,dhcp-discover,ntp-monlist" \
    -oN "${REPORT_BASE}/nmap/udp_common.txt" \
    "$nmap_target"
}

# ====================================================
# MODULE: VULNERABILITY
# ====================================================
scan_vuln() {
  local nmap_target="$1"
  local nmap_opts; nmap_opts=$(build_nmap_opts)
  echo -e "${MAGENTA}${WHITE}[MODULE] VULNERABILITY${NC}"
  local dp; dp=$(cat "${REPORT_BASE}/discovered_ports.txt" 2>/dev/null || echo "${PORTS:-1-65535}")
  
  # ALL vulnerability scripts
  run_logged_command "VULN / all NSE vuln" "${REPORT_BASE}/nmap/vuln.txt" \
    timeout "$NMAP_VULN_TIMEOUT" "$NMAP_BIN" $nmap_opts -sT -Pn -sV \
    -p "$dp" --script="vuln,exploit,exploit-db" --script-args=unsafe=1 \
    --script-timeout 300s \
    -oN "${REPORT_BASE}/nmap/vuln.txt" -oX "${REPORT_BASE}/nmap/vuln.xml" \
    "$nmap_target"
  
  # All NSE categories
  run_logged_command "VULN / all NSE categories" "${REPORT_BASE}/nmap/nse_all.txt" \
    timeout 1200 "$NMAP_BIN" $nmap_opts -sT -Pn -sV \
    -p "$dp" --script="all" --script-timeout 180s \
    -oN "${REPORT_BASE}/nmap/nse_all.txt" \
    "$nmap_target"
  
  # searchsploit
  [[ -n "$SEARCHSPLOIT_BIN" ]] && run_logged_command "VULN / searchsploit broad" "${REPORT_BASE}/exploits/searchsploit.txt" \
    timeout 300 bash -c "'$SEARCHSPLOIT_BIN' $TARGET 2>/dev/null | head -100" >> "${REPORT_BASE}/exploits/searchsploit.txt" || true
}

# ====================================================
# MODULE: WEB
# ====================================================
scan_web() {
  local target="$1"; local raw_ports="$2"
  echo -e "${MAGENTA}${WHITE}[MODULE] WEB APPLICATION${NC}"
  
  local web_ports="$raw_ports"
  if [[ -z "$web_ports" ]]; then
    local dp; dp=$(cat "${REPORT_BASE}/discovered_ports.txt" 2>/dev/null || echo "")
    if [[ -n "$dp" ]]; then
      IFS=',' read -r -a all_ports <<< "$dp"
      for p in "${all_ports[@]}"; do
        [[ "$p" =~ ^(80|443|8080|8443|3000|5000|8000|8888|9000|9443|9090|3001|5001|7001|9200|1337|9001|8081|9002|7070|1313|30001|30000|31337|8889|10000|9009|4000|4443|7443|10443|9444|8100|8200|8300|8444|3443|2345|3636|4321|5002|5555|6000|6001|6002|6443|6999|7002|7676|8001|8008|8010|8020|8043|8060|8069|8070|8082|8083|8085|8086|8087|8088|8089|8090|8091|8092|8093|8094|8095|8096|8097|8098|8099|8880|9003|9043|9060|9080|9091|9092|9093|9094|9095|9096|9097|9098|9099|9444|9800|18080|18081|18082|20000|20080|21000|27000|28000|28443|29000|32768|32769|32770|32771|32772|32773|32774|32775|32776|32777|32778|32779|32780|32781|32782|32783|32784|32785|43278|50011|50012|50013|50014|50015|50016|50017|50018|50019|50020|50021|50022|50023|50024|50025|50026|50027|50028|50029|50030) ]] && \
          web_ports="${web_ports}${web_ports:+,}$p"
      done
    fi
    [[ -z "$web_ports" ]] && web_ports="80,443,8080,8443,8000,3000,5000,9000,9090,9443,8888"
  fi
  
  local web_proxy=""; [[ -n "$PROXY" ]] && web_proxy="-x $PROXY"
  
  IFS=',' read -r -a ports_array <<< "$web_ports"
  for port in "${ports_array[@]}"; do
    [[ -z "$port" ]] && continue
    local protocol="http"; [[ "$port" =~ ^(443|8443|9443|9444|7443|10443|4443|3443|6443)$ ]] && protocol="https"
    local urls=("${protocol}://${target}:${port}")
    [[ "$port" != "80" && "$port" != "443" ]] && { [[ "$protocol" == "http" ]] && urls+=("https://${target}:${port}") || urls+=("http://${target}:${port}"); }
    
    for base_url in "${urls[@]}"; do
      local http_code=$("$CURL_BIN" ${PROXY:+--proxy "$PROXY"} -sk --connect-timeout 5 -o /dev/null -w "%{http_code}" "$base_url" 2>/dev/null || echo "")
      [[ -z "$http_code" || "$http_code" == "000" ]] && { echo -e "${YELLOW}[-] No response: $base_url${NC}"; continue; }
      echo -e "${GREEN}[+] Web: $base_url (HTTP $http_code)${NC}"
      
      echo "$base_url" >> "${REPORT_BASE}/web/live_urls.txt"
      echo "$http_code" >> "${REPORT_BASE}/web/http_codes.txt"
      
      # Save page + headers
      "$CURL_BIN" ${PROXY:+--proxy "$PROXY"} -sk -L -D "${REPORT_BASE}/web/headers_${port}.txt" \
        -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36" \
        -o "${REPORT_BASE}/web/page_${port}.html" "$base_url" 2>/dev/null || true
      
      # whatweb
      [[ -n "$WHATWEB_BIN" ]] && run_logged_command "WEB / whatweb:${port}" "${REPORT_BASE}/web/whatweb.txt" \
        timeout 120 "$WHATWEB_BIN" --color=never --log-verbose="${REPORT_BASE}/web/whatweb_${port}.txt" $web_proxy "$base_url" 2>/dev/null || true
      
      # wafw00f
      [[ -n "$WAFW00F_BIN" ]] && run_logged_command "WEB / wafw00f:${port}" "${REPORT_BASE}/web/wafw00f_${port}.txt" \
        timeout 60 "$WAFW00F_BIN" "$base_url" -o "${REPORT_BASE}/web/wafw00f_${port}.txt" 2>/dev/null || true
      
      # nuclei - all templates
      [[ -n "$NUCLEI_BIN" ]] && run_logged_command "WEB / nuclei full:${port}" "${REPORT_BASE}/web/nuclei_${port}.txt" \
        timeout 600 "$NUCLEI_BIN" -u "$base_url" $web_proxy -severity critical,high,medium,low,info \
        -rate-limit 300 -concurrency 100 -o "${REPORT_BASE}/web/nuclei_${port}.txt" 2>/dev/null || true
      
      # nikto
      [[ -n "$NIKTO_BIN" ]] && run_logged_command "WEB / nikto:${port}" "${REPORT_BASE}/web/nikto_${port}.txt" \
        timeout 300 perl "$NIKTO_BIN" -h "$base_url" -ssl "$([[ "$protocol" == "https" ]] && echo 1 || echo 0)" \
        -Format txt -output "${REPORT_BASE}/web/nikto_${port}.txt" 2>/dev/null || true
      
      # gobuster - all modes
      if [[ -n "$GOBUSTER_BIN" ]]; then
        run_logged_command "WEB / gobuster dir:${port}" "${REPORT_BASE}/web/gobuster_dir_${port}.txt" \
          timeout 300 "$GOBUSTER_BIN" dir -u "$base_url" -w /usr/share/wordlists/dirb/common.txt \
          -t "$THREADS" -q -x php,asp,aspx,jsp,do,action,html,htm,txt,xml,json,js,css,png,jpg,gif,svg,bak,old,zip,tar,gz,sql,env,config,yml,yaml,log,db -o "${REPORT_BASE}/web/gobuster_dir_${port}.txt" 2>/dev/null || true
        
        run_logged_command "WEB / gobuster dns:${port}" "${REPORT_BASE}/web/gobuster_dns_${port}.txt" \
          timeout 300 "$GOBUSTER_BIN" dns -d "$target" -w /usr/share/wordlists/dirb/common.txt \
          -t 50 -o "${REPORT_BASE}/web/gobuster_dns_${port}.txt" 2>/dev/null || true
      fi
      
      # ffuf - common extensions + paths
      if [[ -n "$FFUF_BIN" ]]; then
        for ext in php asp aspx jsp do action html txt xml json js bak old zip tar gz sql env config yml yaml log db; do
          run_logged_command "WEB / ffuf .${ext}:${port}" "${REPORT_BASE}/web/ffuf_${port}.txt" \
            timeout 120 "$FFUF_BIN" -u "$base_url/FUZZ" -w /usr/share/wordlists/dirb/common.txt \
            -e ".${ext}" -t "$THREADS" -c -ac -o "${REPORT_BASE}/web/ffuf_${port}.txt" 2>/dev/null || true
        done
      fi
      
      # dirb
      [[ -n "$DIRB_BIN" ]] && run_logged_command "WEB / dirb:${port}" "${REPORT_BASE}/web/dirb_${port}.txt" \
        timeout 300 "$DIRB_BIN" "$base_url" /usr/share/wordlists/dirb/common.txt -o "${REPORT_BASE}/web/dirb_${port}.txt" 2>/dev/null || true
      
      # httpx probing
      [[ -n "$HTTPX_BIN" ]] && run_logged_command "WEB / httpx:${port}" "${REPORT_BASE}/web/httpx_${port}.txt" \
        timeout 60 echo "$base_url" | "$HTTPX_BIN" -sc -cl -ct -location -title -web-server -o "${REPORT_BASE}/web/httpx_${port}.txt" 2>/dev/null || true
    done
  done
}

# ====================================================
# MODULE: BRUTE FORCE
# ====================================================
scan_brute() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] BRUTE FORCE${NC}"
  local port_list="${PORTS:-$(cat "${REPORT_BASE}/discovered_ports.txt" 2>/dev/null || echo '21,22,23,25,53,80,110,111,135,139,143,161,389,443,445,465,500,514,587,593,636,993,995,1025,1026,1027,1028,1029,1030,1433,1521,2049,2100,2375,2376,3000,3128,3306,3389,3632,4369,5000,5432,5555,5632,5900,5901,5984,5985,5986,6000,6379,6666,6667,7001,7070,8000,8080,8443,8888,9000,9090,9200,9300,9418,11211,27017,27018,50070,50075')}"
  
  local wordlist_dir="${REPORT_BASE}/brute/wordlists"
  mkdir -p "$wordlist_dir"
  
  local users=("root" "admin" "administrator" "user" "test" "guest" "ubnt" "pi" "mysql" "postgres" "oracle" "sa" "django" "www-data" "backup" "sysadmin" "operator" "demo" "support" "info" "admin123" "manager" "supervisor" "helpdesk" "git" "jenkins" "tomcat" "deploy" "app" "web" "nagios" "zabbix" "icinga" "munin" "cacti" "observium" "librenms" "prtg" "solarwinds" "netmon" "snmp" "snmpadmin" "snmpuser" "public" "private")
  local passes=("root" "admin" "password" "123456" "12345" "12345678" "1234" "123" "1" "password123" "admin123" "admin123456" "test" "guest" "toor" "ubnt" "raspberry" "changeme" "" "Passw0rd" "P@ssw0rd" "Pass1234" "letmein" "welcome" "Welcome1" "Welcome123" "qwerty" "qwerty123" "abc123" "iloveyou" "master" "sunshine" "princess" "passw0rd" "adminadmin" "administrator" "backup" "sysadmin" "Operator" "admin1" "admin2" "admin3" "Admin1" "Admin123" "root123" "toor123" "vagrant" "vagrant123" "secret" "secret123" "cisco" "cisco123" "router" "switch" "h3c" "huawei" "juniper" "juniper123" "snmp" "snmpadmin" "public" "private")
  
  printf '%s\n' "${users[@]}" > "${wordlist_dir}/users.txt"
  printf '%s\n' "${passes[@]}" > "${wordlist_dir}/passwords.txt"
  
  # SSH
  echo "$port_list" | grep -q '22' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / SSH" "${REPORT_BASE}/brute/ssh_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/ssh_brute.txt" ssh://"$target" 2>/dev/null || true
  
  # FTP
  echo "$port_list" | grep -q '21' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / FTP" "${REPORT_BASE}/brute/ftp_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/ftp_brute.txt" ftp://"$target" 2>/dev/null || true
  
  # RDP
  echo "$port_list" | grep -q '3389' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / RDP" "${REPORT_BASE}/brute/rdp_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/rdp_brute.txt" rdp://"$target" 2>/dev/null || true
  
  # MySQL
  echo "$port_list" | grep -q '3306' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / MySQL" "${REPORT_BASE}/brute/mysql_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/mysql_brute.txt" mysql://"$target" 2>/dev/null || true
  
  # PostgreSQL
  echo "$port_list" | grep -q '5432' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / PostgreSQL" "${REPORT_BASE}/brute/postgres_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/postgres_brute.txt" postgres://"$target" 2>/dev/null || true
  
  # SMB
  echo "$port_list" | grep -qE '445|139' && [[ -n "$MEDUSA_BIN" ]] && \
    run_logged_command "BRUTE / SMB" "${REPORT_BASE}/brute/smb_brute.txt" \
    timeout 600 "$MEDUSA_BIN" -h "$target" -U "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -M smbnt -n 445 -f -O "${REPORT_BASE}/brute/smb_brute.txt" 2>/dev/null || true
  
  # Telnet
  echo "$port_list" | grep -q '23' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / Telnet" "${REPORT_BASE}/brute/telnet_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/telnet_brute.txt" telnet://"$target" 2>/dev/null || true
  
  # HTTP Basic Auth
  echo "$port_list" | grep -qE '80|443|8080|8443' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / HTTP get" "${REPORT_BASE}/brute/http_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/http_brute.txt" "http-get://${target}" 2>/dev/null || true
  
  # VNC
  echo "$port_list" | grep -qE '5900|5901' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / VNC" "${REPORT_BASE}/brute/vnc_brute.txt" \
    timeout 600 "$HYDRA_BIN" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/vnc_brute.txt" vnc://"$target" 2>/dev/null || true
  
  # Redis
  echo "$port_list" | grep -q '6379' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / Redis" "${REPORT_BASE}/brute/redis_brute.txt" \
    timeout 600 "$HYDRA_BIN" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/redis_brute.txt" redis://"$target" 2>/dev/null || true
  
  # MongoDB
  echo "$port_list" | grep -qE '27017|27018' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / MongoDB" "${REPORT_BASE}/brute/mongo_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/mongo_brute.txt" mongodb://"$target" 2>/dev/null || true
  
  # WinRM
  echo "$port_list" | grep -qE '5985|5986' && [[ -n "$HYDRA_BIN" ]] && \
    run_logged_command "BRUTE / WinRM" "${REPORT_BASE}/brute/winrm_brute.txt" \
    timeout 600 "$HYDRA_BIN" -L "${wordlist_dir}/users.txt" -P "${wordlist_dir}/passwords.txt" -f -F -t 4 -o "${REPORT_BASE}/brute/winrm_brute.txt" "$(echo "$port_list" | grep -q '5986' && echo "https://" || echo "http://")${target}:5985/wsman" 2>/dev/null || true
}

# ====================================================
# MODULE: SNMP
# ====================================================
scan_snmp() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] SNMP${NC}"
  run_logged_command "SNMP / scan" "${REPORT_BASE}/snmp/snmp_scan.txt" \
    timeout "$NMAP_SNMP_TIMEOUT" "$NMAP_BIN" -sU -Pn -p 161,162 --script="snmp-*" "$target" \
    -oN "${REPORT_BASE}/snmp/snmp_scan.txt" 2>/dev/null || true
}

# ====================================================
# MODULE: SMB
# ====================================================
scan_smb() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] SMB${NC}"
  run_logged_command "SMB / scan" "${REPORT_BASE}/smb/smb_scan.txt" \
    timeout "$NMAP_SMB_TIMEOUT" "$NMAP_BIN" -sT -Pn -p 139,445 --script="smb-*" --script-args=unsafe=1 \
    "$target" -oN "${REPORT_BASE}/smb/smb_scan.txt" 2>/dev/null || true
}

# ====================================================
# MODULE: DNS
# ====================================================
scan_dns() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] DNS${NC}"
  run_logged_command "DNS / enumeration" "${REPORT_BASE}/dns/dns_enum.txt" \
    timeout "$NMAP_DNS_TIMEOUT" "$NMAP_BIN" -sT -Pn -p 53 --script="dns-*" "$target" \
    -oN "${REPORT_BASE}/dns/dns_enum.txt" 2>/dev/null || true
  # DNS zone transfer attempt
  run_logged_command "DNS / zone transfer" "${REPORT_BASE}/dns/zone_transfer.txt" \
    timeout 30 bash -c "dig axfr @$target $target 2>&1" >> "${REPORT_BASE}/dns/zone_transfer.txt" || true
  run_logged_command "DNS / common records" "${REPORT_BASE}/dns/common_records.txt" \
    timeout 60 bash -c "for t in A AAAA MX TXT NS CNAME SOA SRV; do dig $target \$t +short 2>&1; done" >> "${REPORT_BASE}/dns/common_records.txt" || true
}

# ====================================================
# MODULE: SSL/TLS
# ====================================================
scan_ssl() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] SSL/TLS${NC}"
  run_logged_command "SSL / cipher scan" "${REPORT_BASE}/ssl/ssl_scan.txt" \
    timeout "$NMAP_SSL_TIMEOUT" "$NMAP_BIN" -sT -Pn -p 443,8443,9443,465,993,995 --script="ssl-*" \
    "$target" -oN "${REPORT_BASE}/ssl/ssl_scan.txt" 2>/dev/null || true
}

# ====================================================
# MODULE: DATABASES
# ====================================================
scan_databases() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] DATABASES${NC}"
  run_logged_command "DB / MySQL" "${REPORT_BASE}/databases/mysql_scan.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p 3306 --script="mysql-*" "$target" -oN "${REPORT_BASE}/databases/mysql_scan.txt" 2>/dev/null || true
  run_logged_command "DB / PostgreSQL" "${REPORT_BASE}/databases/postgres_scan.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p 5432 --script="pgsql-*" "$target" -oN "${REPORT_BASE}/databases/postgres_scan.txt" 2>/dev/null || true
  run_logged_command "DB / MSSQL" "${REPORT_BASE}/databases/mssql_scan.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p 1433 --script="ms-sql-*" "$target" -oN "${REPORT_BASE}/databases/mssql_scan.txt" 2>/dev/null || true
  run_logged_command "DB / Oracle" "${REPORT_BASE}/databases/oracle_scan.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p 1521 --script="oracle-*" "$target" -oN "${REPORT_BASE}/databases/oracle_scan.txt" 2>/dev/null || true
  run_logged_command "DB / MongoDB" "${REPORT_BASE}/databases/mongo_scan.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p 27017,27018 --script="mongodb-*" "$target" -oN "${REPORT_BASE}/databases/mongo_scan.txt" 2>/dev/null || true
  run_logged_command "DB / Redis" "${REPORT_BASE}/databases/redis_scan.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p 6379 --script="redis-*" "$target" -oN "${REPORT_BASE}/databases/redis_scan.txt" 2>/dev/null || true
  run_logged_command "DB / CouchDB" "${REPORT_BASE}/databases/couchdb_scan.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p 5984 --script="couchdb-*" "$target" -oN "${REPORT_BASE}/databases/couchdb_scan.txt" 2>/dev/null || true
  run_logged_command "DB / Elasticsearch" "${REPORT_BASE}/databases/elastic_scan.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p 9200,9300 --script="http-*" "$target" -oN "${REPORT_BASE}/databases/elastic_scan.txt" 2>/dev/null || true
}

# ====================================================
# MODULE: API
# ====================================================
scan_api() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] API${NC}"
  local urls=()
  [[ -f "${REPORT_BASE}/web/live_urls.txt" ]] && mapfile -t urls < "${REPORT_BASE}/web/live_urls.txt"
  [[ ${#urls[@]} -eq 0 ]] && urls=("http://${target}:80" "https://${target}:443" "http://${target}:8080" "https://${target}:8443")
  
  for base_url in "${urls[@]}"; do
    for endpoint in /api /api/v1 /api/v2 /api/v3 /swagger /swagger.json /swagger/v1/swagger.json /api-docs /openapi.json /graphql /graphiql /playground /rest /rest/v1 /soap /wsdl /v1 /v2 /v3 /docs /redoc; do
      local code=$("$CURL_BIN" ${PROXY:+--proxy "$PROXY"} -sk --connect-timeout 3 -o /dev/null -w "%{http_code}" "${base_url}${endpoint}" 2>/dev/null || echo "")
      [[ -n "$code" && "$code" != "000" && "$code" != "404" ]] && \
        echo "${base_url}${endpoint} -> $code" >> "${REPORT_BASE}/api/endpoints.txt"
    done
  done
  
  [[ -n "$NUCLEI_BIN" ]] && run_logged_command "API / nuclei api" "${REPORT_BASE}/api/nuclei_api.txt" \
    timeout 300 "$NUCLEI_BIN" -u "https://${target}" $web_proxy -tags api,graphql,swagger -o "${REPORT_BASE}/api/nuclei_api.txt" 2>/dev/null || true
}

# ====================================================
# MODULE: RECON / OSINT
# ====================================================
scan_recon() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] RECON / OSINT${NC}"
  
  # WHOIS
  run_logged_command "RECON / whois" "${REPORT_BASE}/recon/whois.txt" \
    timeout 30 bash -c "whois $target 2>&1 | head -100" >> "${REPORT_BASE}/recon/whois.txt" || true
  
  # HTTP headers analysis
  if [[ -f "${REPORT_BASE}/web/headers_summary.txt" ]]; then
    grep -i "server\|x-powered-by\|x-aspnet\|x-framework\|x-drupal\|x-generator\|x-nginx\|x-apache\|x-iis\|x-openresty\|x-python\|x-ruby\|x-php\|x-node\|x-express\|x-java\|x-tomcat\|x-jboss\|x-glassfish\|x-wildfly\|x-weblogic\|x-websphere\|x-jetty\|x-undertow\|x-netty\|x-gunicorn\|x-uwsgi\|x-wsgi\|x-caddy\|x-traefik\|x-haproxy" \
      "${REPORT_BASE}/web/headers_summary.txt" > "${REPORT_BASE}/recon/tech_headers.txt" 2>/dev/null || true
  fi
  
  # Technology detection from whatweb results
  [[ -f "${REPORT_BASE}/web/whatweb.txt" ]] && cp "${REPORT_BASE}/web/whatweb.txt" "${REPORT_BASE}/recon/technologies.txt" 2>/dev/null || true
}

# ====================================================
# MODULE: GIT RECON
# ====================================================
scan_git() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] GIT${NC}"
  local urls=()
  [[ -f "${REPORT_BASE}/web/live_urls.txt" ]] && mapfile -t urls < "${REPORT_BASE}/web/live_urls.txt"
  [[ ${#urls[@]} -eq 0 ]] && urls=("http://${target}:80" "https://${target}:443" "http://${target}:8080" "https://${target}:8443")
  
  for base_url in "${urls[@]}"; do
    for path in /.git/ /.git/config /.git/HEAD /.gitignore /.gitattributes; do
      local code=$("$CURL_BIN" ${PROXY:+--proxy "$PROXY"} -sk --connect-timeout 3 -o /dev/null -w "%{http_code}" "${base_url}${path}" 2>/dev/null || echo "")
      [[ -n "$code" && "$code" != "000" && "$code" != "404" ]] && \
        echo "FOUND: ${base_url}${path} -> $code" >> "${REPORT_BASE}/git/git_findings.txt"
    done
  done
}

# ====================================================
# MODULE: S3 / CLOUD
# ====================================================
scan_cloud() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] CLOUD / S3${NC}"
  # Common cloud endpoints
  local cloud_domains=("s3.amazonaws.com" "s3.us-east-1.amazonaws.com" "s3.us-west-1.amazonaws.com" "s3.eu-west-1.amazonaws.com" "s3.ap-southeast-1.amazonaws.com" "storage.googleapis.com" "blob.core.windows.net" "digitaloceanspaces.com" "wasabisys.com" "backblazeb2.com" "contabostorage.com" "stackpathstorage.com" "vultrobjects.com" "linodeobjects.com" "exoscale.com" "scw.cloud")
  
  for domain in "${cloud_domains[@]}"; do
    local test_bucket="${target}-${domain%%.*}"
    local code=$("$CURL_BIN" -sk --connect-timeout 3 -o /dev/null -w "%{http_code}" "https://${test_bucket}.${domain}" 2>/dev/null || echo "")
    [[ -n "$code" && "$code" != "000" ]] && \
      echo "https://${test_bucket}.${domain} -> $code" >> "${REPORT_BASE}/s3/bucket_check.txt"
  done
}

# ====================================================
# MODULE: FUZZING
# ====================================================
scan_fuzz() {
  local target="$1"
  echo -e "${MAGENTA}${WHITE}[MODULE] FUZZING${NC}"
  local dp; dp=$(cat "${REPORT_BASE}/discovered_ports.txt" 2>/dev/null || echo "${PORTS:-80,443}")
  
  run_logged_command "FUZZ / nmap fuzz" "${REPORT_BASE}/fuzz/nmap_fuzz.txt" \
    timeout 300 "$NMAP_BIN" -sT -Pn -p "$dp" --script="fuzzer" --script-args=fuzzer.max-requests=1000 \
    "$target" -oN "${REPORT_BASE}/fuzz/nmap_fuzz.txt" 2>/dev/null || true
}

# ====================================================
# MAIN: EXECUTE ALL MODULES
# ====================================================
scan_full() {
  local nmap_target="$1"; local nmap_ports="$2"
  echo -e "${GREEN}${WHITE}[+] FULL COMPREHENSIVE SCAN - ALL MODULES ENABLED${NC}"
  
  # Phase order: discovery -> fast -> service -> dns -> ssl -> udp -> vuln -> snmp -> smb -> web -> api -> git -> database -> brute -> recon -> cloud -> fuzz
  
  scan_discover "$nmap_target"
  scan_fast "$nmap_target" "$nmap_ports"
  scan_service "$nmap_target" "$nmap_ports"
  scan_dns "$nmap_target"
  scan_ssl "$nmap_target"
  scan_udp "$nmap_target"
  scan_vuln "$nmap_target" "$nmap_ports"
  scan_snmp "$nmap_target"
  scan_smb "$nmap_target"
  scan_web "$nmap_target" ""
  scan_api "$nmap_target"
  scan_git "$nmap_target"
  scan_databases "$nmap_target"
  scan_brute "$nmap_target" "$nmap_ports"
  scan_recon "$nmap_target"
  scan_cloud "$nmap_target"
  scan_fuzz "$nmap_target"
}

generate_summary() {
  local report_base="$1"
  echo -e "${CYAN}[+] Generating comprehensive summary...${NC}"
  
  local summary="${report_base}/findings_summary.txt"
  {
    echo "===================================================================="
    echo "  TOTAL PENTEST FINDINGS REPORT"
    echo "  Target: $TARGET"
    echo "  Date: $(date)"
    echo "  Duration: Started $(stat -c '%Y' "${report_base}" 2>/dev/null || echo 'N/A')"
    echo "===================================================================="
    echo ""
    echo "--- OPEN PORTS ---"
    for f in "${report_base}/nmap/fast.txt" "${report_base}/nmap/masscan_scan.txt" "${report_base}/nmap/naabu_scan.txt"; do
      [[ -f "$f" ]] && grep -E '^[0-9]+/(tcp|udp).*open' "$f" 2>/dev/null
    done | sort -u
    echo ""
    echo "--- VULNERABILITIES (CVE, HIGH, CRITICAL) ---"
    grep -r -E '(VULNERABLE|CVE-2[0-9]{3}|CRITICAL|HIGH severity|rce|remote code execution)' "${report_base}" 2>/dev/null | \
      grep -v 'commands.log\|findings_summary' | head -100
    echo ""
    echo "--- WEB FINDINGS ---"
    cat "${report_base}/web/nuclei_"*.txt 2>/dev/null | grep -E '(critical|high|medium)' | head -100 || echo "No nuclei results"
    [[ -f "${report_base}/web/wafw00f_"*.txt ]] && head -20 "${report_base}/web/wafw00f_"*.txt 2>/dev/null
    echo ""
    echo "--- CREDENTIALS FOUND ---"
    grep -r -E '(login|password|success|found|host:|authenticated)' "${report_base}/brute/"*.txt 2>/dev/null || echo "None found"
    echo ""
    echo "--- EXPLOIT CANDIDATES ---"
    [[ -f "${report_base}/exploits/searchsploit.txt" ]] && head -50 "${report_base}/exploits/searchsploit.txt"
    echo ""
    echo "--- ALL CVEs ---"
    grep -rohP 'CVE-\d{4}-\d{4,7}' "${report_base}" 2>/dev/null | sort -u
    echo ""
    echo "--- TECHNOLOGY STACK ---"
    [[ -f "${report_base}/recon/technologies.txt" ]] && cat "${report_base}/recon/technologies.txt"
    [[ -f "${report_base}/recon/tech_headers.txt" ]] && cat "${report_base}/recon/tech_headers.txt"
    echo ""
    echo "--- SENSITIVE ENDPOINTS ---"
    [[ -f "${report_base}/api/endpoints.txt" ]] && cat "${report_base}/api/endpoints.txt"
    [[ -f "${report_base}/git/git_findings.txt" ]] && cat "${report_base}/git/git_findings.txt"
    echo ""
    echo "--- DATABASES ---"
    cat "${report_base}/databases/"*.txt 2>/dev/null | grep -E '(open|version|info|database|admin|root)' | head -50 || echo "No DB findings"
    echo ""
    echo "--- SSL/TLS ---"
    cat "${report_base}/ssl/ssl_scan.txt" 2>/dev/null | grep -E '(weak|cipher|vulnerable|WEAK|EXP|NULL|RC4|MD5|CVE)' | head -30 || echo "No SSL issues"
  } > "$summary"
  
  # CVE list
  grep -rohP 'CVE-\d{4}-\d{4,7}' "${report_base}" 2>/dev/null | sort -u > "${report_base}/exploits/cve_list.txt"
  
  # Final exploit summary
  {
    echo "=== FINAL EXPLOIT SUMMARY ==="
    echo "CVEs found: $(wc -l < "${report_base}/exploits/cve_list.txt" 2>/dev/null || echo 0)"
    echo ""
    echo "All findings with exploit keywords:"
    grep -r -i "exploit\|cve-2[0-9]\|rce\|root\|shell\|vuln\|backdoor\|weak\|default\|password\|admin\|secret\|token\|api.key\|access_key\|secret_key" \
      "${report_base}" 2>/dev/null | grep -v 'wordlists\|\.git/\|commands.log' | head -200
  } > "${report_base}/exploits/summary.txt"
  
  echo -e "${GREEN}[+] Summary: $summary${NC}"
  echo -e "${GREEN}[+] CVEs: ${report_base}/exploits/cve_list.txt${NC}"
  echo -e "${GREEN}[+] Exploits: ${report_base}/exploits/summary.txt${NC}"
}

main() {
  if [[ $# -lt 1 ]]; then usage; exit 1; fi
  
  TARGET="$1"; shift
  
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --fast)      DO_FAST=1; shift ;;
      --full)      DO_FULL=1; shift ;;
      --vuln)      DO_VULN=1; shift ;;
      --web)       DO_WEB=1; shift ;;
      --service)   DO_SERVICE=1; shift ;;
      --brute)     DO_BRUTE=1; shift ;;
      --udp)       DO_UDP=1; shift ;;
      --discover)  DO_DISCOVER=1; shift ;;
      --fuzz)      DO_FUZZ=1; shift ;;
      --snmp)      DO_SNMP=1; shift ;;
      --smb)       DO_SMB=1; shift ;;
      --dns)       DO_DNS=1; shift ;;
      --ssl)       DO_SSL=1; shift ;;
      --api)       DO_API=1; shift ;;
      --git)       DO_GIT=1; shift ;;
      --cloud)     DO_S3=1; shift ;;
      --all)       DO_ALL=1; shift ;;
      --extreme)   EXTREME=1; DO_ALL=1; DEBUG=1; RATE=100000; THREADS=50; shift ;;
      --stealth)   STEALTH=1; shift ;;
      --resume)    RESUME=1; shift ;;
      --debug)     DEBUG=1; set -x; shift ;;
      --ports)     PORTS="$2"; shift 2 ;;
      --threads)   THREADS="$2"; shift 2 ;;
      --rate)      RATE="$2"; shift 2 ;;
      --proxy)     PROXY="$2"; shift 2 ;;
      --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
      *) echo -e "${RED}[!] Unknown: $1${NC}" >&2; usage; exit 1 ;;
    esac
  done
  
  if (( DO_ALL == 1 )); then
    DO_FAST=1; DO_FULL=0; DO_VULN=1; DO_WEB=1; DO_SERVICE=1; DO_BRUTE=1; DO_UDP=1; DO_DISCOVER=1
    DO_FUZZ=1; DO_SNMP=1; DO_SMB=1; DO_DNS=1; DO_SSL=1; DO_API=1; DO_GIT=1; DO_CLOUD=1
  fi
  
  if (( DO_FAST == 0 && DO_FULL == 0 && DO_VULN == 0 && DO_WEB == 0 && DO_SERVICE == 0 && DO_BRUTE == 0 && DO_UDP == 0 && DO_DISCOVER == 0 && DO_FUZZ == 0 )); then
    DO_FULL=1  # Default: run full scan
  fi
  
  validate_target "$TARGET"; validate_ports "$PORTS"
  print_banner; check_dependencies; init_output
  
  echo -e "${GREEN}[+] Target: $TARGET${NC}"
  echo -e "${GREEN}[+] User: $(whoami 2>/dev/null || echo unknown)${NC}"
  [[ -n "$PORTS" ]] && echo -e "${GREEN}[+] Ports: $PORTS${NC}"
  echo -e "${GREEN}[+] Reports: ${REPORT_BASE}${NC}"
  echo -e "${GREEN}[+] Extreme mode: $([ $EXTREME == 1 ] && echo YES || echo NO)${NC}"
  
  if (( DO_FULL == 1 )); then
    scan_full "$TARGET" "$PORTS"
  else
    # Individual modules
    (( DO_DISCOVER == 1 )) && scan_discover "$TARGET"
    (( DO_FAST == 1 )) && scan_fast "$TARGET" "$PORTS"
    (( DO_SERVICE == 1 )) && scan_service "$TARGET" "$PORTS"
    (( DO_DNS == 1 )) && scan_dns "$TARGET"
    (( DO_SSL == 1 )) && scan_ssl "$TARGET"
    (( DO_UDP == 1 )) && scan_udp "$TARGET"
    (( DO_VULN == 1 )) && scan_vuln "$TARGET" "$PORTS"
    (( DO_SNMP == 1 )) && scan_snmp "$TARGET"
    (( DO_SMB == 1 )) && scan_smb "$TARGET"
    (( DO_WEB == 1 )) && scan_web "$TARGET" "$PORTS"
    (( DO_API == 1 )) && scan_api "$TARGET"
    (( DO_GIT == 1 )) && scan_git "$TARGET"
    (( DO_DATABASES == 1 )) && scan_databases "$TARGET"
    (( DO_BRUTE == 1 )) && scan_brute "$TARGET" "$PORTS"
    (( DO_RECON == 1 )) && scan_recon "$TARGET"
    (( DO_CLOUD == 1 )) && scan_cloud "$TARGET"
    (( DO_FUZZ == 1 )) && scan_fuzz "$TARGET"
  fi
  
  generate_summary "${REPORT_BASE}"
  
  echo
  if (( FAILED == 1 )); then echo -e "${YELLOW}[DONE] COMPLETE WITH WARNINGS${NC}"
  else echo -e "${GREEN}[DONE] SCAN COMPLETE - ALL MODULES FINISHED${NC}"; fi
  echo -e "${GREEN}Reports: ${REPORT_BASE}${NC}"
  echo -e "${GREEN}Summary: ${REPORT_BASE}/findings_summary.txt${NC}"
  echo -e "${GREEN}CVEs: ${REPORT_BASE}/exploits/cve_list.txt${NC}"
  echo -e "${GREEN}Logs: ${REPORT_BASE}/logs/commands.log${NC}"
  
  (( FAILED == 1 )) && exit 1
}

main "$@"