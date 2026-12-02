#!/usr/bin/env bash
set -euo pipefail

# Fail2Ban automated setup for Amazon Linux 2023
# Usage:
#   ./setup-fail2ban-al2023.sh [--admin-ip 203.0.113.10] [--ssh-only] [--skip-firewalld]

ADMIN_IP=""
SSH_ONLY=false
SKIP_FIREWALLD=false
JAIL_LOCAL="/etc/fail2ban/jail.local"
BACKUP_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --admin-ip)
      ADMIN_IP="${2:-}"
      shift 2
      ;;
    --ssh-only)
      SSH_ONLY=true
      shift
      ;;
    --skip-firewalld)
      SKIP_FIREWALLD=true
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--admin-ip IP_OR_CIDR] [--ssh-only] [--skip-firewalld]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Error: run this script as root (or via sudo)." >&2
  exit 1
fi

if ! command -v fail2ban-client >/dev/null 2>&1; then
  echo "Error: fail2ban is not installed." >&2
  exit 1
fi

# 1. Detect admin IP to avoid self-lockout
if [[ -z "$ADMIN_IP" ]]; then
  if [[ -n "${SSH_CONNECTION:-}" ]]; then
    ADMIN_IP="${SSH_CONNECTION%% *}"
  else
    DETECTED_IP="$(who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p' | head -n 1 || true)"
    if [[ "$DETECTED_IP" =~ ^[0-9a-fA-F:.]+$ ]]; then
      ADMIN_IP="$DETECTED_IP"
    fi
  fi
fi

IGNORE_IPS="127.0.0.1/8 ::1"
if [[ -n "$ADMIN_IP" ]]; then
  if [[ "$ADMIN_IP" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]]; then
    IGNORE_IPS="${IGNORE_IPS} ${ADMIN_IP}"
    echo "[OK] Whitelisting admin IP in ignoreip: ${ADMIN_IP}"
  else
    echo "[WARN] Ignoring invalid --admin-ip value: ${ADMIN_IP}" >&2
  fi
else
  echo "[WARN] Could not auto-detect your SSH IP. Pass --admin-ip YOUR_IP to whitelist it."
fi

# 2. Detect active SSH port
SSH_PORT="$(sshd -T 2>/dev/null | awk '/^port / {print $2; exit}' || true)"
SSH_PORT="${SSH_PORT:-22}"
echo "[OK] Detected SSH port: ${SSH_PORT}"

# 3. Ensure firewalld is running and permits SSH/HTTP/HTTPS
if [[ "$SKIP_FIREWALLD" == false ]]; then
  if command -v firewall-cmd >/dev/null 2>&1; then
    if ! systemctl is-active --quiet firewalld; then
      echo "[INFO] Starting and enabling firewalld..."
      systemctl enable --now firewalld
    fi

    firewall-cmd --permanent --add-service=ssh >/dev/null
    if [[ "$SSH_PORT" != "22" ]]; then
      firewall-cmd --permanent --add-port="${SSH_PORT}/tcp" >/dev/null
    fi
    firewall-cmd --permanent --add-service=http >/dev/null
    firewall-cmd --permanent --add-service=https >/dev/null
    firewall-cmd --reload >/dev/null
    echo "[OK] firewalld active; allowed services: $(firewall-cmd --list-services)"
  else
    echo "[WARN] firewall-cmd not found; skipping firewalld setup." >&2
  fi
fi

# 4. Back up existing jail.local if present
if [[ -f "$JAIL_LOCAL" ]]; then
  BACKUP_FILE="${JAIL_LOCAL}.bak.$(date +%Y%m%d%H%M%S)"
  cp -a "$JAIL_LOCAL" "$BACKUP_FILE"
  echo "[OK] Backed up existing config to ${BACKUP_FILE}"
fi

# 5. Build jail.local
cat > "$JAIL_LOCAL" <<EOF
# Managed by setup-fail2ban-al2023.sh on $(date -u +"%Y-%m-%d %H:%M:%S UTC")

[DEFAULT]
ignoreip = ${IGNORE_IPS}
bantime  = 1h
findtime = 10m
maxretry = 5
bantime.increment = true

[sshd]
enabled  = true
backend  = systemd
port     = ${SSH_PORT}
mode     = aggressive
maxretry = 3
EOF

ENABLED_WEB_JAILS=()

add_web_jail() {
  local jail_name="$1"
  local filter_name="$2"
  local log_path="$3"

  if [[ -f "$log_path" && -f "/etc/fail2ban/filter.d/${filter_name}.conf" ]]; then
    cat >> "$JAIL_LOCAL" <<EOF

[${jail_name}]
enabled = true
backend = auto
filter  = ${filter_name}
port    = http,https
logpath = ${log_path}
EOF
    ENABLED_WEB_JAILS+=("${jail_name}")
  fi
}

if [[ "$SSH_ONLY" == false ]]; then
  # Nginx jails (added only if logs and filters exist)
  add_web_jail "nginx-http-auth"   "nginx-http-auth"   "/var/log/nginx/error.log"
  add_web_jail "nginx-botsearch"   "nginx-botsearch"   "/var/log/nginx/access.log"
  add_web_jail "nginx-bad-request" "nginx-bad-request" "/var/log/nginx/access.log"
  add_web_jail "nginx-limit-req"   "nginx-limit-req"   "/var/log/nginx/error.log"

  # Apache / httpd jails (added only if logs and filters exist)
  add_web_jail "apache-auth"       "apache-auth"       "/var/log/httpd/error_log"
  add_web_jail "apache-botsearch"  "apache-botsearch"  "/var/log/httpd/access_log"
  add_web_jail "apache-noscript"   "apache-noscript"   "/var/log/httpd/error_log"
  add_web_jail "apache-badbots"    "apache-badbots"    "/var/log/httpd/access_log"

  if [[ ${#ENABLED_WEB_JAILS[@]} -eq 0 ]]; then
    echo "[INFO] No standard Nginx (/var/log/nginx) or Apache (/var/log/httpd) logs detected; only sshd enabled."
  else
    echo "[OK] Enabled web jails: ${ENABLED_WEB_JAILS[*]}"
  fi
else
  echo "[INFO] --ssh-only set; skipping HTTP/HTTPS jails."
fi

# 6. Validate config with automatic rollback on failure
if ! fail2ban-client -t; then
  echo "[ERROR] Fail2Ban configuration test failed; rolling back." >&2
  if [[ -n "$BACKUP_FILE" && -f "$BACKUP_FILE" ]]; then
    mv "$BACKUP_FILE" "$JAIL_LOCAL"
  else
    rm -f "$JAIL_LOCAL"
  fi
  exit 1
fi

# 7. Restart service and verify active jails
systemctl enable --now fail2ban
systemctl restart fail2ban
sleep 2

echo ""
echo "=== Fail2Ban Status ==="
fail2ban-client status
echo ""
echo "=== Recent /var/log/fail2ban.log ==="
tail -n 15 /var/log/fail2ban.log || true
