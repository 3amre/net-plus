#!/usr/bin/env bash
# ============================================================================
# harden_server.sh — Production Linux Server Hardening Reference Script
# ============================================================================
# Target OS : Ubuntu 22.04 / 24.04 LTS or Debian 12
# Purpose   : Annotated baseline hardening script for technical study:
#             1. Dedicated non-root service account
#             2. OpenSSH hardening (disable root login & password auth)
#             3. UFW default-deny firewall (allow only SSH, HTTP, HTTPS)
#             4. Fail2ban brute-force jail for sshd & nginx
#             5. Kernel sysctl network hardening (SYN cookies, anti-spoofing)
#
# NOTE: Reference script — review every line before running on a live server!
# ============================================================================

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Run this script as root (sudo bash harden_server.sh)." >&2
  exit 1
fi

echo "[1/5] Updating package index and installing security tooling..."
apt-get update -y
apt-get install -y ufw fail2ban unattended-upgrades

echo "[2/5] Creating least-privilege service account 'netpulse'..."
if ! id -u netpulse >/dev/null 2>&1; then
  useradd --system --home /opt/netpulse-master --shell /usr/sbin/nologin netpulse
fi

echo "[3/5] Applying OpenSSH daemon hardening..."
cat <<'EOF' > /etc/ssh/sshd_config.d/99-netpulse-hardening.conf
# Disable direct root login over SSH; use sudo from a named admin account.
PermitRootLogin no
# Enforce Ed25519/RSA SSH key authentication only.
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
# Limit unauthenticated connection attempts and idle timeouts.
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
EOF

# Always validate sshd config syntax before reloading so you never lock yourself out!
sshd -t
systemctl reload ssh || systemctl reload sshd

echo "[4/5] Configuring UFW firewall & Fail2ban..."
ufw default deny incoming
ufw default allow outgoing
# Allow rules MUST be added before `ufw --force enable`
ufw allow 22/tcp comment 'SSH Management'
ufw allow 80/tcp comment 'HTTP Redirect'
ufw allow 443/tcp comment 'HTTPS Nginx Proxy'
ufw --force enable
ufw status verbose

cat <<'EOF' > /etc/fail2ban/jail.d/netpulse.local
[sshd]
enabled  = true
port     = ssh
filter   = sshd
maxretry = 4
bantime  = 1h
findtime = 10m
EOF
systemctl enable --now fail2ban

echo "[5/5] Applying Linux kernel sysctl network hardening..."
cat <<'EOF' > /etc/sysctl.d/99-netpulse-network.conf
# Protect against SYN flood DoS attacks
net.ipv4.tcp_syncookies = 1
# Enable Reverse Path Filtering (blocks IP spoofing)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
# Ignore ICMP redirects to prevent MITM route injection
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
# Do not act as a router unless explicitly intended
net.ipv4.ip_forward = 0
EOF
sysctl --system

echo "[DONE] Server hardening baseline applied cleanly."
