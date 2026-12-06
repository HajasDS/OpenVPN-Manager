#!/usr/bin/env bash
# Unit tests for client profile generation (write_client_template in
# lib/openvpn.sh, build_client_profile in lib/users.sh).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export OVM_ETC_DIR="$T/etc" OVM_CONFIG_FILE="$T/etc/config.conf" OVM_LOG_FILE="$T/ovm.log"
export OVM_BACKUP_DIR="$T/backups" OVM_CLIENT_DIR="$T/etc/clients"
export OVM_TEMPLATE_FILE="$T/etc/client-template.txt"
export OVPN_SERVER_DIR="$T/openvpn/server" OVPN_SERVER_CONF="$T/openvpn/server/server.conf"
export EASYRSA_DIR="$T/easy-rsa" PKI_DIR="$T/easy-rsa/pki"
mkdir -p "$OVM_CLIENT_DIR" "$OVPN_SERVER_DIR" "$PKI_DIR/issued" "$PKI_DIR/private"

source lib/common.sh 2>/dev/null
source lib/crypto.sh  || { echo "FAIL: cannot source crypto.sh"; exit 1; }
source lib/openvpn.sh || { echo "FAIL: cannot source openvpn.sh"; exit 1; }
source lib/users.sh   || { echo "FAIL: cannot source users.sh"; exit 1; }
log_warn() { :; }; log_info() { :; }; log_error() { :; }
policy_user_mode() { echo cert; }
openssl() { [[ "$1" == x509 ]] && cat "$3"; }     # `openssl x509 -in <crt>`: print the cert

# Placeholder PKI material (format irrelevant here)
echo "CA-PLACEHOLDER"    > "$PKI_DIR/ca.crt"
echo "CERT-PLACEHOLDER"  > "$PKI_DIR/issued/alice.crt"
echo "KEY-PLACEHOLDER"   > "$PKI_DIR/private/alice.key"
echo "TLSCRYPT-PLACEHOLDER" > "$OVPN_SERVER_DIR/tls-crypt.key"

fail=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fail=1; }

crypto_set_defaults; PQ_LEVEL="prefer"
ENDPOINT="vpn.example.org" PORT="1194" PROTOCOL="udp" SERVER_NAME="server_test"

# --- block-outside-dns is never generated --------------------------------------
# It broke internet access on Windows clients (OpenVPN 2.7 GUI, 2026-12-06):
# with a split-tunnel profile (route-nopull) the pushed VPN DNS is refused,
# and block-outside-dns then blocks every other DNS server.
write_client_template
grep -q 'block-outside-dns' "$OVM_TEMPLATE_FILE" \
    && bad "client template still carries block-outside-dns: $(grep 'block-outside-dns' "$OVM_TEMPLATE_FILE")" \
    || ok "client template has no block-outside-dns"

# --- an existing install's template on disk is not reused -----------------------
# Exactly what the generator wrote before this change, with an older endpoint.
cat > "$OVM_TEMPLATE_FILE" <<'EOF'
client
proto udp
remote old.example.org 1194
dev tun
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name server_test name
auth SHA256
auth-nocache
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
tls-client
tls-version-min 1.2
ignore-unknown-option block-outside-dns
setenv opt block-outside-dns  # Windows DNS-leak protection
verb 3
explicit-exit-notify
EOF
build_client_profile alice
P="$OVM_CLIENT_DIR/alice.ovpn"
if [[ -f "$P" ]] && ! grep -q 'block-outside-dns' "$P" && grep -qx 'remote vpn.example.org 1194' "$P" \
   && grep -qx 'TLSCRYPT-PLACEHOLDER' "$P"; then
    ok "profile built from the current settings, not a stale template (no block-outside-dns)"
else
    bad "profile from stale template: $(grep -E 'block-outside-dns|^remote ' "$P" 2>/dev/null)"
fi

exit $fail
