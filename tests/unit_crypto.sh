#!/usr/bin/env bash
# Unit tests for lib/crypto.sh: whitelists, sanitize recovery, presets, and
# the derived server.conf values (ECDH curve, TLS cipher suites per cert type).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export OVM_ETC_DIR="$T/etc" OVM_CONFIG_FILE="$T/etc/config.conf" OVM_LOG_FILE="$T/ovm.log"
export OVM_BACKUP_DIR="$T/backups"
mkdir -p "$T/etc"

source lib/common.sh 2>/dev/null
source lib/crypto.sh || { echo "FAIL: cannot source crypto.sh"; exit 1; }
log_warn() { :; }; log_info() { :; }

fail=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fail=1; }
t()   { local d="$1"; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
f()   { local d="$1"; shift; if "$@"; then bad "$d (should have been rejected)"; else ok "$d"; fi; }

# --- validators --------------------------------------------------------------
t "cipher list valid"        is_valid_cipher_list "AES-256-GCM:CHACHA20-POLY1305"
f "CBC cipher rejected"      is_valid_cipher_list "AES-256-CBC"
f "BF-CBC rejected"          is_valid_cipher_list "BF-CBC"
f "empty cipher list rejected" is_valid_cipher_list ""
t "days 3650 valid"          is_valid_days 3650
f "days 999999 rejected"     is_valid_days 999999
f "days 5 rejected (< min)"  is_valid_days 5

# --- defaults / presets -------------------------------------------------------
crypto_set_defaults
[[ "$(crypto_key_type_desc)" == "ECDSA prime256v1" ]] && ok "default keytype desc" \
                                                        || bad "default keytype desc: $(crypto_key_type_desc)"
[[ "$(crypto_ecdh_curve)" == "prime256v1" ]] && ok "default ecdh curve" \
                                              || bad "default ecdh curve: $(crypto_ecdh_curve)"
[[ "$(crypto_tls_cipher_list)" == *ECDHE-ECDSA* ]] && ok "ecdsa tls suites" \
                                                     || bad "ecdsa tls suites: $(crypto_tls_cipher_list)"

crypto_preset_rsa4096
[[ "$PKI_ALGO" == "rsa" && "$PKI_RSA_BITS" == "4096" ]] && ok "rsa preset" || bad "rsa preset"
[[ "$(crypto_ecdh_curve)" == "prime256v1" ]] && ok "rsa still uses ECDHE p256 for key exchange" \
                                              || bad "rsa ecdh curve: $(crypto_ecdh_curve)"
[[ "$(crypto_tls_cipher_list)" == *ECDHE-RSA* ]] && ok "rsa tls suites" \
                                                   || bad "rsa tls suites: $(crypto_tls_cipher_list)"

crypto_preset_high
[[ "$PKI_CURVE" == "secp384r1" && "$TLS_MIN" == "1.3" && "$AUTH_DIGEST" == "SHA384" ]] \
    && ok "high preset" || bad "high preset: curve=$PKI_CURVE tls=$TLS_MIN digest=$AUTH_DIGEST"
[[ "$(crypto_short_desc)" == *"TLS>=1.3"* ]] && ok "short desc reflects TLS1.3" || bad "short desc: $(crypto_short_desc)"

# --- warnings ------------------------------------------------------------------
crypto_set_defaults; CONTROL_WRAP="tls-auth"
[[ "$(crypto_warnings_text)" == *"tls-crypt also"* ]] && ok "tls-auth warning shown" || bad "tls-auth warning missing"

crypto_set_defaults; PKI_ALGO="rsa"; PKI_RSA_BITS="2048"
[[ "$(crypto_warnings_text)" == *"RSA 2048"* ]] && ok "rsa2048 warning shown" || bad "rsa2048 warning missing"

crypto_set_defaults
[[ -z "$(crypto_warnings_text)" ]] && ok "no warnings on recommended defaults" || bad "unexpected warning: $(crypto_warnings_text)"

# --- sanitize: full recovery from a corrupted config --------------------------
PKI_ALGO=des PKI_CURVE=bogus PKI_RSA_BITS=1111 DATA_CIPHERS="BF-CBC" DATA_FALLBACK="NOPE" \
TLS_MIN=1.9 CONTROL_WRAP=nope AUTH_DIGEST=MD5 CA_DAYS=999999 SERVER_CERT_DAYS=1 \
CLIENT_CERT_DAYS=1 CRL_DAYS=1
crypto_sanitize
if [[ $PKI_ALGO == ec && $PKI_CURVE == prime256v1 && $PKI_RSA_BITS == 4096 \
      && $DATA_CIPHERS == "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305" \
      && $DATA_FALLBACK == "AES-256-GCM" && $TLS_MIN == 1.2 && $CONTROL_WRAP == tls-crypt \
      && $AUTH_DIGEST == SHA256 && $CA_DAYS == 3650 && $SERVER_CERT_DAYS == 3650 ]]; then
    ok "crypto_sanitize full recovery from a corrupted config"
else
    bad "crypto_sanitize recovery incomplete: ALGO=$PKI_ALGO CURVE=$PKI_CURVE CIPHERS=$DATA_CIPHERS TLS=$TLS_MIN"
fi

# --- sanitize: certs cannot outlive the CA -------------------------------------
crypto_set_defaults
CA_DAYS=365 SERVER_CERT_DAYS=3650 CLIENT_CERT_DAYS=3650
crypto_sanitize
(( SERVER_CERT_DAYS <= CA_DAYS && CLIENT_CERT_DAYS <= CA_DAYS )) \
    && ok "validity clamped to CA lifetime" || bad "validity not clamped: CA=$CA_DAYS srv=$SERVER_CERT_DAYS cli=$CLIENT_CERT_DAYS"

# --- sanitize: fallback re-derived when no longer in the cipher list ----------
crypto_set_defaults
DATA_CIPHERS="CHACHA20-POLY1305"; DATA_FALLBACK="AES-256-GCM"
crypto_sanitize
[[ "$DATA_FALLBACK" == "CHACHA20-POLY1305" ]] && ok "fallback re-derived from the new cipher list" \
                                               || bad "fallback not re-derived: $DATA_FALLBACK"

# --- persistence round-trip -----------------------------------------------------
crypto_preset_high
crypto_persist
PKI_ALGO="" PKI_CURVE="" TLS_MIN="" AUTH_DIGEST=""
config_load
[[ "$PKI_CURVE" == "secp384r1" && "$TLS_MIN" == "1.3" && "$AUTH_DIGEST" == "SHA384" ]] \
    && ok "crypto_persist + config_load round trip" \
    || bad "persist round trip: curve=$PKI_CURVE tls=$TLS_MIN digest=$AUTH_DIGEST"

exit $fail
