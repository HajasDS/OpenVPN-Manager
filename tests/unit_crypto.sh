#!/usr/bin/env bash
# Unit tests for lib/crypto.sh: whitelists, sanitize recovery, presets, the
# derived server.conf values (TLS cipher suites per cert type, tls-groups per
# PQ level), PQ capability detection and the PQ level guards.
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

# `openssl` is stubbed. OSSL_GROUPS is what `openssl list -tls-groups` prints
# (empty = the option is unknown, as on OpenSSL < 3.5); OSSL_VERSION is the
# `openssl version` line.
# Real output on Debian 13 (OpenSSL 3.5.7), captured 2026-12-06:
GROUPS_DEB13='secp256r1:secp384r1:secp521r1:x25519:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024'
OSSL_GROUPS="" OSSL_VERSION=""
openssl() {
    case "$1" in
        list)    if [[ "$2" == "-tls-groups" && -n "$OSSL_GROUPS" ]]; then
                     printf '%s\n' "$OSSL_GROUPS"; return 0
                 fi
                 echo "list: Unknown option: $2" >&2; return 1 ;;
        version) printf '%s\n' "$OSSL_VERSION" ;;
    esac
}
pq_capable()   { OSSL_GROUPS="$GROUPS_DEB13"; OSSL_VERSION="OpenSSL 3.5.7 9 Jun 2026 (Library: OpenSSL 3.5.7 9 Jun 2026)"; }
pq_incapable() { OSSL_GROUPS="";              OSSL_VERSION="OpenSSL 3.0.15 3 Sep 2024 (Library: OpenSSL 3.0.15 3 Sep 2024)"; }
pq_capable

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
[[ "$(crypto_tls_cipher_list)" == *ECDHE-ECDSA* ]] && ok "ecdsa tls suites" \
                                                     || bad "ecdsa tls suites: $(crypto_tls_cipher_list)"

crypto_preset_rsa4096
[[ "$PKI_ALGO" == "rsa" && "$PKI_RSA_BITS" == "4096" ]] && ok "rsa preset" || bad "rsa preset"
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
crypto_preset_high; PQ_LEVEL="require"
crypto_persist
PKI_ALGO="" PKI_CURVE="" TLS_MIN="" AUTH_DIGEST="" PQ_LEVEL=""
config_load
[[ "$PKI_CURVE" == "secp384r1" && "$TLS_MIN" == "1.3" && "$AUTH_DIGEST" == "SHA384" && "$PQ_LEVEL" == "require" ]] \
    && ok "crypto_persist + config_load round trip (incl. PQ level)" \
    || bad "persist round trip: curve=$PKI_CURVE tls=$TLS_MIN digest=$AUTH_DIGEST pq=$PQ_LEVEL"

# --- PQ capability: crypto_pq_support -------------------------------------------
pq_capable
[[ "$(crypto_pq_support)" == "yes" ]] && ok "PQ support: yes on OpenSSL 3.5 (Debian 13 group list)" \
                                       || bad "PQ support on Debian 13 list: $(crypto_pq_support)"
pq_incapable
[[ "$(crypto_pq_support)" == "no" ]] && ok "PQ support: no when 'list -tls-groups' is unknown (OpenSSL 3.0)" \
                                      || bad "PQ support on OpenSSL 3.0: $(crypto_pq_support)"
OSSL_GROUPS="secp256r1:x25519:SecP256r1MLKEM768:SecP384r1MLKEM1024"
[[ "$(crypto_pq_support)" == "no" ]] && ok "PQ support: no when X25519MLKEM768 itself is missing" \
                                      || bad "PQ support without X25519MLKEM768: $(crypto_pq_support)"
mkdir -p "$T/nobin"
[[ "$( unset -f openssl; PATH="$T/nobin"; hash -r; crypto_pq_support )" == "unknown" ]] \
    && ok "PQ support: unknown while OpenSSL is not installed" \
    || bad "PQ support without openssl: $( unset -f openssl; PATH="$T/nobin"; hash -r; crypto_pq_support )"

# --- tls-groups per PQ level: crypto_tls_groups -----------------------------------
pq_capable
for pair in "off|X25519:secp384r1:secp256r1" \
            "prefer|X25519MLKEM768:X25519:secp384r1:secp256r1" \
            "require|X25519MLKEM768"; do
    PQ_LEVEL="${pair%%|*}"
    [[ "$(crypto_tls_groups)" == "${pair#*|}" ]] && ok "tls-groups for PQ level ${PQ_LEVEL}" \
        || bad "tls-groups for ${PQ_LEVEL}: got '$(crypto_tls_groups)', want '${pair#*|}'"
done
pq_incapable; PQ_LEVEL=prefer
[[ "$(crypto_tls_groups)" == "X25519:secp384r1:secp256r1" ]] \
    && ok "tls-groups never name a hybrid group OpenSSL cannot load" \
    || bad "tls-groups on OpenSSL 3.0 with prefer: $(crypto_tls_groups)"

# --- PQ level: crypto_sanitize (migration + invalid combinations) -----------------
# An installed server whose config predates PQ_LEVEL.
installed_config_without_pq() {
    printf 'INSTALLED=yes\nTLS_MIN=1.2\n' > "$OVM_CONFIG_FILE"
    PQ_LEVEL=""; config_load; crypto_sanitize
}
pq_capable; installed_config_without_pq
[[ "$PQ_LEVEL" == "prefer" && "$(config_get PQ_LEVEL)" == "prefer" ]] \
    && ok "migration: no PQ_LEVEL on OpenSSL 3.5 -> prefer, persisted" \
    || bad "migration on capable server: level=$PQ_LEVEL saved=$(config_get PQ_LEVEL)"
pq_incapable; installed_config_without_pq
[[ "$PQ_LEVEL" == "off" && "$(config_get PQ_LEVEL)" == "off" ]] \
    && ok "migration: no PQ_LEVEL on OpenSSL 3.0 -> off, persisted" \
    || bad "migration on incapable server: level=$PQ_LEVEL saved=$(config_get PQ_LEVEL)"
pq_capable; PQ_LEVEL=""; config_load; crypto_sanitize   # same server after an OpenSSL upgrade
[[ "$PQ_LEVEL" == "off" ]] && ok "migration happens once: an OpenSSL upgrade never raises the level" \
                           || bad "level raised after upgrade: $PQ_LEVEL"
printf 'INSTALLED=yes\n' > "$OVM_CONFIG_FILE"; PQ_LEVEL=""; config_load
( unset -f openssl; PATH="$T/nobin"; hash -r; crypto_sanitize )
[[ -z "$(config_get PQ_LEVEL)" ]] && ok "migration is not persisted while OpenSSL capability is unknown" \
                                  || bad "guessed level persisted: $(config_get PQ_LEVEL)"

pq_capable; crypto_set_defaults; PQ_LEVEL="maybe"; crypto_sanitize
[[ "$PQ_LEVEL" == "prefer" ]] && ok "invalid PQ_LEVEL -> default (prefer when capable)" \
                              || bad "invalid PQ_LEVEL became: $PQ_LEVEL"
pq_capable; crypto_set_defaults; PQ_LEVEL="require"; TLS_MIN="1.2"; crypto_sanitize
[[ "$PQ_LEVEL" == "require" && "$TLS_MIN" == "1.3" ]] \
    && ok "hand-edited require + TLS 1.2 -> TLS minimum raised to 1.3" \
    || bad "require + TLS 1.2: level=$PQ_LEVEL tls=$TLS_MIN"
for lvl in prefer require; do
    pq_incapable; crypto_set_defaults; PQ_LEVEL="$lvl"; crypto_sanitize
    [[ "$PQ_LEVEL" == "off" && "$TLS_MIN" == "1.2" ]] \
        && ok "${lvl} on OpenSSL 3.0 -> off" || bad "${lvl} on incapable server: level=$PQ_LEVEL tls=$TLS_MIN"
done

# --- guards: crypto_tls_min_block_reason / crypto_pq_level_block_reason ------------
# Both print the reason and return 0 when the change must be blocked.
pq_capable; PQ_LEVEL="require"
reason="$(crypto_tls_min_block_reason 1.2)" \
    && [[ "$reason" == "PQ level 'require' needs TLS 1.3. Lower the PQ level first." ]] \
    && ok "TLS minimum 1.2 blocked while PQ level is require" \
    || bad "TLS 1.2 under require not blocked as agreed: '$reason'"
crypto_tls_min_block_reason 1.3 >/dev/null && bad "TLS 1.3 under require blocked" || ok "TLS minimum 1.3 allowed under require"
PQ_LEVEL="prefer"
crypto_tls_min_block_reason 1.2 >/dev/null && bad "TLS 1.2 under prefer blocked" || ok "TLS minimum 1.2 allowed under prefer"

pq_incapable; OS_NAME="Debian GNU/Linux 12 (bookworm)"
for lvl in prefer require; do
    reason="$(crypto_pq_level_block_reason "$lvl")" \
        && [[ "$reason" == "PQ key agreement unavailable on Debian GNU/Linux 12 (bookworm) (OpenSSL 3.0.15). Needs OpenSSL >= 3.5, e.g. Debian 13 / Ubuntu 26.04." ]] \
        && ok "PQ level ${lvl} blocked on OpenSSL 3.0, naming OS and OpenSSL version" \
        || bad "PQ level ${lvl} on OpenSSL 3.0: '$reason'"
done
crypto_pq_level_block_reason off >/dev/null && bad "level off blocked" || ok "PQ level off always allowed"
pq_capable
crypto_pq_level_block_reason require >/dev/null && bad "require blocked on OpenSSL 3.5" || ok "PQ level require allowed on OpenSSL 3.5"
( unset -f openssl; PATH="$T/nobin"; hash -r; crypto_pq_level_block_reason prefer >/dev/null ) \
    && bad "prefer blocked while OpenSSL is not installed yet" \
    || ok "PQ level allowed while OpenSSL is not installed yet (checked after packages)"

# --- main-menu hint: crypto_pq_hint ------------------------------------------------
pq_capable; PQ_LEVEL="off"
[[ "$(crypto_pq_hint)" == *"PQ key agreement available"*"Server configuration"* ]] \
    && ok "hint shown: OpenSSL can do PQ but the level is off" || bad "hint (capable/off): '$(crypto_pq_hint)'"
PQ_LEVEL="prefer"
[[ -z "$(crypto_pq_hint)" ]] && ok "no hint once PQ is on" || bad "hint with prefer: $(crypto_pq_hint)"
pq_incapable; PQ_LEVEL="off"
[[ -z "$(crypto_pq_hint)" ]] && ok "no hint when OpenSSL cannot do PQ" || bad "hint on OpenSSL 3.0: $(crypto_pq_hint)"

exit $fail
