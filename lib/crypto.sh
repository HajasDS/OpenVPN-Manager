#!/usr/bin/env bash
# =============================================================================
# lib/crypto.sh - cryptographic settings: presets, menus, validation,
# persistence (see docs/CRYPTO.md)
#
# All crypto parameters live in the persisted config and drive BOTH the PKI
# (easy-rsa env in lib/certs.sh) and the generated server.conf / client
# template (lib/openvpn.sh). Nothing crypto-related is hardcoded any more;
# the recommended defaults are visible, reviewable and changeable during
# installation, and safely changeable (with impact warnings) afterwards.
#
# Post-install rules:
#   - runtime settings (data ciphers, fallback, TLS min, control-channel
#     wrap, auth digest): changeable; requires server.conf regen, service
#     restart, and regenerating ALL client profiles - never done silently.
#   - PQ level (key agreement, server-side tls-groups only): changeable;
#     server.conf regen + restart, client profiles stay valid. Reporting of
#     what connections negotiated lives in lib/pq.sh.
#   - validity periods: changeable; apply to certificates issued in the
#     future only.
#   - key type (ECDSA/RSA, curve, bits): fixed for the life of the PKI;
#     changing it requires a full reinstall (new CA -> all certs replaced).
# =============================================================================

readonly OVM_CIPHERS_ALLOWED="AES-256-GCM AES-128-GCM AES-192-GCM CHACHA20-POLY1305"
readonly OVM_CURVES_ALLOWED="prime256v1 secp384r1 secp521r1"
readonly OVM_RSA_BITS_ALLOWED="2048 3072 4096"
readonly OVM_DIGESTS_ALLOWED="SHA256 SHA384 SHA512"
readonly OVM_DAYS_MIN=30
readonly OVM_DAYS_MAX=7300

# -----------------------------------------------------------------------------
# Presets
# -----------------------------------------------------------------------------

crypto_set_defaults() { # "Recommended modern" preset
    PKI_ALGO="ec"
    PKI_CURVE="prime256v1"
    PKI_RSA_BITS="4096"
    DATA_CIPHERS="AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
    DATA_FALLBACK="AES-256-GCM"
    TLS_MIN="1.2"
    CONTROL_WRAP="tls-crypt"
    AUTH_DIGEST="SHA256"
    CA_DAYS="3650"
    SERVER_CERT_DAYS="3650"
    CLIENT_CERT_DAYS="3650"
    CRL_DAYS="3650"
}

crypto_preset_rsa4096() {
    crypto_set_defaults
    PKI_ALGO="rsa"
    PKI_RSA_BITS="4096"
}

crypto_preset_high() { # P-384, AES-256 only, TLS 1.3, SHA384
    crypto_set_defaults
    PKI_CURVE="secp384r1"
    DATA_CIPHERS="AES-256-GCM:CHACHA20-POLY1305"
    TLS_MIN="1.3"
    AUTH_DIGEST="SHA384"
}

crypto_persist() {
    config_set PKI_ALGO "$PKI_ALGO";           config_set PKI_CURVE "$PKI_CURVE"
    config_set PKI_RSA_BITS "$PKI_RSA_BITS";   config_set DATA_CIPHERS "$DATA_CIPHERS"
    config_set DATA_FALLBACK "$DATA_FALLBACK"; config_set TLS_MIN "$TLS_MIN"
    config_set CONTROL_WRAP "$CONTROL_WRAP";   config_set AUTH_DIGEST "$AUTH_DIGEST"
    config_set CA_DAYS "$CA_DAYS";             config_set SERVER_CERT_DAYS "$SERVER_CERT_DAYS"
    config_set CLIENT_CERT_DAYS "$CLIENT_CERT_DAYS"; config_set CRL_DAYS "$CRL_DAYS"
    config_set PQ_LEVEL "$PQ_LEVEL"
    log_info "Crypto settings saved: $(crypto_short_desc)"
}

# -----------------------------------------------------------------------------
# Validators / sanitization
# -----------------------------------------------------------------------------

_crypto_in_list() { # _crypto_in_list <value> <space separated list>
    local v="$1" x
    for x in $2; do [[ "$x" == "$v" ]] && return 0; done
    return 1
}

is_valid_cipher_list() { # colon separated, every token from the whitelist
    local list="$1" c
    [[ -n "$list" ]] || return 1
    for c in ${list//:/ }; do
        _crypto_in_list "$c" "$OVM_CIPHERS_ALLOWED" || return 1
    done
    return 0
}

is_valid_days() {
    [[ $1 =~ ^[0-9]{1,5}$ ]] && (( $1 >= OVM_DAYS_MIN && $1 <= OVM_DAYS_MAX ))
}

crypto_sanitize() {
    # Recover from a config file with a missing or corrupted crypto section:
    # any invalid value falls back to the recommended default (logged).
    local fixed=""
    [[ "$PKI_ALGO" == "ec" || "$PKI_ALGO" == "rsa" ]] || { fixed+=" PKI_ALGO"; PKI_ALGO="ec"; }
    _crypto_in_list "$PKI_CURVE" "$OVM_CURVES_ALLOWED"   || { fixed+=" PKI_CURVE"; PKI_CURVE="prime256v1"; }
    _crypto_in_list "$PKI_RSA_BITS" "$OVM_RSA_BITS_ALLOWED" || { fixed+=" PKI_RSA_BITS"; PKI_RSA_BITS="4096"; }
    is_valid_cipher_list "$DATA_CIPHERS" || { fixed+=" DATA_CIPHERS"; DATA_CIPHERS="AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"; }
    _crypto_in_list "$DATA_FALLBACK" "${DATA_CIPHERS//:/ }" || { fixed+=" DATA_FALLBACK"; DATA_FALLBACK="${DATA_CIPHERS%%:*}"; }
    [[ "$TLS_MIN" == "1.2" || "$TLS_MIN" == "1.3" ]] || { fixed+=" TLS_MIN"; TLS_MIN="1.2"; }
    [[ "$CONTROL_WRAP" == "tls-crypt" || "$CONTROL_WRAP" == "tls-auth" ]] || { fixed+=" CONTROL_WRAP"; CONTROL_WRAP="tls-crypt"; }
    _crypto_in_list "$AUTH_DIGEST" "$OVM_DIGESTS_ALLOWED" || { fixed+=" AUTH_DIGEST"; AUTH_DIGEST="SHA256"; }
    is_valid_days "$CA_DAYS"          || { fixed+=" CA_DAYS"; CA_DAYS="3650"; }
    is_valid_days "$SERVER_CERT_DAYS" || { fixed+=" SERVER_CERT_DAYS"; SERVER_CERT_DAYS="3650"; }
    is_valid_days "$CLIENT_CERT_DAYS" || { fixed+=" CLIENT_CERT_DAYS"; CLIENT_CERT_DAYS="3650"; }
    is_valid_days "$CRL_DAYS"         || { fixed+=" CRL_DAYS"; CRL_DAYS="3650"; }
    # certificates must never outlive the CA
    (( SERVER_CERT_DAYS <= CA_DAYS )) || { fixed+=" SERVER_CERT_DAYS>CA"; SERVER_CERT_DAYS="$CA_DAYS"; }
    (( CLIENT_CERT_DAYS <= CA_DAYS )) || { fixed+=" CLIENT_CERT_DAYS>CA"; CLIENT_CERT_DAYS="$CA_DAYS"; }
    _crypto_sanitize_pq_level
    [[ -n "$fixed" ]] && log_warn "Crypto settings sanitized - invalid values reset:${fixed}"
    return 0
}

_crypto_sanitize_pq_level() { # part of crypto_sanitize; appends to its $fixed
    local support default
    support="$(crypto_pq_support)"
    default="prefer"; [[ "$support" == "no" ]] && default="off"
    if [[ -z "$PQ_LEVEL" ]]; then
        # Config predates the PQ level: adopt what the server already does
        # (OpenSSL >= 3.5 defaults put X25519MLKEM768 first). Persisted on an
        # installed server so a later OpenSSL upgrade never raises it.
        PQ_LEVEL="$default"
        if [[ "$INSTALLED" == "yes" && "$support" != "unknown" ]]; then
            config_set PQ_LEVEL "$PQ_LEVEL"
            log_info "PQ level migrated to '${PQ_LEVEL}' (OpenSSL PQ support: ${support})"
        fi
    fi
    case "$PQ_LEVEL" in
        off|prefer|require) ;;
        *) fixed+=" PQ_LEVEL"; PQ_LEVEL="$default" ;;
    esac
    if [[ "$PQ_LEVEL" != "off" && "$support" == "no" ]]; then
        fixed+=" PQ_LEVEL(${PQ_LEVEL}->off: $(crypto_openssl_version) has no PQ key agreement)"
        PQ_LEVEL="off"
    fi
    if [[ "$PQ_LEVEL" == "require" && "$TLS_MIN" != "1.3" ]]; then
        fixed+=" TLS_MIN(PQ level require needs 1.3)"; TLS_MIN="1.3"
    fi
}

crypto_validate_runtime() {
    # Called once the openvpn/openssl binaries exist: verify the selection is
    # actually supported by the installed versions. Read-only.
    local ok=0 c
    if command -v openvpn >/dev/null 2>&1; then
        for c in ${DATA_CIPHERS//:/ } "$DATA_FALLBACK"; do
            openvpn --show-ciphers 2>/dev/null | grep -qiE "^${c} " \
                || { log_error "Cipher not supported by installed OpenVPN: ${c}"; ok=1; }
        done
        openvpn --show-digests 2>/dev/null | grep -qiE "^${AUTH_DIGEST} " \
            || { log_error "Digest not supported by installed OpenVPN: ${AUTH_DIGEST}"; ok=1; }
    fi
    if [[ "$PKI_ALGO" == "ec" ]] && command -v openssl >/dev/null 2>&1; then
        openssl ecparam -list_curves 2>/dev/null | grep -q "$PKI_CURVE" \
            || { log_error "Curve not supported by installed OpenSSL: ${PKI_CURVE}"; ok=1; }
    fi
    return "$ok"
}

# -----------------------------------------------------------------------------
# PQ key agreement (see GLOSSARY.md: PQ level)
# -----------------------------------------------------------------------------

crypto_pq_support() { # yes | no | unknown (OpenSSL not installed yet)
    # OpenSSL >= 3.5 lists the hybrid group; older versions either lack it or
    # do not know `list -tls-groups` at all. `openvpn --show-groups` cannot
    # tell: it only lists the classic EC curves.
    command -v openssl >/dev/null 2>&1 || { printf 'unknown'; return 0; }
    if openssl list -tls-groups 2>/dev/null | tr ':' '\n' | grep -qx 'X25519MLKEM768'; then
        printf 'yes'
    else
        printf 'no'
    fi
}

crypto_openssl_version() { # "OpenSSL 3.0.15" (or "OpenSSL (not installed)")
    local v
    v="$(openssl version 2>/dev/null | awk '{print $1" "$2; exit}')"
    printf '%s' "${v:-OpenSSL (not installed)}"
}

# Guards: print the reason and return 0 when the change must be blocked.
crypto_tls_min_block_reason() { # <new TLS minimum>
    [[ "$PQ_LEVEL" == "require" && "$1" != "1.3" ]] || return 1
    printf "PQ level 'require' needs TLS 1.3. Lower the PQ level first."
}

crypto_pq_level_block_reason() { # <new PQ level>
    [[ "$1" != "off" && "$(crypto_pq_support)" == "no" ]] || return 1
    printf 'PQ key agreement unavailable on %s (%s). Needs OpenSSL >= 3.5, e.g. Debian 13 / Ubuntu 26.04.' \
        "${OS_NAME:-this system}" "$(crypto_openssl_version)"
}

crypto_pq_hint() { # main-menu hint; the level is never raised automatically
    [[ "$PQ_LEVEL" == "off" && "$(crypto_pq_support)" == "yes" ]] || return 0
    printf 'PQ key agreement available - PQ level is off (Server configuration -> Crypto settings)'
}

crypto_pq_level_desc() {
    case "$PQ_LEVEL" in
        off)     printf 'off - classical only (X25519 / P-384 / P-256)' ;;
        prefer)  printf 'prefer - PQ hybrid X25519MLKEM768 first, classical accepted' ;;
        require) printf 'require - PQ hybrid X25519MLKEM768 only' ;;
        *)       printf '%s' "${PQ_LEVEL:-not set}" ;;
    esac
}

readonly OVM_TLS_GROUPS_CLASSIC="X25519:secp384r1:secp256r1"
readonly OVM_TLS_GROUP_PQ="X25519MLKEM768"

crypto_tls_groups() { # server.conf tls-groups for PQ_LEVEL (server-side only)
    # OpenVPN on OpenSSL 3 refuses to start when tls-groups names a group the
    # library cannot load, so a hybrid group is only ever emitted when the
    # installed OpenSSL is not known to lack it.
    if [[ "$(crypto_pq_support)" == "no" ]]; then
        printf '%s' "$OVM_TLS_GROUPS_CLASSIC"; return 0
    fi
    case "$PQ_LEVEL" in
        prefer)  printf '%s:%s' "$OVM_TLS_GROUP_PQ" "$OVM_TLS_GROUPS_CLASSIC" ;;
        require) printf '%s' "$OVM_TLS_GROUP_PQ" ;;
        *)       printf '%s' "$OVM_TLS_GROUPS_CLASSIC" ;;
    esac
}

# -----------------------------------------------------------------------------
# Derived server.conf values
# -----------------------------------------------------------------------------

crypto_tls_cipher_list() { # TLS<=1.2 control-channel suites, matching the cert type
    if [[ "$PKI_ALGO" == "ec" ]]; then
        printf 'TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384:TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256'
    else
        printf 'TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384:TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256'
    fi
}

# -----------------------------------------------------------------------------
# Display helpers
# -----------------------------------------------------------------------------

crypto_key_type_desc() {
    if [[ "$PKI_ALGO" == "ec" ]]; then
        printf 'ECDSA %s' "$PKI_CURVE"
    else
        printf 'RSA %s-bit' "$PKI_RSA_BITS"
    fi
}

crypto_short_desc() {
    printf '%s | %s | TLS>=%s | %s | %s | PQ %s' \
        "$(crypto_key_type_desc)" "$DATA_CIPHERS" "$TLS_MIN" "$CONTROL_WRAP" "$AUTH_DIGEST" "$PQ_LEVEL"
}

crypto_summary_text() {
    cat <<EOF
CA / certificate key type:   $(crypto_key_type_desc)
  (CA, server and client certificates all use this key type)
Data-channel ciphers:        ${DATA_CIPHERS}
Fallback data cipher:        ${DATA_FALLBACK}
Minimum TLS version:         ${TLS_MIN}
Control-channel TLS suites:  $( [[ "$TLS_MIN" == "1.3" ]] && echo "TLS 1.3 defaults (AES-256-GCM / CHACHA20)" || crypto_tls_cipher_list )
Control-channel protection:  ${CONTROL_WRAP}
HMAC/auth digest:            ${AUTH_DIGEST}
Key agreement (PQ level):    $(crypto_pq_level_desc)
  (tls-groups $(crypto_tls_groups); changeable later)
CA validity:                 ${CA_DAYS} days
Server certificate validity: ${SERVER_CERT_DAYS} days
Client certificate validity: ${CLIENT_CERT_DAYS} days
CRL validity:                ${CRL_DAYS} days
$(crypto_warnings_text)
EOF
}

crypto_warnings_text() { # non-empty only if something deserves a warning
    local w=""
    [[ "$CONTROL_WRAP" == "tls-auth" ]] && \
        w+=$'\nWARNING: tls-auth only authenticates the handshake; tls-crypt also\n         encrypts it (hides the VPN from scanners). Prefer tls-crypt.'
    [[ "$PKI_ALGO" == "rsa" && "$PKI_RSA_BITS" == "2048" ]] && \
        w+=$'\nWARNING: RSA 2048 is the acceptable minimum today; prefer 3072/4096\n         or ECDSA for new installations.'
    [[ "$TLS_MIN" == "1.3" ]] && \
        w+=$'\nNOTE: TLS 1.3 minimum requires reasonably current OpenVPN/OpenSSL on\n      every client device.'
    (( CLIENT_CERT_DAYS > 3650 )) && \
        w+=$'\nWARNING: client certificates valid for more than 10 years are risky.'
    [[ "$PQ_LEVEL" == "require" ]] && \
        w+=$'\nNOTE: PQ level require refuses every client without OpenSSL >= 3.5\n      (e.g. OpenVPN Connect 3.9 negotiates classical X25519 only).'
    printf '%s' "$w"
}

# -----------------------------------------------------------------------------
# Install-time menu (before anything is generated)
# -----------------------------------------------------------------------------

crypto_install_menu() { # rc 0 = settings accepted, 1 = cancel installation step
    local choice
    while true; do
        choice="$(ui_menu "Cryptographic settings" \
            "Current: $(crypto_short_desc)" \
            "continue" "Use these settings and continue" \
            "view"     "View full crypto settings (with warnings)" \
            "preset"   "Choose a preset (modern / RSA-4096 / high-security)" \
            "custom"   "Customize individual settings" \
            "reset"    "Reset to recommended defaults" \
            "back"     "Back (cancel installation)")" || return 1
        case "$choice" in
            continue) _crypto_pick_pq_level && return 0 ;;   # separate step; presets never touch it
            view)     ui_show_text "Crypto settings review" "$(crypto_summary_text)" ;;
            preset)   _crypto_preset_menu ;;
            custom)   crypto_customize_menu ;;
            reset)    crypto_set_defaults
                      ui_msg "Crypto" "Settings reset to the recommended modern defaults." ;;
            back)     return 1 ;;
        esac
    done
}

_crypto_preset_menu() {
    local p
    p="$(ui_menu "Crypto presets" "Select a base configuration:" \
        "modern" "Recommended modern: ECDSA P-256, AES-GCM/ChaCha20, TLS>=1.2, tls-crypt" \
        "rsa"    "RSA 4096-bit: maximum client compatibility, larger/slower keys" \
        "high"   "High security: ECDSA P-384, AES-256 only, TLS>=1.3, SHA384")" || return 0
    case "$p" in
        modern) crypto_set_defaults ;;
        rsa)    crypto_preset_rsa4096 ;;
        high)   crypto_preset_high ;;
    esac
    ui_show_text "Preset applied" "$(crypto_summary_text)"
}

# -----------------------------------------------------------------------------
# Customization
# -----------------------------------------------------------------------------

crypto_customize_menu() {
    local choice
    while true; do
        choice="$(ui_menu "Customize crypto settings" "$(crypto_short_desc)" \
            "keytype"  "Certificate key type      (now: $(crypto_key_type_desc))" \
            "ciphers"  "Data-channel ciphers      (now: ${DATA_CIPHERS})" \
            "fallback" "Fallback data cipher      (now: ${DATA_FALLBACK})" \
            "tlsmin"   "Minimum TLS version       (now: ${TLS_MIN})" \
            "wrap"     "Control-channel wrap      (now: ${CONTROL_WRAP})" \
            "digest"   "HMAC/auth digest          (now: ${AUTH_DIGEST})" \
            "validity" "Validity periods          (CA ${CA_DAYS}d / srv ${SERVER_CERT_DAYS}d / client ${CLIENT_CERT_DAYS}d / CRL ${CRL_DAYS}d)" \
            "back"     "Done")" || return 0
        case "$choice" in
            keytype)  _crypto_pick_keytype ;;
            ciphers)  _crypto_pick_ciphers ;;
            fallback) _crypto_pick_fallback ;;
            tlsmin)   _crypto_pick_tlsmin ;;
            wrap)     _crypto_pick_wrap ;;
            digest)   _crypto_pick_digest ;;
            validity) _crypto_pick_validity ;;
            back)     return 0 ;;
        esac
    done
}

_crypto_pick_keytype() {
    local k
    k="$(ui_menu "Certificate key type" \
"Used for the CA, the server and every client certificate.
ECDSA: small, fast, modern. RSA: larger, best legacy compatibility." \
        "ec-p256"  "ECDSA prime256v1 (P-256) - recommended" \
        "ec-p384"  "ECDSA secp384r1 (P-384) - stronger, slightly slower" \
        "ec-p521"  "ECDSA secp521r1 (P-521) - strongest, least common" \
        "rsa-4096" "RSA 4096-bit" \
        "rsa-3072" "RSA 3072-bit" \
        "rsa-2048" "RSA 2048-bit (acceptable minimum - not recommended)")" || return 0
    case "$k" in
        ec-p256)  PKI_ALGO="ec"; PKI_CURVE="prime256v1" ;;
        ec-p384)  PKI_ALGO="ec"; PKI_CURVE="secp384r1" ;;
        ec-p521)  PKI_ALGO="ec"; PKI_CURVE="secp521r1" ;;
        rsa-4096) PKI_ALGO="rsa"; PKI_RSA_BITS="4096" ;;
        rsa-3072) PKI_ALGO="rsa"; PKI_RSA_BITS="3072" ;;
        rsa-2048)
            ui_yesno "Weak choice" \
"RSA 2048 is the bare minimum by today's standards and will need
replacement sooner than the alternatives. Use it anyway?" defaultno \
                || return 0
            PKI_ALGO="rsa"; PKI_RSA_BITS="2048" ;;
    esac
}

_crypto_pick_ciphers() {
    local c
    c="$(ui_menu "Data-channel ciphers" \
"Negotiated in order; all are modern AEAD ciphers. GCM is
hardware-accelerated on most CPUs (AES-NI); ChaCha20 is faster on
small ARM devices without AES acceleration." \
        "default" "AES-256-GCM : AES-128-GCM : CHACHA20-POLY1305 (recommended)" \
        "aes-cha" "AES-256-GCM : CHACHA20-POLY1305" \
        "aes256"  "AES-256-GCM only (strictest)" \
        "chacha"  "CHACHA20-POLY1305 : AES-256-GCM (ARM-first)" \
        "custom"  "Enter a custom colon-separated list")" || return 0
    case "$c" in
        default) DATA_CIPHERS="AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305" ;;
        aes-cha) DATA_CIPHERS="AES-256-GCM:CHACHA20-POLY1305" ;;
        aes256)  DATA_CIPHERS="AES-256-GCM" ;;
        chacha)  DATA_CIPHERS="CHACHA20-POLY1305:AES-256-GCM" ;;
        custom)
            local list
            list="$(ui_input_validated "Custom cipher list" \
"Colon-separated AEAD ciphers. Allowed:
${OVM_CIPHERS_ALLOWED// /, }" \
                "$DATA_CIPHERS" is_valid_cipher_list \
                "Invalid list - only these AEAD ciphers are allowed: ${OVM_CIPHERS_ALLOWED}")" \
                || return 0
            DATA_CIPHERS="$list" ;;
    esac
    # keep the fallback consistent with the new list
    _crypto_in_list "$DATA_FALLBACK" "${DATA_CIPHERS//:/ }" || DATA_FALLBACK="${DATA_CIPHERS%%:*}"
}

_crypto_pick_fallback() {
    local -a items=()
    local c
    for c in ${DATA_CIPHERS//:/ }; do
        items+=("$c" "Use ${c} when a client cannot negotiate")
    done
    c="$(ui_menu "Fallback data cipher" \
        "Used for clients that do not send a cipher negotiation list." \
        "${items[@]}")" || return 0
    DATA_FALLBACK="$c"
}

_crypto_pick_tlsmin() {
    local t
    t="$(ui_menu "Minimum TLS version" "For the OpenVPN control channel:" \
        "1.2" "TLS 1.2 minimum - recommended, compatible" \
        "1.3" "TLS 1.3 minimum - strictest; requires current clients")" || return 0
    local reason
    if reason="$(crypto_tls_min_block_reason "$t")"; then
        ui_msg "Not possible" "$reason"
        return 0
    fi
    TLS_MIN="$t"
}

_crypto_pick_pq_level() { # sets PQ_LEVEL (require also sets TLS_MIN=1.3); rc 1 = cancelled
    local support note lvl reason
    support="$(crypto_pq_support)"
    case "$support" in
        yes)     note="Supported here: $(crypto_openssl_version)." ;;
        no)      note="$(crypto_pq_level_block_reason prefer)" ;;
        *)       note="OpenSSL is not installed yet: checked after the packages are
installed (falls back to off if unsupported)." ;;
    esac
    _st() { [[ "$PQ_LEVEL" == "$1" ]] && echo on || echo off; }
    while true; do
        lvl="$(ui_radiolist "PQ level (post-quantum key agreement)" \
"Adds ML-KEM to the TLS key agreement (hybrid X25519MLKEM768), so
recorded VPN traffic stays confidential against future quantum
computers. Enforced by the server only; profiles are unaffected.
${note}

Can be changed later: Server configuration -> Crypto settings -> Runtime" \
            "prefer"  "PQ first, classical accepted (recommended)" "$(_st prefer)" \
            "require" "PQ only: refuses clients without OpenSSL 3.5+" "$(_st require)" \
            "off"     "Classical key agreement only" "$(_st off)")" || { unset -f _st; return 1; }
        [[ -n "$lvl" ]] || continue
        if reason="$(crypto_pq_level_block_reason "$lvl")"; then
            ui_msg "Not available" "$reason"
            continue
        fi
        PQ_LEVEL="$lvl"
        [[ "$lvl" == "require" ]] && TLS_MIN="1.3"   # hybrid groups exist in TLS 1.3 only
        unset -f _st
        return 0
    done
}

crypto_pq_recheck() {
    # Install wizard, after package installation: the PQ level may have been
    # chosen before OpenSSL existed. An unsupported choice falls back to off.
    local chosen="$PQ_LEVEL"
    crypto_sanitize
    [[ "$PQ_LEVEL" == "$chosen" ]] && return 0
    crypto_persist
    printf 'NOTICE: %s\n        PQ level changed from %s to %s.\n' \
        "$(crypto_pq_level_block_reason "$chosen")" "$chosen" "$PQ_LEVEL"
    log_warn "PQ level ${chosen} unsupported by $(crypto_openssl_version) - set to ${PQ_LEVEL}"
    return 0
}

_crypto_pick_wrap() {
    local w
    w="$(ui_menu "Control-channel protection" \
"Both use a pre-shared key on top of TLS:
tls-crypt encrypts AND authenticates the handshake (hides the VPN,
blocks scanners/DoS); tls-auth only authenticates it (legacy)." \
        "tls-crypt" "tls-crypt - recommended" \
        "tls-auth"  "tls-auth - legacy interop only")" || return 0
    if [[ "$w" == "tls-auth" ]]; then
        ui_yesno "Deprecated choice" \
"tls-auth leaves the TLS handshake visible to network scanners.
Only choose it if you must interoperate with a legacy setup.
Use tls-auth anyway?" defaultno || return 0
    fi
    CONTROL_WRAP="$w"
}

_crypto_pick_digest() {
    local d
    d="$(ui_menu "HMAC/auth digest" \
"Used for control-channel HMAC and certificate signatures.
(AEAD data ciphers carry their own integrity protection.)" \
        "SHA256" "SHA-256 - recommended" \
        "SHA384" "SHA-384" \
        "SHA512" "SHA-512")" || return 0
    AUTH_DIGEST="$d"
}

_crypto_pick_validity() {
    local ca srv cli crl
    while true; do
        ca="$(ui_input_validated "Validity" "CA validity in days (${OVM_DAYS_MIN}-${OVM_DAYS_MAX}):" \
            "$CA_DAYS" is_valid_days "Enter a number of days between ${OVM_DAYS_MIN} and ${OVM_DAYS_MAX}.")" || return 0
        srv="$(ui_input_validated "Validity" "Server certificate validity in days:" \
            "$SERVER_CERT_DAYS" is_valid_days "Enter a number of days between ${OVM_DAYS_MIN} and ${OVM_DAYS_MAX}.")" || return 0
        cli="$(ui_input_validated "Validity" "Client certificate validity in days:" \
            "$CLIENT_CERT_DAYS" is_valid_days "Enter a number of days between ${OVM_DAYS_MIN} and ${OVM_DAYS_MAX}.")" || return 0
        crl="$(ui_input_validated "Validity" "CRL validity in days:" \
            "$CRL_DAYS" is_valid_days "Enter a number of days between ${OVM_DAYS_MIN} and ${OVM_DAYS_MAX}.")" || return 0
        if (( srv > ca || cli > ca )); then
            ui_msg "Invalid combination" \
"Certificates cannot be valid longer than the CA itself
(CA: ${ca} days). Please adjust the values."
            continue
        fi
        CA_DAYS="$ca"; SERVER_CERT_DAYS="$srv"; CLIENT_CERT_DAYS="$cli"; CRL_DAYS="$crl"
        return 0
    done
}

# -----------------------------------------------------------------------------
# Post-install menu (existing server: explain impact, never change silently)
# -----------------------------------------------------------------------------

crypto_post_install_menu() {
    local choice
    while true; do
        choice="$(ui_menu "Crypto settings (installed server)" \
            "$(crypto_short_desc)" \
            "view"     "View full crypto settings" \
            "runtime"  "Change runtime settings (ciphers, TLS min, wrap, digest, PQ level)" \
            "validity" "Change validity periods (applies to future certificates)" \
            "keytype"  "Key type: $(crypto_key_type_desc) (fixed - explain)" \
            "back"     "Back")" || return 0
        case "$choice" in
            view)    ui_show_text "Crypto settings" "$(crypto_summary_text)" ;;
            runtime) _crypto_post_runtime_change ;;
            validity)
                local old_ca="$CA_DAYS" old_s="$SERVER_CERT_DAYS" old_c="$CLIENT_CERT_DAYS" old_r="$CRL_DAYS"
                _crypto_pick_validity
                if [[ "$CA_DAYS $SERVER_CERT_DAYS $CLIENT_CERT_DAYS $CRL_DAYS" != "$old_ca $old_s $old_c $old_r" ]]; then
                    crypto_persist
                    ui_msg "Saved" \
"Validity periods updated. They apply to certificates issued from
now on; existing certificates keep their original expiry
(the CA itself keeps its original ${old_ca}-day validity)."
                fi ;;
            keytype)
                ui_msg "Key type is fixed" \
"The key type ($(crypto_key_type_desc)) is baked into the CA and every
issued certificate. Changing it requires a NEW PKI:

  Main menu -> Reinstall OpenVPN

That invalidates every existing user certificate - all users need
new .ovpn profiles afterwards." ;;
            back)    return 0 ;;
        esac
    done
}

_crypto_post_runtime_change() {
    # Snapshot -> edit -> show diff impact -> confirm -> apply everywhere.
    local before after
    before="$(crypto_short_desc)"
    local old_ciphers="$DATA_CIPHERS" old_fb="$DATA_FALLBACK" old_tls="$TLS_MIN" \
          old_wrap="$CONTROL_WRAP" old_digest="$AUTH_DIGEST" old_pq="$PQ_LEVEL"

    local choice prev_pq prev_tls profiles_affected impact
    while true; do
        choice="$(ui_menu "Runtime crypto settings" "$(crypto_short_desc)" \
            "ciphers"  "Data-channel ciphers      (now: ${DATA_CIPHERS})" \
            "fallback" "Fallback data cipher      (now: ${DATA_FALLBACK})" \
            "tlsmin"   "Minimum TLS version       (now: ${TLS_MIN})" \
            "wrap"     "Control-channel wrap      (now: ${CONTROL_WRAP})" \
            "digest"   "HMAC/auth digest          (now: ${AUTH_DIGEST})" \
            "pq"       "PQ level (key agreement)  (now: ${PQ_LEVEL})" \
            "apply"    "Apply changes..." \
            "cancel"   "Discard changes")" || choice="cancel"
        case "$choice" in
            ciphers)  _crypto_pick_ciphers ;;
            fallback) _crypto_pick_fallback ;;
            tlsmin)   _crypto_pick_tlsmin ;;
            wrap)     _crypto_pick_wrap ;;
            digest)   _crypto_pick_digest ;;
            pq)
                prev_pq="$PQ_LEVEL" prev_tls="$TLS_MIN"
                _crypto_pick_pq_level || continue
                if [[ "$PQ_LEVEL" == "require" && "$prev_pq" != "require" ]]; then
                    local -a vpn_users=()
                    mapfile -t vpn_users < <(cert_list_valid_clients 2>/dev/null)
                    impact="$(pq_require_impact_text "${vpn_users[@]}")"
                    ui_show_text "PQ level require: who is affected" "$impact"
                    ui_yesno "Switch to PQ level require?" \
"Clients listed on the previous screen fail at their next connect or
renegotiation (within about an hour).

Switch to require anyway?" defaultno \
                        || { PQ_LEVEL="$prev_pq"; TLS_MIN="$prev_tls"; }
                fi ;;
            apply)
                after="$(crypto_short_desc)"
                if [[ "$after" == "$before" ]]; then
                    ui_msg "Crypto" "Nothing changed."
                    return 0
                fi
                # Key agreement is server-side only: a PQ level change (with the
                # TLS 1.3 minimum that require implies) leaves profiles valid.
                profiles_affected="no"
                [[ "$DATA_CIPHERS $DATA_FALLBACK $CONTROL_WRAP $AUTH_DIGEST" \
                   != "$old_ciphers $old_fb $old_wrap $old_digest" ]] && profiles_affected="yes"
                [[ "$TLS_MIN" != "$old_tls" && "$PQ_LEVEL" != "require" ]] && profiles_affected="yes"
                if [[ "$profiles_affected" == "yes" ]]; then
                    ui_yesno "Apply crypto changes" \
"Old: ${before}
New: ${after}

Applying will:
  - regenerate server.conf (backup created) and restart OpenVPN
  - require regenerating ALL client .ovpn profiles: profiles with the
    old settings will FAIL to connect until replaced

Certificates are NOT touched by these settings. Apply now?" defaultno || continue
                else
                    ui_yesno "Apply crypto changes" \
"Old: ${before}
New: ${after}

Applying will regenerate server.conf (backup created) and restart
OpenVPN; connected clients reconnect automatically. Client .ovpn
profiles stay valid: key agreement is enforced by the server only.

Apply now?" defaultno || continue
                fi
                crypto_persist
                write_server_conf
                write_client_template
                svc_restart_checked || true
                [[ "$profiles_affected" == "yes" ]] && _offer_regen_profiles
                return 0 ;;
            cancel)
                DATA_CIPHERS="$old_ciphers"; DATA_FALLBACK="$old_fb"; TLS_MIN="$old_tls"
                CONTROL_WRAP="$old_wrap"; AUTH_DIGEST="$old_digest"; PQ_LEVEL="$old_pq"
                return 0 ;;
        esac
    done
}
