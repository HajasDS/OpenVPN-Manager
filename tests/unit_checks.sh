#!/usr/bin/env bash
# Unit tests for lib/checks.sh: the require_feature dependency-validation
# gatekeeper, driven with stubbed system state (no real packages/PAM touched).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export OVM_ETC_DIR="$T/etc" OVM_CONFIG_FILE="$T/etc/config.conf" OVM_LOG_FILE="$T/ovm.log"
export OVM_BACKUP_DIR="$T/backups" OVM_TOTP_DIR="$T/totp" OVM_YUBI_DIR="$T/yubi"
export OVM_YUBI_AUTHFILE="$T/yubi/authorized_yubikeys" PAM_FILE="$T/pam-openvpn"
mkdir -p "$T/etc" "$T/totp" "$T/yubi"

source lib/common.sh 2>/dev/null

# ---- stubs controlling "system state" --------------------------------------
HAVE_YUBICO_PAM=no HAVE_TOTP_PAM=no HAVE_PLUGIN=yes USER_EXISTS=yes USER_MODE=cert
find_pam_module() {
    case "$1" in
        pam_yubico.so)               [[ $HAVE_YUBICO_PAM == yes ]] ;;
        pam_google_authenticator.so) [[ $HAVE_TOTP_PAM == yes ]] ;;
        *) return 1 ;;
    esac
}
find_auth_pam_plugin() { [[ $HAVE_PLUGIN == yes ]] && echo /usr/lib/openvpn/plugins/openvpn-plugin-auth-pam.so; [[ $HAVE_PLUGIN == yes ]]; }
cert_exists() { [[ $USER_EXISTS == yes ]]; }
cert_list_valid_clients() { echo alice; }
policy_user_mode() { echo "$USER_MODE"; }
auth_mode_label() { echo "label:${1:-?}"; }
log_warn() { :; }; log_info() { :; }

source lib/ui.sh    || { echo "FAIL: cannot source ui.sh"; exit 1; }
UI_TOOL=plain
source lib/checks.sh || { echo "FAIL: cannot source checks.sh"; exit 1; }

fail=0
expect() { # expect <count> <must_have_blocking yes|no> <desc>
    local want="$1" blocking="$2" desc="$3"
    local n=${#REQ_FAILURES[@]} b=no
    req_has_blocking && b=yes
    if [[ "$n" == "$want" && "$b" == "$blocking" ]]; then
        echo "PASS: $desc (${n} failures, blocking=${b})"
    else
        echo "FAIL: $desc — got ${n} failures (blocking=${b}), wanted ${want} (blocking=${blocking})"
        printf '      %s\n' "${REQ_FAILURES[@]}"
        fail=1
    fi
}

# 1. Register YubiKey: module missing, API missing, user's mode has no YubiKey
YUBICO_ID="" YUBICO_KEY="" YUBICO_URL="" USER_MODE=cert
validate_feature_requirements yubikey_register alice
expect 3 yes "register: module+API+user-mode flagged, module blocking"

# 2. Module installed -> API warning + user-mode warning only (proceed allowed)
HAVE_YUBICO_PAM=yes
validate_feature_requirements yubikey_register alice
expect 2 no "register: only warnings once module present"

# 3. API configured + user's mode uses YubiKey -> clean
YUBICO_ID=12345 YUBICO_KEY=abcdefabcdefabcdef USER_MODE=yubikey
validate_feature_requirements yubikey_register alice
expect 0 no "register: clean when everything configured"

# 3b. Same but suppressed mode warning during an assignment flow
USER_MODE=cert OVM_SUPPRESS_MODE_WARN=1
validate_feature_requirements yubikey_register alice
expect 0 no "register: mode warning suppressed while assigning"
unset OVM_SUPPRESS_MODE_WARN

# 4. Non-existing user is blocking
USER_EXISTS=no USER_MODE=yubikey
validate_feature_requirements yubikey_register ghost
expect 1 yes "register: unknown user blocks"
USER_EXISTS=yes

# 5. allow_yubikey with module+API -> clean; nothing installed -> module blocks + API warns
validate_feature_requirements allow_yubikey ""
expect 0 no "allow_yubikey: clean when module+API present"
HAVE_YUBICO_PAM=no YUBICO_ID="" YUBICO_KEY=""
validate_feature_requirements allow_yubikey ""
expect 2 yes "allow_yubikey: module blocking + API warning"

# 6. assign_yubikey: missing API is BLOCKING (user would be locked out)
HAVE_YUBICO_PAM=yes AUTH_ALLOWED_MODES="cert yubikey"
validate_feature_requirements assign_yubikey alice
expect 1 yes "assign_yubikey: missing validation service blocks"
YUBICO_ID=12345 YUBICO_KEY=abcdefabcdefabcdef
validate_feature_requirements assign_yubikey alice
expect 0 no "assign_yubikey: clean when API configured + mode allowed"

# 7. TOTP generate without module
HAVE_TOTP_PAM=no
validate_feature_requirements totp_generate alice
expect 1 yes "totp_generate: module blocking"
HAVE_TOTP_PAM=yes
validate_feature_requirements totp_generate alice
expect 0 no "totp_generate: clean with module"

# 8. assign_password_totp: enforcement rules gate the assignment
AUTH_ALLOWED_MODES="cert"
validate_feature_requirements assign_password_totp alice
expect 1 yes "assign_password_totp: mode not allowed blocks"
AUTH_ALLOWED_MODES="cert password_totp"
validate_feature_requirements assign_password_totp alice
expect 0 no "assign_password_totp: clean when allowed"

# 9. allow_password with plugin missing
HAVE_PLUGIN=no
validate_feature_requirements allow_password ""
expect 1 yes "allow_password: plugin blocking"
HAVE_PLUGIN=yes

# 10. user_add on broken PKI (paths don't exist in this sandbox)
validate_feature_requirements user_add ""
expect 4 yes "user_add: easy-rsa/CA/index/tls-crypt all blocking on broken PKI"

# 11. dialog renders to the TERMINAL (stderr in plain mode), never to stdout -
#     this is the exact bug class that caused the v1.2.2 "invisible hang".
UI_TOOL=plain OVM_BACKTITLE=t
HAVE_YUBICO_PAM=no YUBICO_ID="" YUBICO_KEY=""
validate_feature_requirements allow_yubikey "" >/dev/null
out="$(show_missing_requirements_dialog "Allow YubiKey mode" </dev/null 2>"$T/err")"
if [[ -z "$out" ]] && grep -q "Requested action" "$T/err" && grep -q "BLOCKING" "$T/err"; then
    echo "PASS: requirements dialog renders on terminal, stdout stays clean"
else
    echo "FAIL: dialog text: stdout='$out' stderr='$(cat "$T/err")'"; fail=1
fi

exit $fail
