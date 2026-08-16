#!/usr/bin/env bash
# Regression test for the v1.2.2 "invisible dialog" hang: whiptail/dialog draw
# their UI on stdout, so a widget shown from inside `$(...)` capture becomes
# invisible and waits forever for input nobody can see. Also verifies that
# every plain-mode prompt treats EOF as a clean cancel (never loops).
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
log_warn() { :; }; log_info() { :; }

# stubs: nothing yubikey-related is installed/configured, user exists
find_pam_module() { return 1; }
find_auth_pam_plugin() { return 1; }
cert_exists() { return 0; }
cert_list_valid_clients() { echo alice; }
auth_mode_label() { echo "Certificate only"; }
policy_user_mode() { echo cert; }

source lib/ui.sh
source lib/checks.sh
UI_TOOL=plain
AUTH_MODE=cert YUBICO_ID="" YUBICO_KEY="" YUBICO_URL=""

fail=0

# 1. Captured display widgets must not leak UI into stdout and must not block on EOF
out="$(ui_msg "Title" "Body text" </dev/null 2>/dev/null)"
[[ -z "$out" ]] && echo "PASS: ui_msg leaks nothing into captured stdout" \
                || { echo "FAIL: ui_msg captured: '$out'"; fail=1; }

out="$(ui_input_validated "T" "port" "x" is_valid_port "bad port" </dev/null 2>/dev/null || true)"
[[ "$out" != *"=="* ]] && echo "PASS: ui_input_validated popup not captured" \
                       || { echo "FAIL: popup text captured: '$out'"; fail=1; }

# 2. The v1.1.0 reported flow: register YubiKey, nothing configured, admin
#    backs out. stdin: <Enter> to leave the requirements screen, then "back".
rc=0
printf '\nback\n' | require_feature yubikey_register alice "Register a YubiKey for user 'alice'" \
    >"$T/stdout" 2>"$T/stderr" || rc=$?
if [[ $rc -eq 1 ]]; then
    echo "PASS: require_feature returns cancel (no hang)"
else
    echo "FAIL: require_feature rc=$rc"; fail=1
fi
grep -q "Requested action" "$T/stderr" && grep -q "YubiKey PAM module" "$T/stderr" \
    && grep -q "validation service" "$T/stderr" \
    && echo "PASS: admin sees action + missing PAM module + missing validation service" \
    || { echo "FAIL: requirements screen content"; cat "$T/stderr"; fail=1; }
[[ ! -s "$T/stdout" ]] && echo "PASS: nothing leaked to stdout" \
                       || { echo "FAIL: stdout leak: $(cat "$T/stdout")"; fail=1; }

# 3. Same flow but stdin exhausted immediately (worst case): must cancel, not loop
rc=0
require_feature yubikey_register alice "Register YubiKey" </dev/null >/dev/null 2>&1 || rc=$?
[[ $rc -eq 1 ]] && echo "PASS: EOF on all prompts -> clean cancel" \
                || { echo "FAIL: EOF handling rc=$rc"; fail=1; }

exit $fail
