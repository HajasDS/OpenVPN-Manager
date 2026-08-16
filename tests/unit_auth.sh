#!/usr/bin/env bash
# Unit tests for the v2 per-user authentication layer: policy store,
# enforcement logic (spec examples), the generated auth-policy.sh decision
# matrix, the gated PAM stack, server.conf directives, and regression guards
# for three real production incidents (v2.0.0/2.0.1 prompt-map bugs,
# v2.0.3 non-traversable /etc/openvpn).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

export OVM_ETC_DIR="$T/etc" OVM_CONFIG_FILE="$T/etc/config.conf" OVM_LOG_FILE="$T/ovm.log"
export OVM_BACKUP_DIR="$T/backups" OVM_TOTP_DIR="$T/totp" OVM_YUBI_DIR="$T/yubi"
export OVM_YUBI_AUTHFILE="$T/yubi/authorized_yubikeys"
export OVPN_DIR="$T/openvpn" OVPN_SERVER_DIR="$T/openvpn/server"
export OVPN_SERVER_CONF="$T/openvpn/server/server.conf"
export PAM_FILE="$T/pam-openvpn"
export OVM_POLICY_FILE="$T/openvpn/server/auth-policy.conf"
export OVM_POLICY_SCRIPT="$T/openvpn/server/auth-policy.sh"
export OVM_PAM_EMPTY_SCRIPT="$T/openvpn/server/pam-allow-empty.sh"
mkdir -p "$T/etc" "$T/totp" "$T/yubi" "$T/openvpn/server"

source lib/common.sh  || { echo "FAIL: source common"; exit 1; }
source lib/policy.sh  || { echo "FAIL: source policy"; exit 1; }
source lib/auth.sh    || { echo "FAIL: source auth"; exit 1; }

# stubs for functions auth.sh calls that belong to other, unrelated modules
find_auth_pam_plugin() { echo "/usr/lib/openvpn/plugins/openvpn-plugin-auth-pam.so"; }
find_pam_module() { return 0; }
openvpn_is_installed() { return 0; }
cert_list_valid_clients() { :; }
cert_exists() { return 0; }
svc_is_active() { return 1; }
chown() { :; }   # no real root in the test sandbox

fail=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fail=1; }
policy_reset() { rm -f "$OVM_POLICY_FILE"; policy_sync_header; }

# =============================================================================
# 1. Policy store round-trip
# =============================================================================
AUTH_ALLOWED_MODES="cert password_totp" AUTH_DEFAULT_MODE="cert"
policy_sync_header
policy_ready                                  && ok "policy file created" || bad "policy file missing"
grep -q "^allowed cert password_totp$" "$OVM_POLICY_FILE" && ok "header allowed line" || bad "header allowed line"
grep -q "^default cert$" "$OVM_POLICY_FILE"   && ok "header default line" || bad "header default line"

policy_set_user john password_totp
policy_set_user alice cert
[[ "$(policy_user_mode john)" == "password_totp" ]] && ok "user mode read-back" || bad "user mode read-back"
[[ "$(policy_list_users | wc -l)" == "2" ]]         && ok "two entries listed"  || bad "list count"
policy_set_user john password
[[ "$(policy_user_mode john)" == "password" ]]      && ok "mode update"         || bad "mode update"
[[ "$(policy_list_users | wc -l)" == "2" ]]         && ok "update did not duplicate" || bad "duplicate entry"
policy_remove_user alice
policy_user_mode alice >/dev/null 2>&1              && bad "remove failed" || ok "user removed"
policy_set_user 'bad name' cert 2>/dev/null         && bad "invalid username accepted" || ok "invalid username rejected"
policy_set_user john banana 2>/dev/null             && bad "invalid mode accepted" || ok "invalid mode rejected"

# =============================================================================
# 2. Enforcement logic: the three worked examples from the feature spec
# =============================================================================
policy_reset
for u in a:password_totp b:password_yubikey c:cert d:password e:yubikey; do
    policy_set_user "${u%%:*}" "${u#*:}"
done
v="$(policy_noncompliant "password_totp password_yubikey" | awk '{print $1}' | sort | tr '\n' ' ')"
[[ "$v" == "c d e " ]] && ok "example 1: only totp/yubikey combos allowed -> c,d,e blocked" \
                       || bad "example 1: got '$v'"
v="$(policy_noncompliant "cert password yubikey" | awk '{print $1}' | sort | tr '\n' ' ')"
[[ "$v" == "a b " ]]   && ok "example 2: cert/password/yubikey allowed -> a,b blocked" \
                       || bad "example 2: got '$v'"
v="$(policy_noncompliant "password_totp" | awk '{print $1}' | sort | tr '\n' ' ')"
[[ "$v" == "b c d e " ]] && ok "example 3: enforce password_totp -> all others listed" \
                         || bad "example 3: got '$v'"

# =============================================================================
# 3. auth-policy.sh decision matrix (the actual generated per-connection gate)
# =============================================================================
AUTH_ALLOWED_MODES="cert password" AUTH_DEFAULT_MODE="cert"
policy_reset
policy_set_user alice cert
policy_set_user dave password
write_policy_script
[[ -x "$OVM_POLICY_SCRIPT" ]] && ok "policy script written+executable" || bad "policy script missing"

creds() { printf '%s\n%s\n' "$1" "$2" > "$T/creds"; }
runpol() { common_name="$1" sh "$OVM_POLICY_SCRIPT" "${2:-}" >/dev/null 2>&1; }

creds "" ""
runpol alice "$T/creds"        && ok "cert user, empty credentials -> allow" || bad "cert user empty creds"
creds alice x
runpol alice "$T/creds"        && ok "cert user, matching username -> allow" || bad "cert user matching creds"
creds bob x
runpol alice "$T/creds"        && bad "cert user, foreign username accepted" || ok "username != CN -> deny"
creds "" ""
runpol dave "$T/creds"         && bad "password user without creds accepted" || ok "password mode without creds -> deny"
creds dave pw
runpol dave "$T/creds"         && ok "password user with creds -> allow (PAM verifies them)" || bad "password user with creds"
runpol ghost "$T/creds"        && bad "unknown CN accepted" || ok "unknown CN -> deny (fail-closed)"
AUTH_ALLOWED_MODES="cert" policy_sync_header   # dave's mode now disallowed
creds dave pw
runpol dave "$T/creds"         && bad "disallowed mode accepted" || ok "enforcement: disallowed mode -> deny"
AUTH_ALLOWED_MODES="cert password"; policy_sync_header
mv "$OVM_POLICY_FILE" "$OVM_POLICY_FILE.gone"
runpol alice "$T/creds"        && bad "missing policy file accepted" || ok "missing policy file -> deny"
mv "$OVM_POLICY_FILE.gone" "$OVM_POLICY_FILE"
creds dave pw
common_name="" sh "$OVM_POLICY_SCRIPT" "$T/creds" >/dev/null 2>&1 \
                               && bad "missing CN accepted" || ok "no common_name -> deny"

# =============================================================================
# 4. Gated PAM stack (one stack, only the matching credential modules run)
# =============================================================================
YUBICO_ID="12345" YUBICO_KEY="abcdef" YUBICO_URL=""
AUTH_ALLOWED_MODES="cert password_totp"; policy_reset
policy_set_user john password_totp
write_pam_file
grep -q "pam_unix.so try_first_pass" "$PAM_FILE"        && ok "pam stack: pam_unix gate"  || bad "pam_unix gate"
grep -q "pam_google_authenticator.so" "$PAM_FILE"       && ok "pam stack: TOTP gate"      || bad "TOTP gate"
grep -q "pam_yubico" "$PAM_FILE"                        && bad "pam stack: yubico present but unused" || ok "pam stack: no unused yubico"
grep -q "pam_exec.so quiet ${OVM_PAM_EMPTY_SCRIPT}" "$PAM_FILE" && ok "pam stack: empty-login shortcut" || bad "empty-login shortcut"
grep -q "user ingroup openvpn-users" "$PAM_FILE"        && ok "pam stack: VPN account guard" || bad "VPN account guard"
grep -q "notingroup ovm-password" "$PAM_FILE"           && ok "pam stack: password group gate" || bad "password group gate"
pamperm="$(stat -c '%a' "$PAM_FILE" 2>/dev/null)"
if [[ "$pamperm" == "600" ]]; then ok "pam file 0600"
elif [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    echo "SKIP: pam file perms ($pamperm - POSIX modes unsupported on this filesystem)"
else bad "pam file perms ($pamperm)"; fi

# yubikey family activated by an ASSIGNED user even if not in the allowed list
policy_set_user eve yubikey
write_pam_file
grep -q "pam_yubico.so mode=client authfile=${OVM_YUBI_AUTHFILE} try_first_pass id=12345 key=abcdef" "$PAM_FILE" \
    && ok "pam stack: yubico gate from assigned user" || bad "yubico gate from assigned user"
grep -qE "pam_yubico.*try_first_pass" "$PAM_FILE"       && ok "pam stack: yubico strips appended OTP" || bad "yubico try_first_pass"

# cert-only everywhere -> no PAM stack at all
AUTH_ALLOWED_MODES="cert"
policy_reset
write_pam_file
[[ ! -f "$PAM_FILE" ]] && ok "cert-only: PAM stack removed" || bad "cert-only: PAM stack still present"

# =============================================================================
# 5. server.conf auth directives
# =============================================================================
PLUGIN_PATH=""
AUTH_ALLOWED_MODES="cert"; policy_sync_header
d="$(auth_server_directives)"
grep -q "auth-user-pass-verify ${OVM_POLICY_SCRIPT} via-file" <<< "$d" && ok "directives: policy gate" || bad "policy gate line"
grep -q "auth-user-pass-optional" <<< "$d"    && ok "directives: optional creds (cert-only users)" || bad "optional line"
grep -q "^plugin " <<< "$d"                   && bad "directives: plugin present for cert-only" || ok "directives: no plugin when cert-only"

AUTH_ALLOWED_MODES="cert password"; policy_sync_header
d="$(auth_server_directives)"
grep -q "^plugin /usr/lib/openvpn/plugins/openvpn-plugin-auth-pam.so \"openvpn login USERNAME password PASSWORD verification OTP yubikey PASSWORD\"$" <<< "$d" \
                                              && ok "directives: plugin + prefix prompt map" || bad "plugin line"
grep -q "auth-gen-token 43200" <<< "$d"       && ok "directives: renegotiation token" || bad "auth-gen-token"

# =============================================================================
# 6. REGRESSION: prompt-map shape (v2.0.0 truncation bug + v2.0.1 non-matching
#    "substring" names bug — both broke real production servers)
# =============================================================================
map="$(sed -n 's/^plugin [^ ]* "\(.*\)"$/\1/p' <<< "$d")"
ntok="$(wc -w <<< "$map")"
# OpenVPN parses at most 16 tokens per config line; v2.0.0 shipped 17 and the
# silently truncated (odd-length) name/value list made the plugin fail to init.
if (( ntok >= 3 && ntok <= 16 && (ntok - 1) % 2 == 0 )); then
    ok "prompt map fits OpenVPN's 16-token line limit with even pairs ($ntok tokens)"
else
    bad "prompt map token count: $ntok ('$map')"
fi
# auth-pam matches each NAME as a case-insensitive PREFIX of the PAM prompt.
# v2.0.1 used substring-style names ('ogin','assword') that never prefix-
# matched anything, so PAM couldn't even resolve the username ('Conversation
# error') and every credential login failed. Guard: names must be real prefixes.
set -- $map; shift   # drop the PAM service name
mapok=yes
while (( $# >= 2 )); do
    case "$1" in login|password|verification|yubikey) ;; *) mapok=no ;; esac
    shift 2
done
[[ "$mapok" == yes ]] && ok "prompt map uses only known prompt-prefix names" \
                      || bad "prompt map contains a non-prefix name: '$map'"

# the startup repair (auth_repair_prompt_map) must catch BOTH historical
# defective maps and never false-positive on the current, correct one.
rex='^plugin .*(Yubikey PASSWORD yubikey PASSWORD"| ubi PASSWORD erification )'
v200='plugin /x.so "openvpn login USERNAME Password PASSWORD password PASSWORD Verification OTP verification OTP YubiKey PASSWORD Yubikey PASSWORD yubikey PASSWORD"'
v201='plugin /x.so "openvpn ubi PASSWORD erification OTP assword PASSWORD ogin USERNAME"'
good="$(grep '^plugin' <<< "$d")"
grep -Eq "$rex" <<< "$v200" && ok "repair regex catches the v2.0.0 (17-token) map" || bad "repair regex misses v2.0.0"
grep -Eq "$rex" <<< "$v201" && ok "repair regex catches the v2.0.1 (non-prefix) map" || bad "repair regex misses v2.0.1"
grep -Eq "$rex" <<< "$good" && bad "repair regex FALSELY matches the current, fixed map" || ok "repair regex ignores the fixed map"

# =============================================================================
# 7. REGRESSION: /etc/openvpn must stay traversable by OpenVPN's unprivileged
#    user (v2.0.3: a 0700 dir after a reinstall cycle silently broke every
#    credential login because auth-policy.sh could never be executed).
# =============================================================================
chmod 700 "$OVPN_SERVER_DIR" 2>/dev/null
write_policy_script
sperm="$(stat -c '%a' "$OVPN_SERVER_DIR" 2>/dev/null)"
if [[ "${sperm: -1}" =~ [1357] ]]; then
    ok "policy script write restores a traversable server dir ($sperm)"
elif [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    echo "SKIP: server dir perms ($sperm - POSIX modes unsupported on this filesystem)"
else
    bad "server dir not traversable after write_policy_script ($sperm)"
fi

exit $fail
