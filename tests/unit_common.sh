#!/usr/bin/env bash
# Unit tests for lib/common.sh: input validators, config persistence/whitelist,
# config_sanitize recovery, backup_file. Self-contained (own sandbox); safe to
# run standalone or via tests/run_all.sh.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export OVM_ETC_DIR="$T/etc"
export OVM_CONFIG_FILE="$T/etc/config.conf"
export OVM_LOG_FILE="$T/ovm.log"
export OVM_BACKUP_DIR="$T/backups"
mkdir -p "$T/etc"

source lib/common.sh || { echo "FAIL: cannot source lib/common.sh"; exit 1; }

fail=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fail=1; }
t()   { local d="$1"; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
f()   { local d="$1"; shift; if "$@"; then bad "$d (should have been rejected)"; else ok "$d"; fi; }

# --- validators ------------------------------------------------------------
t "username 'alice' valid"          is_valid_username alice
t "username 'a1_2-3' valid"         is_valid_username a1_2-3
f "username 'server1' reserved"     is_valid_username server1
f "username 'root' reserved"        is_valid_username root
f "username with space rejected"    is_valid_username "a b"
t "port 1194 valid"                 is_valid_port 1194
f "port 0 rejected"                 is_valid_port 0
f "port 70000 rejected"             is_valid_port 70000
t "ipv4 10.0.0.5 valid"             is_valid_ipv4 10.0.0.5
f "ipv4 999.1.1.1 rejected"         is_valid_ipv4 999.1.1.1
t "private 10.0.0.5"                is_private_ipv4 10.0.0.5
t "private 172.20.1.1"              is_private_ipv4 172.20.1.1
f "8.8.8.8 not private"             is_private_ipv4 8.8.8.8
t "hostname vpn.example.com valid"  is_valid_hostname vpn.example.com
t "endpoint with hostname valid"    is_valid_endpoint vpn.example.com
f "endpoint with space rejected"    is_valid_endpoint "a b"
t "yubi otp 44 modhex valid"        is_valid_yubikey_otp ccccccjlvbfeurngrhgjhliviikbtvdhldhbfnbdcelt
f "yubi otp bad chars rejected"     is_valid_yubikey_otp aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
t "yubico client id numeric valid"  is_valid_yubico_client_id 12345
f "yubico client id alpha rejected" is_valid_yubico_client_id abc
t "url https valid"                 is_valid_url "https://val.example.com/wsapi/2.0/verify"
f "url garbage rejected"            is_valid_url "notaurl"

# --- auth mode helpers -------------------------------------------------------
t "is_valid_auth_mode password_totp"       is_valid_auth_mode password_totp
f "is_valid_auth_mode rejects garbage"     is_valid_auth_mode banana
t "mode_uses_password(password_yubikey)"   mode_uses_password password_yubikey
f "mode_uses_totp(password_yubikey) false" mode_uses_totp password_yubikey
t "mode_uses_yubikey(yubikey)"             mode_uses_yubikey yubikey
f "mode_uses_password(cert) false"         mode_uses_password cert

# --- config persistence + whitelist protection -------------------------------
config_set PORT 1195
config_set ENDPOINT vpn.example.com
[[ "$(config_get PORT)" == "1195" ]] && ok "config_set/config_get round trip" \
                                      || bad "config_set/config_get round trip"

# a hand-edited file with a non-whitelisted key (e.g. PATH) must never be
# assignable via config_load - it only ever assigns OVM_CONFIG_KEYS entries.
{
    echo "PORT=1196"
    echo "ENDPOINT=other.example.com"
    echo "PATH=/evil"
    echo "BAD KEY=1"
} > "$OVM_CONFIG_FILE"
oldpath="$PATH"
PORT="" ENDPOINT=""
config_load
if [[ "$PORT" == "1196" && "$ENDPOINT" == "other.example.com" && "$PATH" == "$oldpath" ]]; then
    ok "config_load only assigns whitelisted keys (PATH injection blocked)"
else
    bad "config_load whitelist: PORT=$PORT ENDPOINT=$ENDPOINT PATH-changed=$([[ $PATH == $oldpath ]] && echo no || echo YES)"
fi

# --- config_sanitize recovers a fully corrupted config -----------------------
PORT=abc PROTOCOL=banana AUTH_MODE=banana ENDPOINT="bad host" YUBICO_ID=xx YUBICO_URL=::: \
FIREWALL_BACKEND=weird PLUGIN_PATH=/nonexistent IPV6_ENABLED=maybe \
AUTH_ALLOWED_MODES="banana yubikey" AUTH_DEFAULT_MODE=banana ENFORCE_CN_MATCH=no
config_sanitize
if [[ $PORT == 1194 && $PROTOCOL == udp && $AUTH_MODE == cert && -z $ENDPOINT \
      && -z $YUBICO_ID && -z $YUBICO_URL && -z $FIREWALL_BACKEND && -z $PLUGIN_PATH \
      && $IPV6_ENABLED == no && $ENFORCE_CN_MATCH == yes \
      && $AUTH_ALLOWED_MODES == "yubikey" && $AUTH_DEFAULT_MODE == "yubikey" ]]; then
    ok "config_sanitize resets every corrupted value (incl. v2 allowed/default modes)"
else
    bad "config_sanitize: ALLOWED=$AUTH_ALLOWED_MODES DEFAULT=$AUTH_DEFAULT_MODE PORT=$PORT MODE=$AUTH_MODE CN=$ENFORCE_CN_MATCH"
fi

# --- backup_file -------------------------------------------------------------
src="$T/etc/somefile.conf"
echo "content" > "$src"
backup_file "$src"
if find "$OVM_BACKUP_DIR" -name somefile.conf | grep -q .; then
    ok "backup_file copies into a timestamped backup dir"
else
    bad "backup_file did not create a copy"
fi

exit $fail
