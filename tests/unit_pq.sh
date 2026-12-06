#!/usr/bin/env bash
# Unit tests for the PQ level (see GLOSSARY.md, .scratch/pq-key-agreement/spec.md):
# the generated server.conf / client template, and per-connection key
# agreement read from the OpenVPN journal.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
export OVM_ETC_DIR="$T/etc" OVM_CONFIG_FILE="$T/etc/config.conf" OVM_LOG_FILE="$T/ovm.log"
export OVM_BACKUP_DIR="$T/backups" OVM_TEMPLATE_FILE="$T/etc/client-template.txt"
export OVPN_SERVER_DIR="$T/openvpn/server" OVPN_SERVER_CONF="$T/openvpn/server/server.conf"
export OVPN_STATUS_LOG="$T/status.log"
mkdir -p "$T/etc" "$T/openvpn/server"

source lib/common.sh 2>/dev/null
source lib/crypto.sh  || { echo "FAIL: cannot source crypto.sh"; exit 1; }
source lib/openvpn.sh || { echo "FAIL: cannot source openvpn.sh"; exit 1; }
source lib/pq.sh      || { echo "FAIL: cannot source pq.sh"; exit 1; }
source lib/service.sh || { echo "FAIL: cannot source service.sh"; exit 1; }
log_warn() { :; }; log_info() { :; }
NOGROUP="nogroup"; SERVER_NAME="server_test"
auth_server_directives() { :; }

# `openssl` stub: what `openssl list -tls-groups` prints (real Debian 13 /
# OpenSSL 3.5.7 output, captured 2026-12-06), or an unknown option on 3.0.
GROUPS_DEB13='secp256r1:secp384r1:secp521r1:x25519:x448:brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024'
OSSL_GROUPS="$GROUPS_DEB13"
openssl() {
    case "$1" in
        list)    [[ "$2" == "-tls-groups" && -n "$OSSL_GROUPS" ]] && { printf '%s\n' "$OSSL_GROUPS"; return 0; }
                 return 1 ;;
        version) echo "OpenSSL 3.5.7 9 Jun 2026 (Library: OpenSSL 3.5.7 9 Jun 2026)" ;;
    esac
}

fail=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fail=1; }
has()    { grep -qxF "$2" "$1"; }          # has <file> <exact line>
has_re() { grep -qE "$2" "$1"; }

# --- server.conf / client template per PQ level ---------------------------------
crypto_set_defaults; PQ_LEVEL="prefer"; crypto_sanitize
write_server_conf; write_client_template
has "$OVPN_SERVER_CONF" "tls-groups X25519MLKEM768:X25519:secp384r1:secp256r1" \
    && ok "server.conf carries tls-groups for prefer" || bad "server.conf tls-groups (prefer): $(grep -E '^(tls-groups|ecdh)' "$OVPN_SERVER_CONF")"
has_re "$OVPN_SERVER_CONF" '^ecdh-curve' && bad "server.conf still has ecdh-curve (ignored by OpenSSL 3)" \
                                         || ok "server.conf has no ecdh-curve"

crypto_set_defaults; PQ_LEVEL="require"; crypto_sanitize      # TLS_MIN still 1.2 from defaults
write_server_conf; write_client_template
if has "$OVPN_SERVER_CONF" "tls-groups X25519MLKEM768" && has "$OVPN_SERVER_CONF" "tls-version-min 1.3" \
   && ! has_re "$OVPN_SERVER_CONF" '^tls-cipher '; then
    ok "server.conf for require: PQ group only, TLS >= 1.3"
else
    bad "server.conf for require: $(grep -E '^(tls-groups|tls-version-min|tls-cipher )' "$OVPN_SERVER_CONF")"
fi
has_re "$OVM_TEMPLATE_FILE" '^(tls-groups|ecdh-curve)' \
    && bad "client template carries key agreement settings" \
    || ok "client template carries no key agreement settings (server-side only)"

# --- journal -> per-connection key agreement: pq_journal_connections -------------
# Line formats copied from the live Debian 13 server (OpenVPN 2.6.14) and the
# OpenVPN 2.7.10 log of 2026-12-06; addresses and user names anonymised.
#  - first handshake: "ip:port Control Channel: ..." without the user; the user
#    arrives on the following "ip:port [user] Peer Connection Initiated" line
#  - renegotiation:   "user/ip:port Control Channel: ..."
#  - 2.6 logs "peer temporary key: <bits> bits <group>", 2.7 "key agreement: <group>"
CC13='Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 256 bits ECprime256v1, signature: ecdsa-with-SHA256'
J='vpn openvpn[672]:'
JOURNAL="2026-12-01T01:46:11-0600 $J 203.0.113.10:55264 $CC13, peer temporary key: 253 bits X25519
2026-12-01T01:46:11-0600 $J 203.0.113.10:55264 [alice] Peer Connection Initiated with [AF_INET]203.0.113.10:55264
2026-12-01T02:41:28-0600 $J alice/203.0.113.10:55264 $CC13, peer temporary key: 253 bits X25519
2026-12-06T03:47:33-0600 $J 203.0.113.10:59149 $CC13, peer temporary key: 768 bits X25519MLKEM768
2026-12-06T03:47:33-0600 $J 203.0.113.10:59149 [alice] Peer Connection Initiated with [AF_INET]203.0.113.10:59149
2026-12-06T04:00:00-0600 $J 203.0.113.20:40001 $CC13, peer signing digest/type: ecdsa_secp256r1_sha256 ECDSA, key agreement: X25519MLKEM768
2026-12-06T04:00:00-0600 $J 203.0.113.30:40002 $CC13, peer temporary key: 253 bits X25519
2026-12-06T04:00:01-0600 $J 203.0.113.30:40002 [carol] Peer Connection Initiated with [AF_INET]203.0.113.30:40002
2026-12-06T04:00:01-0600 $J 203.0.113.20:40001 [bob] Peer Connection Initiated with [AF_INET]203.0.113.20:40001
2026-12-06T04:00:02-0600 $J carol/203.0.113.30:40002 MULTI_sva: pool returned IPv4=10.8.0.3
2026-12-06T04:05:00-0600 $J 203.0.113.40:40003 $CC13, peer temporary key: 253 bits X25519
2026-12-06T04:06:00-0600 $J 203.0.113.40:40003 TLS Error: TLS handshake failed"
want="alice X25519
alice X25519
alice X25519MLKEM768
carol X25519
bob X25519MLKEM768"
got="$(pq_journal_connections <<< "$JOURNAL")"
[[ "$got" == "$want" ]] && ok "journal parsed: user from Peer Connection Initiated / user/ip prefix, 2.6 and 2.7 formats" \
                        || bad "journal parse, got:"$'\n'"$got"

# --- per-user status over the journal window: pq_user_status / pq_window_desc -----
# `journalctl` is stubbed: it prints $JOURNAL (the window above).
journalctl() { [[ -n "$JOURNAL" ]] && printf '%s\n' "$JOURNAL"; return 0; }
want="alice mixed X25519MLKEM768
bob pq X25519MLKEM768
carol classical X25519
dave unknown -"
got="$(pq_user_status alice bob carol dave)"
[[ "$got" == "$want" ]] && ok "per-user status: pq / classical / mixed (PQ now, classical earlier) / unknown" \
                        || bad "per-user status, got:"$'\n'"$got"
got="$(pq_window_desc)"
[[ "$got" == *"2026-12-01"*"2026-12-06"* && "$got" == *"30 days"* ]] \
    && ok "window stated from the journal itself (less than 30 days here)" || bad "window: $got"
JOURNAL_SAVED="$JOURNAL"; JOURNAL=""
[[ "$(pq_user_status bob)" == "bob unknown -" && "$(pq_window_desc)" == *"no entries"* ]] \
    && ok "empty journal: users unknown, window says so" || bad "empty journal: $(pq_user_status bob) / $(pq_window_desc)"
JOURNAL="$JOURNAL_SAVED"

# --- configuration audit: pq_audit_lines -> "PASS|WARN <message>" lines -----------
PQ_LEVEL="prefer"
got="$(pq_audit_lines alice bob carol dave)"
warn="$(grep '^WARN ' <<< "$got")"
if [[ "$(wc -l <<< "$warn")" == 1 && "$warn" == *carol* && "$warn" == *alice* && "$warn" != *bob* \
      && "$warn" == *"2026-12-01"* && "$got" == *dave* ]]; then
    ok "audit on prefer: one WARN naming classical/mixed users with the window; unknown users listed apart"
else
    bad "audit on prefer, got:"$'\n'"$got"
fi
grep -q '^WARN .*dave' <<< "$got" && bad "unknown user counted as classical" || ok "audit: unknown users not counted as classical"
got="$(pq_audit_lines bob)"
grep -q '^WARN' <<< "$got" && bad "audit warns with only PQ users: $got" || ok "audit on prefer: no WARN when every user negotiated PQ"
PQ_LEVEL="off"
got="$(pq_audit_lines bob)"
[[ "$got" == "WARN "*"available"*"Server configuration -> Crypto settings -> Runtime"* ]] \
    && ok "audit on off with capable OpenSSL: WARN that PQ is available and where to change it" \
    || bad "audit on off/capable: $got"
OSSL_GROUPS=""
got="$(pq_audit_lines bob)"
grep -q '^WARN' <<< "$got" && bad "audit warns on a server that cannot do PQ: $got" \
                           || ok "audit on off without PQ-capable OpenSSL: no WARN (best possible)"
OSSL_GROUPS="$GROUPS_DEB13"

# --- switching to require: pq_require_impact_text ----------------------------------
got="$(pq_require_impact_text alice bob carol dave)"
affected="$(sed -n '/classical key agreement:/,/^$/p' <<< "$got")"
if [[ "$affected" == *carol* && "$affected" == *alice* && "$affected" != *bob* && "$affected" != *dave* \
      && "$got" == *"next connect or renegotiation"* && "$got" == *dave* && "$got" == *"2026-12-01"* ]]; then
    ok "require impact: lists classical + mixed users, the lockout timing, unknown users and the window"
else
    bad "require impact text, got:"$'\n'"$got"
fi
got="$(pq_require_impact_text bob)"
[[ "$got" != *"next connect or renegotiation"* && "$got" == *"No user"* ]] \
    && ok "require impact: says so when no recent connection was classical" || bad "require impact (pq only): $got"

# --- service status: key agreement per connected client (svc_connected_clients) ---
cat > "$OVPN_STATUS_LOG" <<'EOF'
TITLE,OpenVPN 2.6.14 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]
TIME,2026-12-06 04:10:00,1765015800
HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher
CLIENT_LIST,alice,203.0.113.10:59149,10.8.0.2,,52345,61234,2026-12-06 03:47:33,1765014453,UNDEF,3,0,AES-256-GCM
CLIENT_LIST,carol,203.0.113.30:40002,10.8.0.3,,1234,5678,2026-12-06 04:00:01,1765015201,UNDEF,4,1,AES-256-GCM
CLIENT_LIST,erin,203.0.113.50:40005,10.8.0.4,,1234,5678,2026-12-06 04:09:00,1765015740,UNDEF,5,2,AES-256-GCM
HEADER,ROUTING_TABLE,Virtual Address,Common Name,Real Address,Last Ref,Last Ref (time_t)
ROUTING_TABLE,10.8.0.2,alice,203.0.113.10:59149,2026-12-06 04:09:58,1765015798
END
EOF
got="$(svc_connected_clients)"
line() { grep -E "^ +$1 " <<< "$got"; }
if [[ "$(line alice)" == *"key agreement: X25519MLKEM768 (PQ)"* \
      && "$(line carol)" == *"key agreement: X25519 (classical)"* \
      && "$(line erin)" == *"key agreement: unknown"* && "$(wc -l <<< "$got")" == 3 ]]; then
    ok "service status: each connected client's key agreement (PQ / classical / unknown)"
else
    bad "connected clients, got:"$'\n'"$got"
fi

exit $fail
