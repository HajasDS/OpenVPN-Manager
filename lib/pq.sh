#!/usr/bin/env bash
# =============================================================================
# lib/pq.sh - visibility of PQ key agreement (see GLOSSARY.md: PQ key
# agreement, PQ level)
#
# The PQ level itself (setting, tls-groups, capability, guards) lives in
# lib/crypto.sh. This module reports what connections actually negotiated,
# read from the OpenVPN server journal.
# =============================================================================

pq_journal_connections() {
    # stdin: OpenVPN server journal text; stdout: "<user> <group>" per
    # successful handshake, in journal order. The first handshake of a session
    # is logged as "ip:port Control Channel: ..." before the user is known;
    # the user arrives on the following "ip:port [user] Peer Connection
    # Initiated" line. Renegotiations are logged as "user/ip:port Control
    # Channel: ...". OpenVPN 2.6 logs "peer temporary key: <bits> bits
    # <group>", 2.7+ logs "key agreement: <group>".
    awk '
    {
        for (i = 2; i <= NF; i++) {
            if ($i == "Control" && $(i + 1) == "Channel:") {
                peer = $(i - 1); g = ""
                if (match($0, /key agreement: [^ ,]+/)) {
                    g = substr($0, RSTART + 15, RLENGTH - 15)
                } else if (match($0, /peer temporary key: [0-9]+ bits [^ ,]+/)) {
                    n = split(substr($0, RSTART, RLENGTH), w, " "); g = w[n]
                }
                if (g == "") next
                k = index(peer, "/")
                if (k > 0) print substr(peer, 1, k - 1), g
                else pending[peer] = g
                next
            }
            if (i >= 3 && $i == "Peer" && $(i + 1) == "Connection" && $(i + 2) == "Initiated") {
                user = $(i - 1); addr = $(i - 2)
                gsub(/^\[|\]$/, "", user)
                if (addr in pending) { print user, pending[addr]; delete pending[addr] }
                next
            }
        }
    }'
}

readonly PQ_WINDOW_DAYS=30

_pq_journal() { # the OpenVPN server journal of the window, ISO timestamps
    journalctl -u "$OVPN_SERVICE" --since "-${PQ_WINDOW_DAYS}d" -o short-iso --no-pager 2>/dev/null
}

pq_user_status() { # pq_user_status <user>... -> "<user> <status> <latest group|->"
    # status: pq (every connection in the window was PQ), classical (the
    # latest was classical), mixed (latest PQ, an earlier one classical:
    # another device or a client upgrade), unknown (no connection).
    local conns u
    conns="$(_pq_journal | pq_journal_connections)"
    for u in "$@"; do
        awk -v u="$u" '
            $1 == u { last = $2; if ($2 !~ /MLKEM/) classic = 1 }
            END {
                if (last == "")            print u, "unknown", "-"
                else if (last !~ /MLKEM/)  print u, "classical", last
                else if (classic)          print u, "mixed", last
                else                       print u, "pq", last
            }' <<< "$conns"
    done
}

pq_audit_lines() { # pq_audit_lines <user>... -> "PASS|WARN|INFO <message>" lines
    case "$PQ_LEVEL" in
        off)
            if [[ "$(crypto_pq_support)" == "yes" ]]; then
                echo "WARN PQ key agreement is available ($(crypto_openssl_version)) but the PQ level is off - change it under Server configuration -> Crypto settings -> Runtime"
            else
                echo "INFO Key agreement is classical only: $(crypto_openssl_version) has no PQ key agreement (needs OpenSSL >= 3.5)"
            fi ;;
        require)
            echo "PASS PQ level require: only PQ key agreement (X25519MLKEM768) is accepted" ;;
        prefer)
            local classical="" unknown="" u st g win
            while read -r u st g; do
                case "$st" in
                    classical) classical+="${classical:+, }${u}" ;;
                    mixed)     classical+="${classical:+, }${u} (PQ now, classical earlier)" ;;
                    unknown)   unknown+="${unknown:+, }${u}" ;;
                esac
            done < <(pq_user_status "$@")
            win="$(pq_window_desc)"
            if [[ -n "$classical" ]]; then
                echo "WARN PQ level prefer: classical key agreement used by ${classical} (${win}) - their clients need OpenSSL >= 3.5, e.g. OpenVPN 2.7"
            else
                echo "PASS PQ level prefer: no classical key agreement (${win})"
            fi
            [[ -z "$unknown" ]] || echo "INFO No connection in the window, key agreement unknown: ${unknown}" ;;
    esac
}

pq_require_impact_text() { # pq_require_impact_text <user>... -> text for the confirmation
    local affected="" unknown="" u st g
    while read -r u st g; do
        case "$st" in
            classical) affected+="$(printf '  %-20s latest: %s' "$u" "$g")"$'\n' ;;
            mixed)     affected+="$(printf '  %-20s latest: %s, classical earlier (another device?)' "$u" "$g")"$'\n' ;;
            unknown)   unknown+="${unknown:+, }${u}" ;;
        esac
    done < <(pq_user_status "$@")
    printf "PQ level 'require' accepts only PQ key agreement (X25519MLKEM768).\n%s.\n\n" "$(pq_window_desc)"
    if [[ -n "$affected" ]]; then
        printf 'Users whose recent connections used classical key agreement:\n%s\n' "$affected"
        printf '%s\n' "They fail at their next connect or renegotiation (within about an
hour) until their client uses OpenSSL >= 3.5, e.g. the OpenVPN 2.7
community client."
    else
        printf '%s\n' "No user's recent connections used classical key agreement."
    fi
    [[ -z "$unknown" ]] || printf '\nNo connection in the window (key agreement unknown):\n  %s\n' "$unknown"
}

pq_window_desc() { # the journal window the statuses are based on
    _pq_journal | awk -v days="$PQ_WINDOW_DAYS" '
        $1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/ {
            d = substr($1, 1, 10); if (first == "") first = d; last = d
        }
        END {
            if (first == "") printf "OpenVPN journal: no entries in the last %s days", days
            else printf "OpenVPN journal %s to %s (at most the last %s days)", first, last, days
        }'
}
