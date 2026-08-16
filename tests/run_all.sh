#!/usr/bin/env bash
# =============================================================================
# tests/run_all.sh - static checks + the full non-destructive unit-test suite.
#
# This is THE way to drive/verify openvpn-manager without root, without a
# Linux host, and without touching any real system state: every lib/*.sh
# function is sourced into an isolated sandbox ($(mktemp -d), OVM_* paths
# overridden) with stubbed system calls, exactly like real interactive use
# exercises them - install wizard, dependency validation, crypto presets,
# per-user auth policy, the generated PAM stack, and the exact regressions
# that broke production servers in v2.0.0/v2.0.1/v2.0.3.
#
# What this CANNOT cover (needs a real, disposable root Linux VM - see
# docs/TESTING.md sections 2-3): package installation, PKI generation,
# actual PAM authentication, systemd/firewall changes, real client connects.
#
# Usage: bash tests/run_all.sh
# =============================================================================
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

total_pass=0
total_fail=0
suite_fail=0

section() { printf '\n=== %s ===\n' "$1"; }

# -----------------------------------------------------------------------------
section "Static checks"
# -----------------------------------------------------------------------------

if bash -n openvpn-manager.sh lib/*.sh; then
    echo "PASS: bash -n (syntax) on every module"
else
    echo "FAIL: bash -n reported a syntax error"
    suite_fail=1
fi

if grep -rlI $'\r' openvpn-manager.sh lib/ tests/ >/dev/null 2>&1; then
    echo "FAIL: CRLF line endings found (would break on Linux):"
    grep -rlI $'\r' openvpn-manager.sh lib/ tests/
    suite_fail=1
else
    echo "PASS: no CRLF line endings"
fi

if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -x openvpn-manager.sh lib/*.sh; then
        echo "PASS: shellcheck clean"
    else
        echo "WARN: shellcheck reported findings (informational; SC1091 for sourced files is expected)"
    fi
else
    echo "SKIP: shellcheck not installed"
fi

# -----------------------------------------------------------------------------
section "Unit tests (sourced functions, stubbed system state, sandboxed paths)"
# -----------------------------------------------------------------------------

for f in tests/unit_*.sh; do
    [[ -e "$f" ]] || continue
    printf -- '--- %s ---\n' "$f"
    out="$(bash "$f" 2>&1)"
    rc=$?
    printf '%s\n' "$out"
    p=$(grep -c '^PASS' <<< "$out")
    n=$(grep -c '^FAIL' <<< "$out")
    total_pass=$(( total_pass + p ))
    total_fail=$(( total_fail + n ))
    if (( rc != 0 || n > 0 )); then
        echo "!!! $f exited $rc with $n failing assertion(s)"
        suite_fail=1
    fi
done

# -----------------------------------------------------------------------------
section "Summary"
# -----------------------------------------------------------------------------
printf 'Assertions: %d passed, %d failed\n' "$total_pass" "$total_fail"
if (( suite_fail == 0 && total_fail == 0 )); then
    echo "RESULT: ALL GREEN"
    exit 0
else
    echo "RESULT: FAILED"
    exit 1
fi
