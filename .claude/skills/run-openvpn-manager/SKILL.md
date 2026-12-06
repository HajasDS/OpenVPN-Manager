---
name: run-openvpn-manager
description: Build, test, and verify openvpn-manager (the interactive OpenVPN install/management TUI). Use when asked to run its tests, check that a change didn't break it, validate the auth/crypto/dependency logic, or verify syntax before committing. NOT for actually installing a VPN server here — that requires a real root Linux host with systemd.
---

openvpn-manager is a root-only, interactive bash TUI (whiptail/dialog) that
installs and manages a real OpenVPN server: it runs `apt-get`/`dnf`/`pacman`,
generates a PKI, writes PAM/systemd/firewall configuration, and creates real
Linux system accounts. It cannot be launched end-to-end in a disposable dev
container — see "Why there is no live-launch driver" below, with the actual
failed launch attempt to prove it. What CAN be driven here, safely and
repeatedly, is every function in `lib/*.sh` in isolation: **that harness is
the driver**, it is `tests/run_all.sh`, and it is the same harness used to
verify every real change made to this project (v1.1.0 through v2.0.3, three
of them production hotfixes found by exactly this kind of testing).

All paths below are relative to the repository root (same directory as
`openvpn-manager.sh`).

## Prerequisites

Bash ≥ 4. Nothing else — the suite stubs every OS-level call
(`find_pam_module`, `cert_exists`, `useradd`, …) and never runs a package
manager, `systemctl`, or anything requiring root. Verified on this exact
machine (Windows 11, Git Bash / MSYS2, no Linux, no root, no systemd):

```bash
bash --version   # any bash 4+ works; MSYS2's ships 5.x
```

`shellcheck` is optional (the suite skips it with a note if absent, and
treats its findings as informational, not fatal).

## Build

No build step — it's plain bash, run directly from the checkout.

## Run (agent path) — this is the driver

```bash
bash tests/run_all.sh
```

This is the primary, and normally *only*, thing to run after touching this
project. It does four things in order and prints a `PASS`/`FAIL` line per
assertion plus a final `RESULT: ALL GREEN` / `RESULT: FAILED`:

1. `bash -n` syntax check on every module.
2. A CRLF check (CRLF in a file destined for a Linux server is a real,
   recurring failure mode for this project).
3. `shellcheck -x` if installed (informational).
4. The unit suite: every file matching `tests/unit_*.sh`, each one sourcing
   the real `lib/*.sh` files into an isolated `$(mktemp -d)` sandbox (every
   `OVM_*`/`OVPN_*` path is overridden via the `: "${VAR:=default}"` pattern
   in `lib/common.sh`, built specifically so tests never touch the real
   `/etc`), with OS-facing functions stubbed. It exercises real production
   logic: input validators, config persistence and its key whitelist,
   `config_sanitize`/`crypto_sanitize` corruption recovery, crypto presets
   and derived TLS values, the per-user auth policy store, the three
   enforcement-rule worked examples from the feature spec, the generated
   `auth-policy.sh` decision matrix (run as an actual `sh` subprocess, not
   just its source text), the gated PAM stack, the invisible-dialog hang
   regression, and three explicit regression guards for real incidents this
   project shipped (see Gotchas).

Last verified 2026-12-06 (block-outside-dns removal): **162 assertions, 0 failures,
`RESULT: ALL GREEN`**.

Ran standalone (useful while iterating on one module):

```bash
bash tests/unit_auth.sh      # per-user auth policy, PAM stack, prompt-map regressions
bash tests/unit_checks.sh    # dependency-validation gatekeeper (lib/checks.sh)
bash tests/unit_crypto.sh    # crypto presets, sanitize, derived TLS values
bash tests/unit_common.sh    # validators, config persistence/whitelist
bash tests/unit_hang_regression.sh   # invisible-dialog / EOF-cancel safety
bash tests/unit_pq.sh        # PQ level: server.conf tls-groups, journal key-agreement parsing, audit/status
bash tests/unit_profile.sh   # client template / .ovpn generation (no block-outside-dns, no stale template)
```

Each prints its own `PASS`/`FAIL` lines and exits non-zero on any failure —
no aggregator needed for single-file iteration.

## Direct invocation — exercising one function without the whole suite

Every module is a plain sourceable bash file with no side effects at source
time. To poke a single function interactively:

```bash
export OVM_ETC_DIR=/tmp/ovmtest OVM_CONFIG_FILE=/tmp/ovmtest/config.conf \
       OVM_LOG_FILE=/tmp/ovmtest/log OVM_BACKUP_DIR=/tmp/ovmtest/backups
mkdir -p /tmp/ovmtest
source lib/common.sh
source lib/crypto.sh
crypto_set_defaults
crypto_short_desc     # -> "ECDSA prime256v1 | AES-256-GCM:... | TLS>=1.2 | tls-crypt | SHA256 | PQ "
                      #    (PQ level is empty until crypto_sanitize has run; stub `openssl` to fix capability)
```

This `OVM_*`-override-then-source pattern (see `tests/unit_*.sh` for the
full set of variables to pre-set) is how most PRs against this project
should be verified — the vast majority of changes are to `lib/*.sh` logic,
not to the interactive flow around it.

## Run (human path)

The actual interactive tool, on its real target (a Linux host with
systemd, as root):

```bash
sudo ./openvpn-manager.sh
```

Opens a whiptail/dialog TUI: install wizard, user management, auth policy,
crypto settings, firewall, etc. Useless to try headlessly or without root —
see below.

## Test

`tests/run_all.sh` *is* the test suite (there is no separate test runner).
Also referenced from `docs/TESTING.md` section 1 ("static checks, every
commit"); section 3 of that file is the manual acceptance plan for a real
VM, which this skill's harness deliberately does not attempt to replace.

## Why there is no live-launch driver

Actually attempted in this session, in this container:

```bash
$ chmod +x openvpn-manager.sh && bash ./openvpn-manager.sh </dev/null
/…/lib/common.sh: line 89: /var/log/openvpn-manager.log: No such file or directory
ERROR: This tool must be run as root (try: sudo ./openvpn-manager.sh)

$ echo $EUID; uname -a; [ -r /etc/os-release ] && echo yes || echo no; \
  command -v systemctl || echo "no systemctl"; command -v useradd || echo "no useradd"
197609
MINGW64_NT-10.0-26200 … Msys
no
no systemctl
no useradd
```

This fails at the very first line of `main()` (`require_root`), and even a
faked EUID wouldn't get further: `detect_os` hard-requires `/etc/os-release`
(`lib/os.sh`), and the tool's actual purpose — `useradd`, `chpasswd`,
`groupadd`, `systemctl`, `iptables`/`firewalld`/`ufw`, writing
`/etc/pam.d/openvpn` — has no equivalent on this platform to fall back to.
This is not a soft "unsupported OS" README claim; it's an absent kernel
subsystem (systemd, real Linux users/groups, PAM). Even on a real Linux CI
container, the install wizard changes real system state (installs
packages, creates users, opens firewall ports) that a throwaway sandbox
should not be smoke-testing blindly. That live-driving path is intentionally
left to `docs/TESTING.md` section 2–3 (disposable VM snapshots, Ubuntu
22.04/24.04, Debian 12, Rocky/Alma 9) — not to this skill.

## Gotchas

- **`tests/unit_*.sh` files are individually runnable but assume the repo
  root as CWD** for their `source lib/...` calls (each resolves it via
  `ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"`, so running them
  from any directory is fine — just don't `cd` into `tests/` and use a
  bare relative path). `run_all.sh` handles this for you either way.
- **File-permission assertions (`stat -c '%a'`) are skipped, not failed, on
  MSYS2/Git Bash** (this container's actual shell) because Windows doesn't
  implement POSIX mode bits — `chmod 600` silently becomes `644`+something
  on this filesystem. The suite detects `uname -s` starting with `MINGW`/
  `MSYS` and prints `SKIP:` instead of a false failure. On real Linux these
  assertions run for real and must PASS.
- **`auth-policy.sh` is tested by actually executing it as a subprocess**
  (`sh $OVM_POLICY_SCRIPT`), not by grepping its source — this is
  deliberate: it's the fail-closed layer that decides every connection, and
  source-text checks would have missed the exact class of bug that shipped
  in v2.0.0/v2.0.1 (the map was syntactically fine; its *runtime behavior*
  against OpenVPN's actual PAM prompt-matching semantics was wrong).
- **The prompt-map regression test hard-codes the exact broken strings**
  from two shipped bugs (`tests/unit_auth.sh` §6) rather than asserting a
  general property alone — do this again for any future incident: encode
  the exact failure signature as a regression case, not just a fix.

## Troubleshooting

- **`require_root` fails immediately when trying to launch the real tool
  here**: expected — see "Why there is no live-launch driver" above. This
  is not a bug to fix; don't try to fake `EUID=0` and push further, the
  next hard-stop (`/etc/os-release`) is just as absolute.
- **A `tests/unit_*.sh` file reports `cannot source lib/....sh`**: it's
  being run from the wrong CWD with a hand-typed `source` line instead of
  `bash tests/unit_X.sh` — always invoke the files with `bash`, not `.`/
  `source`, from an arbitrary directory.
