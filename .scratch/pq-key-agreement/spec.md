# Spec: PQ level (post-quantum key agreement)

Status: ready-for-agent

## Why

Verified on 2026-12-06 against a live Debian 13 server (OpenVPN 2.6.14, OpenSSL 3.5.7):

- `ecdh-curve` is ignored by every OpenSSL 3.x build of OpenVPN. The server logs a warning on each start, and OpenSSL's default groups apply.
- OpenSSL 3.5+ defaults already prefer X25519MLKEM768. A client with OpenSSL 3.5+ gets PQ key agreement today: the OpenVPN 2.7.10 Windows client with OpenSSL 3.6.5 logged `key agreement: X25519MLKEM768`, and the server logged `peer temporary key: 768 bits X25519MLKEM768`. A client without it falls back to classical key agreement: OpenVPN Connect 3.9.0 with OpenSSL 3.4.5 logged `peer temporary key: 253 bits X25519`.
- Nothing in the tool chooses, enforces or reports this. The summary screen and docs/CRYPTO.md wrongly claim a prime256v1 ECDHE key exchange.

## Behaviour

**Setting.** `PQ_LEVEL` = `off` | `prefer` | `require` (see GLOSSARY.md: PQ level).

- It's chosen in the install wizard's crypto step as a separate choice that presets don't touch.
- `prefer` is preselected.
- The choice screen says it can be changed later under *Server configuration → Crypto settings → Runtime*.
- Changing it later rewrites `server.conf` and restarts OpenVPN. It never requires regenerating client profiles.

**server.conf.** `tls-groups` replaces `ecdh-curve`:

| PQ level | tls-groups |
|---|---|
| off | `X25519:secp384r1:secp256r1` |
| prefer | `X25519MLKEM768:X25519:secp384r1:secp256r1` |
| require | `X25519MLKEM768` |

- `require` implies `TLS_MIN=1.3`.
- Client profiles never carry `tls-groups`: enforcement is server-side only.
- `PKI_CURVE` remains the certificate key type only.

**Capability.**
- Detected from the installed OpenSSL: X25519MLKEM768 is listed by `openssl list -tls-groups`.
- When OpenSSL is not capable, `prefer` and `require` are blocked, with a message naming the OS and the OpenSSL version, and the level is `off`.
- If OpenSSL is not installed yet (wizard runs before packages), the choice is checked after package installation. When OpenSSL is not capable it falls back to `off`, with a notice.
- The level is never raised automatically after an upgrade. Instead, a main-menu hint and an audit WARN say PQ key agreement is available.

**Guards.**
- Lowering the TLS minimum to 1.2 while on `require` is blocked: "PQ level 'require' needs TLS 1.3. Lower the PQ level first."
- Switching to `require` lists the users whose recent connections used classical key agreement. It warns that they fail at their next connect or renegotiation (within about an hour), then asks for confirmation, default No.

**Visibility.**
- Per connection, key agreement comes from the server journal: `peer temporary key: … <group>` (2.6), or `key agreement: <group>` (2.7+). A group containing `MLKEM` counts as PQ.
- Service status shows each connected client's key agreement.
- The configuration audit WARNs when the level is `prefer` and classical connections occurred, naming the users.
- "Recent" means the last 30 days of journal, or less if the journal holds less, and the report states the covered window. Users without a connection in the window are listed as unknown and not counted as classical.

**Existing installs.** A config without `PQ_LEVEL` migrates once: to `prefer` if capable, otherwise to `off`. Either way, the result matches what the server already does.

**Docs.** CRYPTO.md and the summary screen describe key agreement correctly. "Diffie-Hellman" becomes "Key agreement".

## Out of scope

- tls-crypt-v2 per-client keys
- ML-DSA certificates
- dropping `persist-key` from the client template

Each of these is filed as a separate issue.
