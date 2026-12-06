# Per-client tls-crypt-v2 keys

Status: needs-triage

Today one shared `tls-crypt.key` is embedded in every `.ovpn`. Anyone holding any profile holds the pre-shared key that wraps every control channel.

The OpenVPN wiki (PQCryptoOpenVPN) calls tls-crypt "poor man's post-quantum" protection, but only against attackers who never learn the key. Per-client `tls-crypt-v2` keys would limit a leaked profile to that one client and would allow per-client revocation.

This would change every client profile and the key lifecycle: generation on user add, removal on revoke, and migration of existing users. Split out of the PQ level work (see `.scratch/pq-key-agreement/spec.md`).
