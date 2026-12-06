# ML-DSA certificates

Status: needs-triage

The PKI supports ECDSA and RSA only. The OpenVPN wiki (PQCryptoOpenVPN) rates PQ signatures as less urgent than PQ key agreement. It shows only a self-signed ML-DSA-65 certificate used with `--peer-fingerprint`, not chain verification in a given OpenVPN version.

Before this can be planned, these need answering:
- Which OpenVPN versions verify ML-DSA certificate chains.
- Whether easy-rsa can issue them.
- Which clients (OpenVPN Connect, 2.7 GUI, mobile) accept them.

A key type change means a full PKI reinstall. Split out of the PQ level work (see `.scratch/pq-key-agreement/spec.md`).
