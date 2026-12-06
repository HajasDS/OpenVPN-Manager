# OpenVPN Manager

An interactive tool that installs, configures and maintains one OpenVPN server and the authentication of its users.

## Language

### Cryptography

**Key agreement**:
How the client and the server derive the shared session secret during the TLS handshake on the control channel.
_Avoid_: Key exchange, DH, Diffie-Hellman, ECDH curve

**PQ key agreement**:
Key agreement that combines a classical exchange with ML-KEM (X25519MLKEM768), so a recorded session stays confidential against a future quantum attacker.
_Avoid_: PQ encryption, quantum-safe VPN, post-quantum cipher

**PQ level**:
The server's stance on PQ key agreement: *off* (classical only), *prefer* (PQ first, classical accepted) or *require* (PQ only).
_Avoid_: PQ mode, quantum setting
