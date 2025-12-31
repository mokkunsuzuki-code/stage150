# Stage150 Specification
MIT License © 2025 Motohiro Suzuki

## Title
Stage150: Fully Integrated QSP Handshake (PQC + QKD + AES-GCM)

## Purpose
Stage150 completes the **minimal fully-functional QSP handshake**, integrating:
- Post-Quantum Authentication
- Hybrid Key Derivation
- Authenticated Encryption
- Deterministic session lifecycle

This stage marks the point where QSP becomes a **true cryptographic protocol**, not a demo.

---

## Scope

### Included
- PQC signature-based authentication (SPHINCS+)
- Hybrid key derivation (QKD + PQC-KEM)
- HKDF-based session key derivation
- AES-GCM authenticated encryption
- Session ID / sequence / epoch binding
- Secure close semantics

### Excluded
- Transport-level reliability (planned later)
- Production key material handling
- Hardware QKD integration

---

## Protocol Flow

### 1. Handshake (Client → Server)
- Client generates PQC signature keypair
- Sends:
  - Supported signature algorithms
  - Client public key
- Signs handshake payload

### 2. Handshake ACK (Server → Client)
- Server verifies signature
- Returns:
  - Server public key
  - Selected algorithm
- Signs ACK payload

### 3. Hybrid Key Derivation
K_session = HKDF(
QKD_key || PQC_KEM_key,
salt = session_id || epoch
)

yaml
コードをコピーする

### 4. Secure Session
- AES-GCM with:
  - AAD = session_id || seq || epoch
  - Nonce = per-message random
- Every DATA frame is:
  - Encrypted
  - Authenticated
  - Signed

### 5. Rekey / Close
- Rekey triggered by sequence threshold
- CLOSE frame terminates session deterministically

---

## Security Properties

- Post-quantum authentication
- Quantum-safe key resilience
- AEAD integrity and confidentiality
- Replay protection (seq + epoch)
- Fail-fast on any verification error

---

## Status
Stage150 is **cryptographically complete (research-grade)**.