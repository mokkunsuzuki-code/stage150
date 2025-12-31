# Stage150 – Fully Integrated QSP Handshake
MIT License © 2025 Motohiro Suzuki

## Overview
Stage150 is the first **complete, end-to-end QSP protocol stage**.

It combines:
- PQC authentication
- QKD-based entropy
- Classical PQC-KEM resilience
- Modern AEAD encryption

into a single, coherent handshake and session flow.

---

## Architecture

Authentication → PQC Signature (SPHINCS+)
Key Sources → QKD + PQC-KEM
Key Derivation → HKDF
Session Cipher → AES-GCM

yaml
コードをコピーする

---

## How to Run

### Start Server
```bash
python3 run_server150.py
Start Client
bash
コードをコピーする
python3 run_client150.py
Expected output:

HANDSHAKE OK

Encrypted DATA exchange

Clean session close

What This Demonstrates
A real post-quantum handshake

Hybrid key resilience (one source broken ≠ session broken)

Proper AEAD usage with protocol-bound AAD

Deterministic, debuggable protocol state

Why Stage150 Matters
This is the minimum viable quantum-safe protocol:

Small enough to reason about

Strong enough to matter

Clear enough to explain to enterprises

Stage150 is the foundation for:

Research-grade protocol (Stage155)

Benchmarking

Formal analysis

External review

License
MIT License © 2025 Motohiro Suzuki