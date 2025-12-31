# MIT License © 2025 Motohiro Suzuki
"""
Stage149 Demo:
- Pull key material from QKD (E91) KeySource
- Pull key material from PQC-KEM KeySource (stub)
- Derive session key via HKDF(QKD || KEM)

Run:
  python3 run_hybrid149.py
"""

from __future__ import annotations

from qsp_core.key_source import create_key_source
from qsp_core.key_derivation import HybridKeyDeriver


def main() -> None:
    qkd = create_key_source("e91")
    kem = create_key_source("pqc-kem")

    deriver = HybridKeyDeriver(qkd=qkd, kem=kem)
    rep = deriver.derive_session_key(out_len=32, qkd_len=32, kem_len=32)

    print("=== Stage149: Hybrid Key Derivation (QKD + PQC-KEM) ===")
    print(f"session_key (32B) : {rep.session_key.hex()}")
    print(f"salt (16B)        : {rep.salt.hex()}")
    print(f"info              : {rep.info.decode('utf-8', errors='replace')}")
    print("--- QKD meta ---")
    for k, v in rep.qkd_meta.items():
        print(f"  {k}: {v}")
    print("--- KEM meta ---")
    for k, v in rep.kem_meta.items():
        print(f"  {k}: {v}")

    print("\nOK: K_session = HKDF(QKD_key || PQC_KEM_key) established.")


if __name__ == "__main__":
    main()
