# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import json
import logging
from typing import Optional

from qsp_core.sig_engine import SigEngine
from qsp_core.key_manager import KeyManager
from qsp_core.key_source import qkd_source_from_env, kem_source_from_env
from qsp_core.key_derivation import HybridKeyDeriver
from qsp_core.session_cipher import SessionCipher

from transport.message_frame import QSPFrameType, encode_frame, read_frame

LOG = logging.getLogger("QSP150.CLIENT")


class QSPClientAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9050) -> None:
        self.host = host
        self.port = port

        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None

        self.km: Optional[KeyManager] = None
        self.sig_engine: Optional[SigEngine] = None
        self.peer_pub: Optional[bytes] = None
        self.cipher: Optional[SessionCipher] = None

        self._deriver = HybridKeyDeriver(qkd=qkd_source_from_env(), kem=kem_source_from_env())
        self._info = b"QSP150-SESSIONKEY"

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        LOG.info("Connected %s:%s", self.host, self.port)

        # client chooses sig alg (demo: sphincs only)
        self.sig_engine = SigEngine("sphincs")
        client_pub = self.sig_engine.public_key()

        # Create session context (client owns session_id)
        self.km = KeyManager.create()

        hello = {
            "sig_algs": ["sphincs"],
            "client_pub_hex": client_pub.hex(),
        }
        payload = json.dumps(hello, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        sig = self.sig_engine.sign(self.km.handshake_tbs(payload))

        seq = self.km.next_seq()
        blob = encode_frame(
            frame_type=QSPFrameType.HANDSHAKE,
            flags=0,
            session_id=self.km.session_id,
            seq=seq,
            epoch=self.km.epoch,
            nonce=b"",
            payload=payload,
            signature=sig,
        )
        self.writer.write(blob)
        await self.writer.drain()

        # receive HANDSHAKE_ACK
        hdr, nonce, payload, sig = await read_frame(self.reader)
        if hdr.frame_type != int(QSPFrameType.HANDSHAKE_ACK):
            raise RuntimeError("unexpected frame (expected HANDSHAKE_ACK)")

        ack = json.loads(payload.decode("utf-8"))
        if not ack.get("ok", False):
            raise RuntimeError("handshake rejected")

        server_pub_hex = str(ack.get("server_pub_hex", "")).strip()
        if not server_pub_hex:
            raise RuntimeError("missing server_pub_hex")
        self.peer_pub = bytes.fromhex(server_pub_hex)

        # verify server handshake-ack signature
        if not self.sig_engine.verify(sig=sig, msg=self.km.handshake_tbs(payload), peer_pk=self.peer_pub):
            raise RuntimeError("BAD_HANDSHAKE_ACK_SIG")

        # derive session key (epoch=1)
        salt = self.km.salt_for_epoch()
        rep = self._deriver.derive_session_key(out_len=32, salt=salt, info=self._info, qkd_len=32, kem_len=32)
        self.cipher = SessionCipher(key=rep.session_key)

        LOG.info("HANDSHAKE OK. sig_alg=%s epoch=%s", ack.get("sig_alg"), self.km.epoch)

    async def send_text(self, text: str) -> str:
        if self.reader is None or self.writer is None or self.km is None or self.sig_engine is None or self.peer_pub is None or self.cipher is None:
            raise RuntimeError("client not ready")

        pt = text.encode("utf-8")

        # IMPORTANT: derive AAD from the SAME (seq, epoch) written into header.
        seq = self.km.next_seq()
        nonce = SessionCipher.random_nonce()
        aad = self.km.aad_bytes(seq=seq, epoch=self.km.epoch)
        ct = self.cipher.encrypt(nonce=nonce, plaintext=pt, aad=aad)

        sig = self.sig_engine.sign(self.km.data_tbs(seq=seq, epoch=self.km.epoch, nonce=nonce, ciphertext=ct))

        blob = encode_frame(
            frame_type=QSPFrameType.DATA,
            flags=0,
            session_id=self.km.session_id,
            seq=seq,
            epoch=self.km.epoch,
            nonce=nonce,
            payload=ct,
            signature=sig,
        )
        self.writer.write(blob)
        await self.writer.drain()

        # receive reply (DATA or REKEY or CLOSE)
        hdr, r_nonce, r_payload, r_sig = await read_frame(self.reader)

        if hdr.frame_type == int(QSPFrameType.CLOSE):
            reason = r_payload.decode("utf-8", errors="replace")
            raise RuntimeError(f"server closed session: {reason}")

        if hdr.frame_type == int(QSPFrameType.REKEY):
            # server initiated rekey: bump to announced epoch, derive new key, then wait next frame
            obj = json.loads(r_payload.decode("utf-8"))
            new_epoch = int(obj.get("epoch", self.km.epoch + 1))
            # accept server epoch
            self.km.epoch = new_epoch

            # verify REKEY signature (server signs rekey_tbs)
            if not self.sig_engine.verify(sig=r_sig, msg=self.km.rekey_tbs(r_payload), peer_pk=self.peer_pub):
                raise RuntimeError("BAD_REKEY_SIG")

            salt = self.km.salt_for_epoch()
            rep = self._deriver.derive_session_key(out_len=32, salt=salt, info=self._info, qkd_len=32, kem_len=32)
            self.cipher = SessionCipher(key=rep.session_key)

            # then read the actual DATA reply
            hdr, r_nonce, r_payload, r_sig = await read_frame(self.reader)

        if hdr.frame_type != int(QSPFrameType.DATA):
            raise RuntimeError("unexpected frame (expected DATA)")

        # verify signature using header values
        verify_tbs = self.km.data_tbs(seq=hdr.seq, epoch=hdr.epoch, nonce=r_nonce, ciphertext=r_payload)
        if not self.sig_engine.verify(sig=r_sig, msg=verify_tbs, peer_pk=self.peer_pub):
            raise RuntimeError("BAD_DATA_SIG")

        # decrypt with AAD derived from hdr values
        aad = self.km.aad_bytes(seq=hdr.seq, epoch=hdr.epoch)
        try:
            rpt = self.cipher.decrypt(nonce=r_nonce, ciphertext=r_payload, aad=aad)
        except Exception:
            raise RuntimeError("AESGCM_DECRYPT_FAIL")

        return rpt.decode("utf-8", errors="replace")

    async def close(self, reason: bytes = b"client_close") -> None:
        if self.writer is None or self.km is None:
            return
        try:
            seq = self.km.next_seq()
            blob = encode_frame(
                frame_type=QSPFrameType.CLOSE,
                flags=0,
                session_id=self.km.session_id,
                seq=seq,
                epoch=self.km.epoch,
                nonce=b"",
                payload=bytes(reason),
                signature=b"",
            )
            self.writer.write(blob)
            await self.writer.drain()
        except Exception:
            pass
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass
