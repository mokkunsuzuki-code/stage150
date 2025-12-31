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

LOG = logging.getLogger("QSP150.SERVER")


class QSPServerAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9050) -> None:
        self.host = host
        self.port = port

        self._server: Optional[asyncio.AbstractServer] = None
        self._deriver = HybridKeyDeriver(qkd=qkd_source_from_env(), kem=kem_source_from_env())
        self._info = b"QSP150-SESSIONKEY"

        # demo: sphincs only
        self._sig_alg = "sphincs"
        self._sig_engine = SigEngine(self._sig_alg)
        self._server_pub = self._sig_engine.public_key()

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        addr = self._server.sockets[0].getsockname() if self._server.sockets else (self.host, self.port)
        LOG.info("Listening on %s", addr)
        async with self._server:
            await self._server.serve_forever()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        LOG.info("Session opened: %s", peer)

        km: Optional[KeyManager] = None
        cipher: Optional[SessionCipher] = None
        client_pub: Optional[bytes] = None

        try:
            # -------------------------
            # 1) HANDSHAKE (client -> server)
            # -------------------------
            hdr, nonce, payload, sig = await read_frame(reader)
            if hdr.frame_type != int(QSPFrameType.HANDSHAKE):
                await self._send_close(writer, b"EXPECTED_HANDSHAKE")
                return

            # IMPORTANT:
            # KeyManager は create() を使う（あなたの KeyManager は seq= を受け取らない）
            km = KeyManager.create()

            # session_id はクライアントが所有（ヘッダの session_id を採用）
            # ※ KeyManager が dataclass でも通常は書き換え可能。もし frozen なら後で別案に切り替える。
            try:
                km.session_id = hdr.session_id  # type: ignore[attr-defined]
            except Exception:
                # 書き換え不能なら、ここで CLOSE（次の手で constructor 仕様に合わせる必要あり）
                await self._send_close(writer, b"KEYMANAGER_SESSION_ID_IMMUTABLE")
                return

            # epoch はこのステージでは 1 開始（クライアントも 1 のはず）
            try:
                km.epoch = 1  # type: ignore[attr-defined]
            except Exception:
                pass

            # parse hello JSON
            try:
                req = json.loads(payload.decode("utf-8"))
                client_algs = list(req.get("sig_algs", []))
                client_pub_hex = str(req.get("client_pub_hex", "")).strip()
                if not client_pub_hex:
                    await self._send_close(writer, b"BAD_HANDSHAKE_NO_CLIENT_PUB")
                    return
                client_pub = bytes.fromhex(client_pub_hex)
            except Exception:
                await self._send_close(writer, b"BAD_HANDSHAKE_JSON")
                return

            # demo: only sphincs
            if "sphincs" not in [str(x).lower() for x in client_algs]:
                await self._send_close(writer, b"UNSUPPORTED_SIG_ALG")
                return

            # verify client handshake signature
            if not self._sig_engine.verify(sig=sig, msg=km.handshake_tbs(payload), peer_pk=client_pub):
                await self._send_close(writer, b"BAD_HANDSHAKE_SIG")
                return

            # derive session key (epoch=1)
            salt = km.salt_for_epoch()
            rep = self._deriver.derive_session_key(
                out_len=32,
                salt=salt,
                info=self._info,
                qkd_len=32,
                kem_len=32,
            )
            cipher = SessionCipher(key=rep.session_key)

            LOG.info("HANDSHAKE OK alg=%s peer=%s", self._sig_alg, peer)

            # -------------------------
            # 2) HANDSHAKE_ACK (server -> client)
            # -------------------------
            ack_obj = {
                "ok": True,
                "sig_alg": self._sig_alg,
                "server_pub_hex": self._server_pub.hex(),
            }
            ack_payload = json.dumps(ack_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ack_sig = self._sig_engine.sign(km.handshake_tbs(ack_payload))

            # クライアント側は handshake_tbs(payload) で検証しているので、
            # ACK のヘッダ seq/epoch は “ズレないように” するだけでOK（ミラーする）
            ack_blob = encode_frame(
                frame_type=QSPFrameType.HANDSHAKE_ACK,
                flags=0,
                session_id=km.session_id,
                seq=hdr.seq,
                epoch=km.epoch,
                nonce=b"",
                payload=ack_payload,
                signature=ack_sig,
            )
            writer.write(ack_blob)
            await writer.drain()

            # -------------------------
            # 3) DATA loop
            # -------------------------
            while True:
                hdr, in_nonce, in_payload, in_sig = await read_frame(reader)

                if hdr.frame_type == int(QSPFrameType.CLOSE):
                    LOG.info("Peer closed: %s", peer)
                    return

                if hdr.frame_type == int(QSPFrameType.REKEY):
                    await self._send_close(writer, b"REKEY_NOT_IMPLEMENTED")
                    return

                if hdr.frame_type != int(QSPFrameType.DATA):
                    await self._send_close(writer, b"UNEXPECTED_FRAME")
                    return

                assert km is not None and cipher is not None and client_pub is not None

                # ✅ 重要：受信ヘッダの seq/epoch を “真実” として使う
                verify_tbs = km.data_tbs(seq=hdr.seq, epoch=hdr.epoch, nonce=in_nonce, ciphertext=in_payload)
                if not self._sig_engine.verify(sig=in_sig, msg=verify_tbs, peer_pk=client_pub):
                    await self._send_close(writer, b"BAD_DATA_SIG")
                    return

                aad = km.aad_bytes(seq=hdr.seq, epoch=hdr.epoch)
                try:
                    pt = cipher.decrypt(nonce=in_nonce, ciphertext=in_payload, aad=aad)
                except Exception:
                    await self._send_close(writer, b"AESGCM_DECRYPT_FAIL")
                    return

                # echo reply
                reply_text = pt.decode("utf-8", errors="replace")
                reply_plain = f"echo:{reply_text}".encode("utf-8")

                # ✅ 重要：返信も hdr.seq/hdr.epoch をミラーして AAD を一致させる
                out_seq = hdr.seq
                out_epoch = hdr.epoch

                out_nonce = SessionCipher.random_nonce()  # 12 bytes guaranteed by your implementation
                out_aad = km.aad_bytes(seq=out_seq, epoch=out_epoch)
                out_ct = cipher.encrypt(nonce=out_nonce, plaintext=reply_plain, aad=out_aad)
                out_sig = self._sig_engine.sign(
                    km.data_tbs(seq=out_seq, epoch=out_epoch, nonce=out_nonce, ciphertext=out_ct)
                )

                out_blob = encode_frame(
                    frame_type=QSPFrameType.DATA,
                    flags=0,
                    session_id=km.session_id,
                    seq=out_seq,
                    epoch=out_epoch,
                    nonce=out_nonce,
                    payload=out_ct,
                    signature=out_sig,
                )
                writer.write(out_blob)
                await writer.drain()

        except asyncio.IncompleteReadError:
            LOG.info("Peer disconnected: %s", peer)
            return
        except Exception as e:
            LOG.exception("Server crashed: %r", e)
            try:
                await self._send_close(writer, b"SERVER_ERROR")
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            LOG.info("Session closed: %s", peer)

    async def _send_close(self, writer: asyncio.StreamWriter, reason: bytes) -> None:
        try:
            sid = b"\x00" * 16
            blob = encode_frame(
                frame_type=QSPFrameType.CLOSE,
                flags=0,
                session_id=sid,
                seq=0,
                epoch=0,
                nonce=b"",
                payload=bytes(reason),
                signature=b"",
            )
            writer.write(blob)
            await writer.drain()
        except Exception:
            pass
