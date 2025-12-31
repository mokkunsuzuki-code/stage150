# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Tuple


class QSPFrameType(IntEnum):
    HANDSHAKE = 1
    HANDSHAKE_ACK = 2
    DATA = 3
    REKEY = 4
    CLOSE = 5


@dataclass(frozen=True)
class QSPFrameHeader:
    frame_type: int
    flags: int
    session_id: bytes   # 16B
    seq: int
    epoch: int
    nonce_len: int
    payload_len: int
    sig_len: int


_HDR_FMT = ">II16sIIIII"  # type, flags, sid, seq, epoch, nonce_len, payload_len, sig_len
_HDR_LEN = struct.calcsize(_HDR_FMT)


def encode_frame(
    *,
    frame_type: QSPFrameType,
    flags: int,
    session_id: bytes,
    seq: int,
    epoch: int,
    nonce: bytes,
    payload: bytes,
    signature: bytes,
) -> bytes:
    if len(session_id) != 16:
        raise ValueError("session_id must be 16 bytes")
    nonce = nonce or b""
    payload = payload or b""
    signature = signature or b""

    hdr = struct.pack(
        _HDR_FMT,
        int(frame_type),
        int(flags),
        bytes(session_id),
        int(seq),
        int(epoch),
        int(len(nonce)),
        int(len(payload)),
        int(len(signature)),
    )
    return hdr + nonce + payload + signature


async def _read_exact(reader: asyncio.StreamReader, n: int) -> bytes:
    b = await reader.readexactly(n)
    return b


async def read_frame(reader: asyncio.StreamReader) -> Tuple[QSPFrameHeader, bytes, bytes, bytes]:
    raw = await _read_exact(reader, _HDR_LEN)
    ft, flags, sid, seq, epoch, nlen, plen, slen = struct.unpack(_HDR_FMT, raw)
    nonce = await _read_exact(reader, nlen) if nlen else b""
    payload = await _read_exact(reader, plen) if plen else b""
    sig = await _read_exact(reader, slen) if slen else b""
    hdr = QSPFrameHeader(
        frame_type=int(ft),
        flags=int(flags),
        session_id=bytes(sid),
        seq=int(seq),
        epoch=int(epoch),
        nonce_len=int(nlen),
        payload_len=int(plen),
        sig_len=int(slen),
    )
    return hdr, nonce, payload, sig
