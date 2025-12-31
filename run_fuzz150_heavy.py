# MIT License © 2025 Motohiro Suzuki
"""
Stage146: Heavy Fuzz Runner (server crash-resistance)

目的:
- Stage146 server に対して「壊れたフレーム」「不正長」「巨大payload」「ランダムバイト」
  を大量に送っても、サーバーが落ちない/ハングしないことを確認する。

使い方:
1) Terminal A: python3 run_server146.py
2) Terminal B: python3 run_fuzz146_heavy.py

期待される結果:
- fuzz 側は多数の接続失敗/切断/例外が出てもOK（それが狙い）
- ただし Server プロセスがクラッシュしないことが重要
"""

from __future__ import annotations

import asyncio
import logging
import os
import random
import time
from dataclasses import dataclass
from typing import Optional

from diagnostics.logging_config import setup_logging

# 可能なら encode_frame を使って「それっぽいフレーム」も作る
# （ランダムバイトだけでなく、ヘッダは正しそうで長さが壊れてる等を投げる）
try:
    from transport.message_frame import (
        QSPFrameHeader,
        QSPFrameType,
        encode_frame,
    )
except Exception:
    QSPFrameHeader = None  # type: ignore
    QSPFrameType = None  # type: ignore
    encode_frame = None  # type: ignore

LOGGER = logging.getLogger(__name__)


@dataclass
class FuzzStats:
    total: int = 0
    ok: int = 0
    conn_fail: int = 0
    write_fail: int = 0
    timeout: int = 0
    other_err: int = 0


def _rng_seed() -> int:
    env = os.environ.get("QSP_FUZZ_SEED", "").strip()
    if env:
        try:
            return int(env)
        except Exception:
            pass
    # default: time-based seed
    return int(time.time() * 1000) & 0xFFFFFFFF


def _rand_bytes(rng: random.Random, n: int) -> bytes:
    return rng.randbytes(n) if hasattr(rng, "randbytes") else bytes(rng.getrandbits(8) for _ in range(n))


def _maybe_build_corrupt_frame(rng: random.Random) -> Optional[bytes]:
    """
    encode_frame が使える場合:
      - ヘッダ形式は合ってそうだが payload_len / sig_len を壊す
      - ftype を変える
      - payload / sig を巨大にする
    """
    if encode_frame is None or QSPFrameHeader is None or QSPFrameType is None:
        return None

    # payload/sig を作る（サイズは攻撃的に）
    payload_len = rng.randint(0, 64 * 1024)  # 0..64KB
    sig_len = rng.randint(0, 4096)          # 0..4KB

    payload = _rand_bytes(rng, payload_len)
    sig = _rand_bytes(rng, sig_len)

    # たまに「ヘッダの len を実体と不一致」にして壊す
    if rng.random() < 0.30:
        bogus_payload_len = rng.randint(0, 128 * 1024)  # 実体より大きい/小さい可能性
    else:
        bogus_payload_len = len(payload)

    if rng.random() < 0.30:
        bogus_sig_len = rng.randint(0, 8192)
    else:
        bogus_sig_len = len(sig)

    # ftype を色々混ぜる（HANDSHAKE 以外も投げる）
    ftype_choices = [
        getattr(QSPFrameType, "HANDSHAKE", 1),
        getattr(QSPFrameType, "DATA", 2),
        getattr(QSPFrameType, "HANDSHAKE_ACK", 3),
        getattr(QSPFrameType, "ERROR", 255),
    ]
    ftype = rng.choice(ftype_choices)

    hdr = QSPFrameHeader(
        ftype=ftype,
        flags=rng.randint(0, 0xFFFF),
        stream_id=rng.randint(0, 0xFFFF),
        seq=rng.randint(0, 0xFFFFFFFF),
        epoch=rng.randint(0, 0xFFFFFFFF),
        payload_len=int(bogus_payload_len),
        sig_len=int(bogus_sig_len),
    )

    try:
        return encode_frame(hdr, payload, sig)
    except Exception:
        # encode_frame 自体が弾く場合は None
        return None


async def _one_case(
    host: str,
    port: int,
    rng: random.Random,
    stats: FuzzStats,
    case_id: int,
    io_timeout: float,
) -> None:
    stats.total += 1

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=io_timeout,
        )
    except Exception:
        stats.conn_fail += 1
        return

    try:
        # 送るパターンを選ぶ
        mode = rng.random()

        if mode < 0.40:
            # (A) 純ランダムバイト（最も雑で強い）
            n = rng.randint(1, 32 * 1024)
            blob = _rand_bytes(rng, n)

        elif mode < 0.70:
            # (B) それっぽいフレーム（len不一致など含む）
            blob = _maybe_build_corrupt_frame(rng)
            if blob is None:
                n = rng.randint(1, 32 * 1024)
                blob = _rand_bytes(rng, n)

        elif mode < 0.90:
            # (C) 断片送信（partial write）: 分割して送る
            blob = _maybe_build_corrupt_frame(rng)
            if blob is None:
                blob = _rand_bytes(rng, rng.randint(1, 64 * 1024))

            # 1〜10分割で送る
            parts = rng.randint(2, 10)
            step = max(1, len(blob) // parts)
            for i in range(0, len(blob), step):
                chunk = blob[i : i + step]
                writer.write(chunk)
                await asyncio.wait_for(writer.drain(), timeout=io_timeout)
                # たまに小休止
                if rng.random() < 0.15:
                    await asyncio.sleep(rng.random() * 0.01)

            stats.ok += 1
            return

        else:
            # (D) ほぼ空/小さすぎ等の境界
            blob = b"\x00" * rng.randint(0, 8)

        writer.write(blob)
        await asyncio.wait_for(writer.drain(), timeout=io_timeout)

        # 返答は基本期待しない（クラッシュ耐性が目的）
        # ただしハング検出として、ごく短く読みを試す
        try:
            await asyncio.wait_for(reader.read(64), timeout=0.02)
        except Exception:
            pass

        stats.ok += 1

    except asyncio.TimeoutError:
        stats.timeout += 1
    except Exception:
        stats.write_fail += 1
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main() -> None:
    setup_logging()
    logging.getLogger().setLevel(logging.INFO)

    host = os.environ.get("QSP_FUZZ_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("QSP_FUZZ_PORT", "9046").strip() or "9046")

    # heavy parameters
    cases = int(os.environ.get("QSP_FUZZ_CASES", "5000").strip() or "5000")
    concurrency = int(os.environ.get("QSP_FUZZ_CONCURRENCY", "50").strip() or "50")
    io_timeout = float(os.environ.get("QSP_FUZZ_TIMEOUT", "0.8").strip() or "0.8")

    seed = _rng_seed()
    rng = random.Random(seed)

    LOGGER.info("ST146.FUZZ(heavy): host=%s port=%d cases=%d conc=%d seed=%d timeout=%.2fs",
                host, port, cases, concurrency, seed, io_timeout)

    stats = FuzzStats()
    t0 = time.perf_counter()

    sem = asyncio.Semaphore(concurrency)

    async def worker(i: int) -> None:
        async with sem:
            await _one_case(host, port, rng, stats, i, io_timeout)

    # 大量タスク（heavy）
    tasks = [asyncio.create_task(worker(i)) for i in range(1, cases + 1)]
    await asyncio.gather(*tasks)

    dt = time.perf_counter() - t0

    LOGGER.info(
        "ST146.FUZZ(heavy): done total=%d ok=%d conn_fail=%d write_fail=%d timeout=%d other=%d time=%.3fs (%.1f cases/s)",
        stats.total,
        stats.ok,
        stats.conn_fail,
        stats.write_fail,
        stats.timeout,
        stats.other_err,
        dt,
        (stats.total / dt) if dt > 0 else 0.0,
    )

    LOGGER.info("ST146.FUZZ(heavy): NOTE: fuzz側の失敗は想定内。重要なのは server が落ちないこと。")


if __name__ == "__main__":
    asyncio.run(main())
