from __future__ import annotations
# MIT License © 2025 Motohiro Suzuki

"""
Stage143 fuzz: random malformed frame injection
"""

import argparse
import asyncio
import random
import time
from dataclasses import dataclass

from api.qsp_server_async import QSPServerAsync


@dataclass
class FuzzStats:
    sent: int = 0
    connects: int = 0
    conn_errors: int = 0
    send_errors: int = 0
    closed: int = 0


def rand_bytes(rng: random.Random, n: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n))


def make_payload(rng: random.Random) -> bytes:
    choice = rng.randint(0, 5)
    if choice == 0:
        return rand_bytes(rng, rng.randint(0, 64))
    if choice == 1:
        return rand_bytes(rng, rng.randint(64, 2048))
    if choice == 2:
        return b"\x00" * rng.randint(0, 4096)
    if choice == 3:
        return b"\xff" * rng.randint(0, 4096)
    if choice == 4:
        return rand_bytes(rng, 8) + rand_bytes(rng, rng.randint(4096, 8192))
    return rand_bytes(rng, rng.randint(16384, 32768))


async def one_client(host: str, port: int, rng: random.Random, stats: FuzzStats):
    try:
        stats.connects += 1
        reader, writer = await asyncio.open_connection(host, port)
    except Exception:
        stats.conn_errors += 1
        return

    try:
        for _ in range(rng.randint(1, 5)):
            writer.write(make_payload(rng))
            await writer.drain()
            stats.sent += 1
    except Exception:
        stats.send_errors += 1
    finally:
        writer.close()
        await writer.wait_closed()
        stats.closed += 1


async def main_async(seconds: int, seed: int, host: str, port: int):
    rng = random.Random(seed)
    stats = FuzzStats()

    server = QSPServerAsync(host=host, port=port)
    server_task = asyncio.create_task(server.start())
    await asyncio.sleep(0.2)

    end = time.time() + seconds
    tasks = []

    while time.time() < end:
        tasks.append(asyncio.create_task(one_client(host, port, rng, stats)))
        await asyncio.sleep(0)

    await asyncio.gather(*tasks, return_exceptions=True)
    server_task.cancel()

    print("=== Stage143 FUZZ Result ===")
    print(stats)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--seconds", type=int, default=10)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9033)
    args = p.parse_args()
    asyncio.run(main_async(args.seconds, args.seed, args.host, args.port))


if __name__ == "__main__":
    main()
