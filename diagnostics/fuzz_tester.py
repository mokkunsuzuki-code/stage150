# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import os
import struct
import random

async def send_random_garbage(host: str, port: int, rounds: int = 60) -> None:
    modes = ["random_bytes", "short_header", "bad_magic", "bad_len"]

    for r in range(1, rounds + 1):
        mode = random.choice(modes)
        reader, writer = await asyncio.open_connection(host, port)
        try:
            if mode == "random_bytes":
                writer.write(os.urandom(random.randint(1, 128)))

            elif mode == "short_header":
                writer.write(os.urandom(random.randint(1, 7)))  # shorter than header

            elif mode == "bad_magic":
                # wrong magic but header size ok
                hdr = struct.pack("!4sBBH16sIIII", b"BAD!", 1, 1, 0, os.urandom(16), 1, 1, 0, 0)
                writer.write(hdr)

            elif mode == "bad_len":
                # claims huge payload
                hdr = struct.pack("!4sBBH16sIIII", b"QSP1", 1, 1, 0, os.urandom(16), 1, 1, 0x7FFFFFFF, 0)
                writer.write(hdr)

            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

        print(f"[ST140][FUZZ][INFO] ROUND {r} mode={mode}")
