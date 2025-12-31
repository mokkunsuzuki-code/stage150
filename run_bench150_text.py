# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging

from diagnostics.logging_config import setup_logging
from diagnostics.bench_runner import run_bench
from api.qsp_client_async import QSPClientAsync

setup_logging()
logging.getLogger().setLevel(logging.INFO)


async def main(rounds: int = 200) -> None:
    c = QSPClientAsync(host="127.0.0.1", port=9050)
    await c.connect()

    async def send_one(i: int):
        await c.send_text(f"[Stage150 BENCH] round={i}")

    total, rps = await run_bench(send_one, rounds=rounds)
    print(f"[ST150][BENCH] rounds={rounds} total_sec={total:.4f} rps={rps:.2f}")

    await c.close()


if __name__ == "__main__":
    asyncio.run(main())
