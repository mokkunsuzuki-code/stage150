# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging
import os

from diagnostics.logging_config import setup_logging
from api.qsp_client_async import QSPClientAsync

setup_logging()
logging.getLogger().setLevel(logging.INFO)


async def main() -> None:
    c = QSPClientAsync(host="127.0.0.1", port=9050)
    await c.connect()

    r1 = await c.send_text("Hello Stage150 msg#0")
    print("[CLIENT] reply:", r1)

    r2 = await c.send_text("Hello Stage150 msg#1")
    print("[CLIENT] reply:", r2)

    await c.close()


if __name__ == "__main__":
    # If you want deterministic E91 (client/server match), set same seed on both terminals:
    # export QSP_E91_SEED=123
    asyncio.run(main())
