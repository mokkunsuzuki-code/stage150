# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging

from diagnostics.logging_config import setup_logging
from api.qsp_server_async import QSPServerAsync

setup_logging()
logging.getLogger().setLevel(logging.INFO)


async def main() -> None:
    server = QSPServerAsync(host="127.0.0.1", port=9050)
    await server.start()


if __name__ == "__main__":
    asyncio.run(main())
