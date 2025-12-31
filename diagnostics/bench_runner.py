# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import time
from typing import Awaitable, Callable, Tuple


async def run_bench(fn: Callable[[int], Awaitable[None]], rounds: int = 200) -> Tuple[float, float]:
    t0 = time.perf_counter()
    for i in range(rounds):
        await fn(i)
    t1 = time.perf_counter()
    total = t1 - t0
    rps = (rounds / total) if total > 0 else 0.0
    return total, rps
