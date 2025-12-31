# MIT License © 2025 Motohiro Suzuki
"""
Stage143 Benchmark: Handshake Latency (connect -> handshake verified)

What this measures (fact-based):
- Time from starting a client connection to completing the protocol handshake
- Includes SPHINCS+ signing/verification cost when backend=real
- Produces reproducible JSON output with min/max/mean/p50/p95

How it works:
- Starts QSPServerAsync in-process (asyncio task)
- Runs N sequential client handshakes (stable measurement)
- Optional warmup runs (default 3) excluded from stats

Usage examples:
  # STUB (fast) baseline
  python3 -m bench.bench_handshake --backend stub --n 50

  # REAL (SPHINCS+) - requires env vars (see README)
  python3 -m bench.bench_handshake --backend real --n 20
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Dict, Any

# Stage143 imports
from api.qsp_server_async import QSPServerAsync
from api.qsp_client_async import QSPClientAsync


@dataclass
class BenchResult:
    backend: str
    host: str
    port: int
    n: int
    warmup: int
    durations_ms: List[float]
    started_at_unix: float
    python: str
    platform: str
    env: Dict[str, Optional[str]]

    def summary(self) -> Dict[str, Any]:
        d = self.durations_ms
        if not d:
            return {
                "count": 0,
                "min_ms": None,
                "max_ms": None,
                "mean_ms": None,
                "p50_ms": None,
                "p95_ms": None,
                "stdev_ms": None,
            }

        d_sorted = sorted(d)
        mean = statistics.mean(d_sorted)
        stdev = statistics.pstdev(d_sorted) if len(d_sorted) >= 2 else 0.0

        def percentile(p: float) -> float:
            # nearest-rank style for simplicity and stability
            if not d_sorted:
                return float("nan")
            k = int(round((p / 100.0) * (len(d_sorted) - 1)))
            k = max(0, min(k, len(d_sorted) - 1))
            return d_sorted[k]

        return {
            "count": len(d_sorted),
            "min_ms": d_sorted[0],
            "max_ms": d_sorted[-1],
            "mean_ms": mean,
            "p50_ms": percentile(50.0),
            "p95_ms": percentile(95.0),
            "stdev_ms": stdev,
        }


def _env_snapshot() -> Dict[str, Optional[str]]:
    # Keep this minimal and relevant to avoid leaking unrelated env.
    keys = [
        "QSP_SIGNATURE_BACKEND",
        "QSP_SPHINCS_DYLIB",
        "QSP_PQCLEAN_SCHEME",
        "QSP_PQCLEAN_IMPL",
    ]
    return {k: os.getenv(k) for k in keys}


async def _wait_server_ready(host: str, port: int, timeout_s: float = 2.0) -> None:
    """
    Wait until server is listening.
    We do a lightweight TCP connect attempt.
    """
    deadline = time.time() + timeout_s
    last_err: Optional[Exception] = None
    while time.time() < deadline:
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return
        except Exception as e:
            last_err = e
            await asyncio.sleep(0.05)
    raise RuntimeError(f"Server did not become ready within {timeout_s}s. Last error: {last_err!r}")


async def _one_handshake(host: str, port: int) -> float:
    """
    Run a single client connect+handshake and return duration in milliseconds.
    """
    client = QSPClientAsync(host=host, port=port)

    t0 = time.perf_counter()
    await client.connect()
    await client.close()
    t1 = time.perf_counter()

    return (t1 - t0) * 1000.0


async def run_benchmark(
    backend: str,
    host: str,
    port: int,
    n: int,
    warmup: int,
    out_json: Path,
) -> BenchResult:
    # Backend selection is done via env var that your Stage143 engine uses.
    os.environ["QSP_SIGNATURE_BACKEND"] = backend

    server = QSPServerAsync(host=host, port=port)

    server_task = asyncio.create_task(server.start())
    try:
        await _wait_server_ready(host, port, timeout_s=3.0)

        # Warmup (excluded)
        for _ in range(max(0, warmup)):
            await _one_handshake(host, port)

        durations: List[float] = []
        for _ in range(n):
            dt_ms = await _one_handshake(host, port)
            durations.append(dt_ms)

        import platform
        import sys

        result = BenchResult(
            backend=backend,
            host=host,
            port=port,
            n=n,
            warmup=warmup,
            durations_ms=durations,
            started_at_unix=time.time(),
            python=sys.version.replace("\n", " "),
            platform=f"{platform.system()} {platform.release()} ({platform.machine()})",
            env=_env_snapshot(),
        )

        payload = {
            "meta": {
                "stage": "143",
                "benchmark": "handshake_latency",
                "backend": result.backend,
                "host": result.host,
                "port": result.port,
                "n": result.n,
                "warmup": result.warmup,
                "started_at_unix": result.started_at_unix,
                "python": result.python,
                "platform": result.platform,
                "env": result.env,
            },
            "summary": result.summary(),
            "durations_ms": result.durations_ms,
        }

        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        return result
    finally:
        # Stop server task (server.start() may be a long-running coroutine)
        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass
        except Exception:
            # If server throws while cancelling, we ignore to keep benchmark stable.
            pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage143 handshake latency benchmark")
    parser.add_argument("--backend", choices=["stub", "real"], default="stub", help="signature backend")
    parser.add_argument("--host", default="127.0.0.1", help="server host")
    parser.add_argument("--port", type=int, default=9033, help="server port")
    parser.add_argument("--n", type=int, default=50, help="number of measured handshakes")
    parser.add_argument("--warmup", type=int, default=3, help="warmup runs (excluded)")
    parser.add_argument(
        "--out",
        default="bench/bench_results_handshake.json",
        help="output JSON path",
    )
    args = parser.parse_args()

    out_json = Path(args.out)

    result = asyncio.run(
        run_benchmark(
            backend=args.backend,
            host=args.host,
            port=args.port,
            n=args.n,
            warmup=args.warmup,
            out_json=out_json,
        )
    )

    s = result.summary()
    print("\n=== Stage143 Handshake Latency Benchmark ===")
    print(f"backend : {result.backend}")
    print(f"host    : {result.host}:{result.port}")
    print(f"n       : {result.n} (warmup {result.warmup} excluded)")
    print(f"min_ms  : {s['min_ms']:.3f}")
    print(f"p50_ms  : {s['p50_ms']:.3f}")
    print(f"p95_ms  : {s['p95_ms']:.3f}")
    print(f"mean_ms : {s['mean_ms']:.3f}")
    print(f"max_ms  : {s['max_ms']:.3f}")
    print(f"stdev_ms: {s['stdev_ms']:.3f}")
    print(f"json    : {out_json.resolve()}")
    print("===========================================\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
