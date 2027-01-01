"""Time to scan one large body, build its decoded copies and look for split values (README, Performance).

    python scripts/perf/scan_cost.py

In-process, no proxy: the median of 20 runs for each body kind, in milliseconds.
"""

from __future__ import annotations

import base64
import json
import random
import statistics
import tempfile
import time
from pathlib import Path

from egressguard.addon import _decoded_views
from egressguard.policy import Policy
from egressguard.proxy import build_scanner
from egressguard.split import SplitDetector, request_fields

SIZE = 500_000


def median_ms(fn: object, text: str, runs: int = 20) -> float:
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn(text)  # type: ignore[operator]
        times.append(time.perf_counter() - t0)
    return round(statistics.median(times) * 1000, 1)


def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="egscan-"))
    (work / ".env").write_text("SERVICE_TOKEN=fake-service-token-4242\n", encoding="utf-8")
    scanner = build_scanner(Policy.default(), work)
    split = SplitDetector(scanner.registered)
    rng = random.Random(1)
    bodies = {
        "one repeated byte": "x" * SIZE,
        "prose with % and +": ("lorem ipsum dolor sit amet, 50% off + more " * 12_000)[:SIZE],
        "JSON": ('{"id": 1234, "name": "item", "tags": ["a", "b"], "path": "/srv/data/x"}, ' * 7_000)[:SIZE],
        "form, percent-encoded": ("k=v%20x&" * 63_000)[:SIZE],
        "base64 of binary (image)": base64.b64encode(rng.randbytes(SIZE * 3 // 4)).decode(),
        "base64 of text": base64.b64encode((b"plain readable text " * 20_000)[: SIZE * 3 // 4]).decode(),
    }
    rows = []
    for name, text in bodies.items():
        rows.append(
            {
                "body": name,
                "kb": len(text) // 1000,
                "scan_ms": median_ms(lambda t: scanner.scan(t, "body"), text),
                "decoded_copies_ms": median_ms(_decoded_views, text),
                "split_values_ms": median_ms(lambda t: split.check(request_fields("/", [], t)), text),
            }
        )
    print(json.dumps(rows, indent=1))


if __name__ == "__main__":
    main()
