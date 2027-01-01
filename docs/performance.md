# Performance

How the numbers in the README were measured, and the full results. All traffic is local: the proxy and fake TLS
servers run on one machine, every value is fake, and nothing leaves the machine.

**Machine:** Intel Core i5-14600K (20 threads), 32 GB, Windows 11 with Python 3.14.3; Linux runs on the same
machine under WSL 2 (Ubuntu 24.04, Python 3.12.3). egressguard 0.4.4. Every request opens a new CONNECT tunnel
and a new TLS session on both sides, which is the most expensive case for the proxy.

## Mixed traffic

`python scripts/perf/load_test.py --requests 6000 --clients 100`

The mix, in equal shares: clean requests, an AWS key in the body (must be blocked), an email in a header (must be
redacted), a `.env` token in the URL (must be blocked), 500 KB uploads, and 500 KB uploads with a key at the end
(must be blocked). Every outcome is checked, and every request that reaches the fake server is searched for the
values.

| | Windows | Linux |
|---|---|---|
| Throughput | **63.9 requests/s** | **79.1 requests/s** |
| Latency p50 / p95 / max, 100 clients at once | 1.56 / 1.91 / 2.21 s | 1.26 / 1.77 / 2.07 s |
| Wrong outcomes | **0** of 6,000 | **0** of 6,000 |
| Secrets that reached the server | **0** | **0** |
| Emails redacted, with the notice header | 1,000 of 1,000 | 1,000 of 1,000 |
| Requests forwarded / expected | 2,991 / 2,991 | 2,991 / 2,991 |
| Proxy memory idle / after | 78 / 336 MB | 72 / 201 MB |

Latency is measured with 100 clients queueing on one proxy process; it is not the time a single request takes.

## Large uploads and memory

`python scripts/perf/memory_test.py --rounds 15 --per-round 1500 --size-kb 500 --clients 100`

Rounds of 1,500 uploads of 500 KB from 100 clients; the proxy's own memory is read after each round from inside
the proxy (`scripts/perf/probe_proxy.py`). Private memory is the memory committed to the proxy alone.

| | Windows | Linux |
|---|---|---|
| Uploads | 22,500 (11 GB) | 7,500 (3.75 GB) |
| Throughput | **23 to 27 requests/s** (about 12 MB/s of bodies) | **36 requests/s** (about 18 MB/s) |
| Private memory after each round | **119 to 305 MB**, rising and falling, no growth over time | **189 to 323 MB** |
| Errors | 0 | 0 |

Windows, private memory after each of the 15 rounds (MB): 151, 165, 189, 212, 235, 251, 271, 291, 305, 119, 151,
170, 186, 177, 175.

## Scan cost

`python scripts/perf/scan_cost.py` (in-process, median of 20 runs, Windows)

| 500 KB body | Scan | Building decoded copies |
|---|---|---|
| One repeated byte | 26.9 ms | 1.2 ms (none needed) |
| Prose with `%` and `+` | 30.6 ms | 10.0 ms |
| JSON | 33.4 ms | 3.3 ms |
| Form, percent-encoded | 29.8 ms | 11.2 ms |
| Base64 of binary data (an image) | 29.7 ms | 2.3 ms (binary, not scanned) |
| Base64 of text | 27.3 ms | 1.1 ms |

Looking for split values (new in 0.4.5) adds, for the same bodies in the same order: 2.1, 11.2, 27.5, 40.6, 2.0, 2.0 ms. It
grows with the number of fields: the form has 63,000 and the JSON 28,000 string values.

When a body has a decoded copy that differs from it (percent-encoding, escapes, base64 of text), that copy is
scanned as well, which costs about one more scan.

## Inputs built to be slow

`tests/test_bypass.py`: long domains with no valid ending, long local parts, repeated key prefixes, 400 KB tokens,
a 1 MB body against 1,000 registered values, base64 full of `+`, long base64 runs and layered `%25`. Each is
scanned in under 2 s and decoded in under 0.5 s; the tests fail otherwise.

## Before and after 0.4.4 (Windows, same machine and request mix)

| | 0.4.3 | 0.4.4 |
|---|---|---|
| Mixed traffic, 6,000 requests from 100 clients | 36.7 requests/s, p95 3.4 s | 63.9 requests/s, p95 1.9 s |
| 500 KB uploads from 100 clients | 16 requests/s | 23 to 27 requests/s |
| Memory after bursts of 500 KB uploads | settled near 2.1 GB | 119 to 305 MB |

Why: 0.4.3 scanned every text body twice, and left finished requests for Python's cycle collector, which counts
objects rather than bytes, so large bodies piled up (Linux, with Python 3.12, settled near 410 MB). 0.4.4 scans a
text body once and runs a full collection after every 64 MB of bodies (`src/egressguard/memory.py`).

0.4.5 adds the split-value check. The same mix with 3,000 requests from 100 clients ran at 62.5 requests/s (p95
2.0 s) on Windows, with 0 leaks and 0 unexpected outcomes. The large bodies in that mix are single long values;
bodies with many fields cost more, as listed under "Scan cost".

## Limits of these numbers

- One machine, local traffic: real networks add their own latency, and the proxy's share of it is the scan time
  above plus two TLS handshakes.
- The proxy is one Python process; throughput is bounded by TLS handshakes and scanning, not by threads.
- Not measured: HTTP/2 multiplexing, keep-alive connections (cheaper than the new connection per request used
  here), WebSocket traffic, macOS.
