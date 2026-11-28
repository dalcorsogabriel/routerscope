# benchmarks/

Performance targets checked in CI with tolerance (v0.1): import 1 GB of logs in < 5 min on a regular laptop; search p95 < 100 ms on that index.

## search_bench.py

Search latency on a synthetic index (not run in CI by default). It streams a deterministic corpus (several vendors, devices and a history of versions; documentation addresses and AS numbers only) into a SQLite file and then times a mix of queries through `routerscope.services.search`:

```
uv run python benchmarks/search_bench.py --size-mb 100 --db bench.db
uv run python benchmarks/search_bench.py --size-mb 100 --db bench.db --reuse   # query again, no regeneration
```

`--size-mb` is raw text; the database is about 15 times larger. Generation is the slow part (it goes through the normal import path), so any size works but large ones take a long time. The report lists p50/p95/p99 per query type and for the whole mix, and the exit status is non-zero when the mix p95 exceeds `--target-ms` (default 100). Numbers and the machine they were measured on are in `docs/search.md`.
