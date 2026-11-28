# Search

> Status: implemented in `routerscope.services.search` (query language, service, context lines). The CLI and UI that sit on top come later.

One search box for everything routers showed and everything configured. A query is free text plus typed filters; **every condition must hold on the same line**, and results are lines with the snapshot they came from, newest first.

```python
from routerscope.services.search import search, context

result = search(store, "neighbor ip:192.0.2.0/24 device:PE* since:7d")
for hit in result.hits:
    print(hit.hostname, hit.captured_at, hit.line_no, hit.text, hit.spans)
if result.has_more:
    page2 = search(store, result.query, offset=result.next_offset)
lines = context(store, result.hits[0], before=3, after=3)
```

## Syntax

| Term | Meaning |
|---|---|
| `word` | the line contains `word` (case-insensitive substring; all words must occur) |
| `"two words"` | the line contains the phrase; inside quotes `\"` is a quote and `\\` a backslash |
| `-word`, `-"a phrase"` | the line must **not** contain it (a lone `-` is plain text). Only words and phrases can be negated: `-vendor:ios`, `-device:R1`, `-kind:config` and the like are a `QueryError`; write `-"vendor:ios"` to exclude that text |
| `ip:192.0.2.0/24` | lines naming an address or prefix **inside** it (equal included); host, CIDR, IPv6 and `ip mask` (quoted) are accepted |
| `covers:192.0.2.9` | lines naming a prefix that **contains** it (`192.0.2.0/24`, `0.0.0.0/0`, ...) |
| `overlaps:192.0.2.0/24` | either of the above |
| `mac:aabb.cc00.1122` | a MAC address in any notation (`aa:bb:..`, `aa-bb-..`, Cisco dotted, Huawei) |
| `asn:64500` | an AS number in a BGP context: `remote-as`, `router bgp`, `AS64500`, an `AS path:` list, or a peer row of a parsed BGP summary table (`asn:AS64500`; asdot `1.10` is converted) |
| `community:64500:100` | a BGP community: standard `N:M`, large `N:M:K`, or a well-known name (`no-export`) |
| `iface:Gi0/0/1` | an interface, short or long form (`GigabitEthernet0/0/1`, `ge-0/0/1`, `ether1`), normalized per vendor |
| `device:PE1` | snapshots of that hostname (case-insensitive); `*` and `?` make it a glob (`PE*`, `R?`) |
| `vendor:vrp` | snapshots of that vendor (aliases below) |
| `cmd:"show ip bgp"` | command-output snapshots whose command **starts with** this text (case-insensitive) |
| `kind:config` | `config`, `output` (command output) or `session` |
| `since:7d`, `until:2026-01-31` | by capture time, UTC, inclusive; see below (`since` later than `until` is an error) |
| `history:yes` | search every stored snapshot, not only the latest (default `no`) |

Keys are case-insensitive; `interface:`, `host:` and `command:` are accepted for `iface:`, `device:` and `cmd:`. A filter value with spaces is quoted: `cmd:"show ip bgp"`.

**Anything else stays text.** Only the keys above are filters, so `http://example.test`, `vrf:BLUE` and `description:foo` are searched as words. A bare IP address, prefix or MAC (`2001:db8::1`, `192.0.2.0/24`, `aabb.cc00.1122`) is searched as one, with the same typed matching as `ip:` and `mac:`; put it in quotes to search it as text. A negated address (`-192.0.2.1`) is text, so it also excludes `192.0.2.10`.

IPv4-mapped IPv6 addresses (`::ffff:192.0.2.1`) are IPv6 and never match an IPv4 search.

A query needs at least one positive condition (a word, `ip:`, `mac:`, `asn:`, `community:` or `iface:`); `device:PE1` alone is a syntax error because it does not say what to look for. Errors are `QueryError` with `message` and the character `position` of the offending token; the parser raises nothing else for any input (it is fuzzed with Hypothesis). A query is limited to 4096 characters and 40 terms and filters.

### Vendor aliases

`vendor:` takes a vendor id or a short spelling; any other valid id (`^[a-z][a-z0-9_]*$`, third-party plugins) is passed through.

| Alias | Vendor id |
|---|---|
| `ios`, `iosxe`, `ios-xe`, `cisco` | `cisco_ios` |
| `xr`, `iosxr`, `ios-xr` | `cisco_xr` |
| `vrp`, `huawei` | `huawei_vrp` |
| `junos`, `juniper` | `juniper_junos` |
| `sros`, `sr-os`, `nokia` | `nokia_sros` |
| `routeros`, `ros`, `ros7`, `mikrotik` | `mikrotik_ros7` |
| `ocnos`, `ipinfusion` | `ipinfusion_ocnos` |

### Times

`since:` and `until:` take a relative time (`30m`, `24h`, `7d`, `2w`, counted back from now) or an absolute one (`2026-01-31`, `2026-01-31T10:00`, `2026-01-31T10:00:00+02:00`, `...Z`). Times without an offset are UTC. A date alone as `until:` includes that whole day.

## Defaults and why

* **Latest snapshot only.** The default searches the newest snapshot of each *(device, kind, command)*, i.e. what is configured and what was last shown *now*. Searching every historical copy returns the same line once per stored version, which buries the answer. `history:yes` (or `history=True` on a `Query`) searches all of them; hits are still newest first, so the current state comes first.
* **`until:` is time travel.** With `until:` the "latest" snapshot is the newest one at or before that instant (the state as of then). `since:` then keeps only those captured after the bound, so `since:7d` means "latest snapshots taken in the last 7 days". Use `history:yes` to look at every snapshot inside a window.
* **One line, all conditions.** `neighbor ip:192.0.2.0/24 asn:64501` finds the line `neighbor 192.0.2.2 remote-as 64501`, not a config that merely mentions both somewhere.
* **Identical content shows only its newest observation.** Content is stored once. If two devices (or two points in time) have byte-identical text, a hit names only the newest observation of it, so the other device does **not** appear in the results for that line. This matters for `show` outputs and short configs that happen to be equal; it is a known limitation of the storage model.
* **Terms shorter than 3 characters are not indexed.** `ge` alone is a scan over line text; add another condition (`device:`, a longer word) to keep it fast. Text matching is case-insensitive with the same per-character folding as the FTS5 trigram index for every term and exclusion, whatever the length (`é` matches `É`, `ß` does not match `ss`); IP, MAC, ASN, community and interface conditions use the typed index, which is conservative (an ASN is only recognised after a BGP keyword such as `remote-as`, a community only on a line that mentions `community`; plain words cover the rest).

## Results

`search(store, query, *, limit=50, offset=0, now=None)` returns a `SearchResult` (`hits`, `has_more`, `next_offset`, the parsed `query`). `limit` is 1..1000 and `offset` 0..10000 (a deeper page is a `ValueError`; narrow the query instead); arguments of the wrong type raise `TypeError`. There is no total count: computing it would cost as much as the whole search; use `has_more`/`next_offset` to page.

Each `SearchHit` has `snapshot_id`, `hostname`, `vendor`, `kind`, `command`, `captured_at`, `line_no` (1-based), `text` and `spans`: sorted, non-overlapping `Span(start, end, kind)` ranges of `text` to highlight (`kind` is `text`, `ip`, `mac`, `asn`, `community` or `interface`). Offsets are Python code-point indexes (slice the `text` string; convert for UTF-8 byte or UTF-16 consumers). Lines over 2000 characters get no spans. Interface spans are the names the indexer extracted, so every `iface:` hit is highlighted. Hits are newest snapshot first, then line number, with no duplicates. `context(store, hit, before=3, after=3)` returns the surrounding `ContextLine(line_no, text, is_hit)` rows.

**Time limit.** `search(..., timeout=5.0)` interrupts a query that runs longer (SQLite progress handler) and raises `SearchTimeoutError` (a `QueryError`; `None` disables the limit), so no query can hold the store lock indefinitely.

Free text is always handed to SQLite FTS5 as quoted literals and typed values as bound parameters, so no query text can change the SQL.

## How it runs

`Store.search_lines` applies all conditions to one line. A query whose most selective index has at most 2000 rows is read from that index and sorted. A broader one walks the qualifying snapshots newest first, looks for matching lines a few snapshots at a time and stops when the page is full, so a common word costs a few snapshots rather than every match. Both give the same answer (the tests run every case through both). Per-line probes of other conditions go through the `(content_id, line_no)` indexes, which tests check with `EXPLAIN QUERY PLAN`. Containing prefixes (`covers:`) are found with one exact lookup per possible prefix length instead of a range scan.

## Performance

Target for v0.1: p95 < 100 ms on the "1 GB benchmark index". `benchmarks/search_bench.py` generates a synthetic corpus (see `benchmarks/README.md`) and times 29 query types (single filters, combinations such as `ip:` + `mac:`, and empty or missing intersections), 100 runs each, through `search()` with a warm page cache.

**Measured so far (not at 1 GB):** 100 MB of raw text (5,853 snapshots, about 2.95 million lines, 1.27 million address rows; 1.5 GB database file), Windows 11, 12-core Intel laptop CPU, Python 3.12, SQLite 3.53.1.

| | p50 | p95 | p99 | max |
|---|---|---|---|---|
| whole mix (2,900 queries) | 7.7 ms | 37 ms | 61 ms | 88 ms |
| slowest types by p95: `ip:` host / bare address | 38 ms | 69 ms | 84 ms | 84 ms |
| `ip:` prefix + `ip:` host | 24 ms | 66 ms | 88 ms | 88 ms |
| `ip:` + `asn:` | 24 ms | 48 ms | 59 ms | 59 ms |

Every type has p95 below 70 ms in this run. Earlier runs of the same corpus on a busier machine varied by about 30% (mix p95 72-106 ms before the combined-condition and prefix-range fixes), so treat the numbers as indicative. The corpus is 10x smaller than the target size and draws every address from only 759 addresses (so address queries touch most snapshots); the 1 GB run (a 15 GB database, hours to generate through the normal import path) has not been done. Treat these numbers as a first measurement at 100 MB, not as a pass at 1 GB.
