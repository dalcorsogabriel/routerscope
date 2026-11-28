"""Search latency benchmark on a synthetic index (not run in CI by default).

Generates a deterministic corpus of router configs and command outputs (several vendors,
devices and a history of versions per device) into a SQLite file, streaming one snapshot at
a time so any size fits, then measures a mix of queries through ``routerscope.services.search``.

    uv run python benchmarks/search_bench.py --size-mb 200 --db bench.db
    uv run python benchmarks/search_bench.py --size-mb 1024 --db bench-1g.db --reuse

Only documentation address ranges (RFC 5737, RFC 3849), documentation AS numbers (RFC 5398)
and the documentation MAC range (RFC 7042) are generated; there is no real device data.

``--size-mb`` is the amount of raw text generated (the database file is roughly 15x larger).
Latency is wall-clock per ``search()`` call (query parsing, SQL, highlighting) with a warm
page cache; ``--cold`` is not attempted. Numbers depend on the machine, so always report the
machine and the size with them.
"""

from __future__ import annotations

import argparse
import itertools
import json
import platform
import random
import sqlite3
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from routerscope.model import Source
from routerscope.services.search import search
from routerscope.storage import Store

VENDORS = (
    ("cisco_ios", "ios"),
    ("huawei_vrp", "vrp"),
    ("mikrotik_ros7", "ros"),
    ("juniper_junos", "junos"),
    ("cisco_xr", "ios"),
    ("nokia_sros", "junos"),
    ("ipinfusion_ocnos", "ios"),
)
WORDS = (
    "acme", "bravo", "cedar", "delta", "echo", "fjord", "gamma", "harbor", "iris", "jade",
    "kilo", "lima", "metro", "north", "oasis", "pearl", "quartz", "river", "sigma", "tango",
)  # fmt: skip
T0 = datetime(2026, 1, 1, tzinfo=UTC)
SRC = Source(kind="paste", uri="memory://bench", importer="bench")


@dataclass
class Samples:
    """Values that exist in the corpus, used to build realistic queries."""

    ips: list[str] = field(default_factory=list)
    prefixes: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)
    asns: list[int] = field(default_factory=list)
    communities: list[str] = field(default_factory=list)
    descriptions: list[str] = field(default_factory=list)
    devices: list[str] = field(default_factory=list)

    def keep(self, bucket: list[str] | list[int], value: str | int, rng: random.Random) -> None:
        if len(bucket) < 500:
            bucket.append(value)  # type: ignore[arg-type]
        elif rng.random() < 0.01:
            bucket[rng.randrange(500)] = value  # type: ignore[index]


def _mac(rng: random.Random) -> str:
    return f"0000.5e00.53{rng.randrange(256):02x}"


def _config(vendor_family: str, host: str, lines: int, rng: random.Random, s: Samples) -> str:
    """A config of about ``lines`` lines for one device (deterministic for the rng state)."""
    out: list[str] = []
    asn = rng.choice([64496 + rng.randrange(16), 65536 + rng.randrange(16)])
    n = 0
    while len(out) < lines:
        net = rng.choice(("192.0.2", "198.51.100", "203.0.113"))
        host_octet = rng.randrange(1, 254)
        addr = f"{net}.{host_octet}"
        peer = f"{net}.{rng.randrange(1, 254)}"
        v6 = f"2001:db8:{rng.randrange(0x10000):x}:{rng.randrange(0x10000):x}"
        desc = f"{rng.choice(WORDS)}-{rng.choice(WORDS)}-{rng.randrange(100000)}"
        mac = _mac(rng)
        remote = 64496 + rng.randrange(16)
        community = f"{asn if asn < 65536 else 64496}:{rng.randrange(1, 1000)}"
        s.keep(s.ips, addr, rng)
        s.keep(s.prefixes, f"{net}.0/24", rng)
        s.keep(s.ipv6, f"{v6}::/64", rng)
        s.keep(s.macs, mac, rng)
        s.keep(s.asns, remote, rng)
        s.keep(s.communities, community, rng)
        s.keep(s.descriptions, desc, rng)
        if vendor_family == "ios":
            out += [
                f"interface GigabitEthernet0/0/{n}",
                f" description {desc}",
                f" ip address {addr} 255.255.255.252",
                f" ipv6 address {v6}::1/64",
                f" mac-address {mac}",
                f" ip access-group ACL-{n % 50} in",
                "!",
                f"ip prefix-list PL-{n % 40} seq {5 * (n % 20 + 1)} permit {net}.0/24 le 28",
                f"ip community-list standard CL{n % 30} permit {community}",
                f"router bgp {asn}",
                f" neighbor {peer} remote-as {remote}",
                f" neighbor {peer} route-map RM-{n % 30}-IN in",
                f" neighbor {peer} send-community",
                "!",
            ]
        elif vendor_family == "vrp":
            out += [
                f"interface GigabitEthernet0/0/{n}",
                f" description {desc}",
                f" ip address {addr} 255.255.255.252",
                f" ipv6 address {v6}::1/64",
                f" mac-address {mac.replace('.', '-')}",
                "#",
                f"ip ip-prefix PL-{n % 40} index {10 * (n % 20 + 1)} permit {net}.0 24",
                "bgp " + str(asn),
                f" peer {peer} as-number {remote}",
                f" peer {peer} route-policy RP-{n % 30} import",
                f" peer {peer} advertise-community",
                "#",
            ]
        elif vendor_family == "ros":
            out += [
                "/interface ethernet",
                f"set [ find default-name=ether{n % 24 + 1} ] comment={desc}",
                "/ip address",
                f"add address={addr}/30 interface=ether{n % 24 + 1}",
                "/ip firewall address-list",
                f"add address={net}.0/24 list=AL-{n % 40}",
                "/routing bgp connection",
                f"add name=peer{n} remote.address={peer} remote.as={remote} local.as={asn}",
            ]
        else:  # junos-like
            out += [
                f"    ge-0/0/{n % 48} {{",
                f"        description {desc};",
                "        unit 0 {",
                f"            family inet {{ address {addr}/30; }}",
                f"            family inet6 {{ address {v6}::1/64; }}",
                "        }",
                "    }",
                f"policy-options prefix-list PL-{n % 40} {{ {net}.0/24; }}",
                f"policy-options community C{n % 30} members {community};",
                f"protocols bgp group G{n % 20} neighbor {peer} peer-as {remote};",
            ]
        n += 1
    return f"hostname {host}\n" + "\n".join(out[:lines]) + "\n"


def _bgp_summary(host: str, rng: random.Random, asn_samples: Samples) -> str:
    rows = [f"BGP router identifier 192.0.2.{rng.randrange(1, 254)}, local AS number 64500"]
    for _ in range(rng.randrange(20, 60)):
        remote = 64496 + rng.randrange(16)
        rows.append(
            f"198.51.100.{rng.randrange(1, 254)}  4 {remote}  {rng.randrange(9999)} "
            f"{rng.randrange(9999)} {rng.randrange(24):02d}:{rng.randrange(60):02d}:00 "
            f"{rng.randrange(500)}"
        )
        asn_samples.keep(asn_samples.asns, remote, rng)
    return f"{host}#show ip bgp summary\n" + "\n".join(rows) + "\n"


def generate(
    store: Store,
    size_bytes: int,
    devices: int,
    lines_per_config: int,
    seed: int,
    log: Callable[[str], None],
) -> tuple[Samples, int, int]:
    """Stream snapshots into ``store`` until ``size_bytes`` of text; returns samples and counts.

    Every round adds one new version of each device (history), so the number of versions per
    device follows from the size, the device count and the config length.
    """
    samples = Samples()
    rng = random.Random(seed)
    total = 0
    count = 0
    names = [f"{'PE' if i % 3 == 0 else 'R'}{i + 1}" for i in range(devices)]
    samples.devices = names[:50]
    last_report = time.perf_counter()
    for version in itertools.count():  # one new version of every device per round
        if total >= size_bytes:
            break
        for index, host in enumerate(names):
            if total >= size_bytes:
                break
            vendor, family = VENDORS[index % len(VENDORS)]
            base = random.Random(seed * 1_000_003 + index)  # same device base every version
            text = _config(family, host, lines_per_config, base, samples)
            if version:  # a few lines of this version differ from the previous one
                change = random.Random(seed + index * 7919 + version)
                rows = text.split("\n")
                for _ in range(max(2, lines_per_config // 50)):
                    rows[change.randrange(1, len(rows) - 1)] += f" ! rev {version}"
                text = "\n".join(rows)
            when = T0 + timedelta(days=version * 7, minutes=index)
            store.add_snapshot(
                text, source=SRC, kind="config", captured_at=when, hostname=host, vendor=vendor
            )
            total += len(text)
            count += 1
            if family == "ios" and rng.random() < 0.5:
                out = _bgp_summary(host, rng, samples)
                store.add_snapshot(
                    out,
                    source=SRC,
                    kind="command_output",
                    captured_at=when + timedelta(seconds=30),
                    hostname=host,
                    vendor=vendor,
                    command="show ip bgp summary",
                )
                total += len(out)
                count += 1
            if time.perf_counter() - last_report > 15:
                log(f"  generated {total / 1e6:,.0f} MB in {count:,} snapshots (version {version})")
                last_report = time.perf_counter()
    return samples, count, total


# ------------------------------------------------------------------------------------ queries


def build_queries(s: Samples, rng: random.Random) -> dict[str, Callable[[], str]]:
    """Query generators by name. Each call yields a fresh query using values from the corpus."""
    pick = rng.choice
    return {
        "rare text": lambda: pick(s.descriptions),
        "common word": lambda: "description",
        "phrase": lambda: '"permit 198.51.100"',
        "ip host": lambda: f"ip:{pick(s.ips)}",
        "ip /24": lambda: f"ip:{pick(s.prefixes)}",
        "ip bare": lambda: pick(s.ips),
        "ipv6 /64": lambda: f"ip:{pick(s.ipv6)}",
        "covers host": lambda: f"covers:{pick(s.ips)}",
        "mac": lambda: f"mac:{pick(s.macs)}",
        "asn": lambda: f"asn:{pick(s.asns)}",
        "community": lambda: f"community:{pick(s.communities)}",
        "iface": lambda: "iface:Gi0/0/1",
        "iface+device": lambda: f"iface:Gi0/0/1 device:{pick(s.devices)}",
        "text+device": lambda: f"neighbor device:{pick(s.devices)}",
        "text+vendor": lambda: f"{pick(s.descriptions)} vendor:vrp",
        "cmd": lambda: f"{pick(s.asns)} cmd:show",
        "history": lambda: f"{pick(s.descriptions)} history:yes",
        "ip+asn": lambda: f"ip:{pick(s.prefixes)} asn:{pick(s.asns)}",
        "ip+mac": lambda: f"ip:{pick(s.prefixes)} mac:{pick(s.macs)}",
        "ip+ip": lambda: f"ip:{pick(s.prefixes)} ip:{pick(s.ips)}",
        "ip+community": lambda: f"ip:{pick(s.prefixes)} community:{pick(s.communities)}",
        "covers+mac": lambda: f"covers:{pick(s.ips)} mac:{pick(s.macs)}",
        "mac+asn": lambda: f"mac:{pick(s.macs)} asn:{pick(s.asns)}",
        "empty ip+mac": lambda: f"ip:{pick(s.prefixes)} mac:aabb.ccdd.eeff",
        "missing asn": lambda: f"ip:{pick(s.prefixes)} asn:64999",
        "missing text": lambda: f"ip:{pick(s.prefixes)} zz-no-such-text-zz",
        "since": lambda: f"{pick(s.descriptions)} since:30d",
        "negation": lambda: f"{pick(s.descriptions)} -acme",
        "short term": lambda: "ge device:" + pick(s.devices),
    }


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return float("nan")
    k = min(len(ordered) - 1, max(0, round(pct / 100 * len(ordered) + 0.5) - 1))
    return ordered[k]


def run_queries(
    store: Store, queries: dict[str, Callable[[], str]], repeat: int, now: datetime
) -> dict[str, list[float]]:
    results: dict[str, list[float]] = {}
    for name, make in queries.items():
        for _ in range(3):  # warm-up, not measured
            search(store, make(), now=now)
        timings: list[float] = []
        for _ in range(repeat):
            query = make()
            started = time.perf_counter()
            search(store, query, now=now)
            timings.append((time.perf_counter() - started) * 1000)
        results[name] = timings
    return results


def report(results: dict[str, list[float]], target_ms: float) -> bool:
    print(f"{'query':16} {'n':>5} {'p50':>9} {'p95':>9} {'p99':>9} {'max':>9}   (ms)")
    everything: list[float] = []
    for name, timings in results.items():
        everything += timings
        p50, p95, p99 = (percentile(timings, p) for p in (50, 95, 99))
        flag = "  <-- over target" if p95 > target_ms else ""
        print(
            f"{name:16} {len(timings):5d} {p50:9.2f} {p95:9.2f} {p99:9.2f} "
            f"{max(timings):9.2f}{flag}"
        )
    p50, p95, p99 = (percentile(everything, p) for p in (50, 95, 99))
    print(
        f"{'ALL (mix)':16} {len(everything):5d} {p50:9.2f} {p95:9.2f} {p99:9.2f} "
        f"{max(everything):9.2f}"
    )
    ok = p95 < target_ms
    print(f"mix p95 {p95:.1f} ms vs target {target_ms:.0f} ms: {'OK' if ok else 'MISSED'}")
    return ok


def _stats(db: Path) -> Iterator[str]:
    with sqlite3.connect(db) as conn:
        for table in ("contents", "lines", "observations", "ip_addrs", "asns"):
            yield f"{table}={conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]:,}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--size-mb", type=float, default=100, help="raw text to generate (MB)")
    ap.add_argument("--db", type=Path, default=Path("search-bench.db"))
    ap.add_argument("--reuse", action="store_true", help="reuse an existing --db and its sidecar")
    ap.add_argument("--devices", type=int, default=300)
    ap.add_argument("--lines", type=int, default=600, help="lines per generated config")
    ap.add_argument("--repeat", type=int, default=100, help="measured runs per query type")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--target-ms", type=float, default=100.0)
    args = ap.parse_args(argv)

    def log(message: str) -> None:
        print(message, flush=True)

    sidecar = args.db.with_suffix(".samples.json")
    if args.reuse and args.db.exists() and sidecar.exists():
        samples = Samples(**json.loads(sidecar.read_text()))
        log(f"reusing {args.db}")
    else:
        for path in (args.db, sidecar, Path(f"{args.db}-wal"), Path(f"{args.db}-shm")):
            path.unlink(missing_ok=True)
        started = time.perf_counter()
        with Store.open(args.db, redactor=lambda text, vendor: text) as store:
            samples, count, total = generate(
                store,
                int(args.size_mb * 1e6),
                args.devices,
                args.lines,
                args.seed,
                log,
            )
        elapsed = time.perf_counter() - started
        sidecar.write_text(json.dumps(samples.__dict__))
        log(
            f"generated {total / 1e6:,.0f} MB text in {count:,} snapshots "
            f"in {elapsed:,.0f} s ({total / 1e6 / elapsed:.2f} MB/s)"
        )
    size = args.db.stat().st_size
    log(f"database file {size / 1e6:,.0f} MB; " + " ".join(_stats(args.db)))
    log(
        f"python {platform.python_version()}, sqlite {sqlite3.sqlite_version}, "
        f"{platform.platform()}"
    )
    with Store.open(args.db, redactor=lambda text, vendor: text) as store:
        store.search_lines(text=["warm"], limit=1)
        queries = build_queries(samples, random.Random(args.seed + 1))
        now = T0 + timedelta(days=60)
        results = run_queries(store, queries, args.repeat, now)
    return 0 if report(results, args.target_ms) else 1


if __name__ == "__main__":
    sys.exit(main())
