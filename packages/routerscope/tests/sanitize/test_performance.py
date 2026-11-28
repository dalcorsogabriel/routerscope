"""Sanitizing and scanning must stay roughly linear: a realistic 1 MB configuration takes seconds.

The bound is deliberately generous (about 4x the measured time on a laptop) so the test only
fails on a real regression such as a quadratic loop, not on a slow CI runner.
"""

from __future__ import annotations

import random
import time

from routerscope.sanitize import Sanitizer, scan

BOUND_SECONDS = 15.0


def _config(blocks: int) -> str:
    """Many distinct public addresses and ASNs, passwords, communities and descriptions."""
    rng = random.Random(1)
    out: list[str] = []
    for i in range(blocks):
        a, b, c, d = (
            rng.randint(1, 223),
            rng.randint(0, 255),
            rng.randint(0, 255),
            rng.randint(1, 254),
        )
        asn = rng.randint(1000, 60000)
        out += [
            f"interface GigabitEthernet0/{i % 48}.{i}",
            f" description CUSTOMER-{i} link to site {i}",
            f" ip address {a}.{b}.{c}.{d} 255.255.255.252",
            f" neighbor {a}.{b}.{c}.{d} remote-as {asn}",
            f" neighbor {a}.{b}.{c}.{d} password 7 0822455D0A16{i}",
            f"*> {a}.{b}.0.0/16  10.0.0.1  0 0 {asn} {rng.randint(1, 60000)} i",
            f" mac aabb.cc{i % 256:02x}.{i % 65536:04x}",
            f"snmp-server community pub{i} RO",
            "!",
        ]
    return "\n".join(out) + "\n"


def test_one_megabyte_is_sanitized_and_scanned_in_seconds() -> None:
    text = _config(3200)
    assert len(text) > 900_000
    start = time.perf_counter()
    out = Sanitizer().sanitize(text)
    sanitize_s = time.perf_counter() - start
    start = time.perf_counter()
    findings = scan(out)
    scan_s = time.perf_counter() - start
    assert sanitize_s < BOUND_SECONDS, f"sanitize took {sanitize_s:.1f}s"
    assert scan_s < BOUND_SECONDS, f"scan took {scan_s:.1f}s"
    assert [f for f in findings if f.kind in {"secret", "ipv4", "asn"}] == []


def test_time_grows_roughly_linearly() -> None:
    small, large = _config(500), _config(2000)
    start = time.perf_counter()
    Sanitizer().sanitize(small)
    t_small = time.perf_counter() - start
    start = time.perf_counter()
    Sanitizer().sanitize(large)
    t_large = time.perf_counter() - start
    # 4x the input: a quadratic algorithm would need 16x; allow 9x for noise
    assert t_large < max(t_small, 0.2) * 9
