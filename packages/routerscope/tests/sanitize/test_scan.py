from __future__ import annotations

from pathlib import Path


def test_synthetic_marker_skips_only_freetext_and_user_names(tmp_path: Path) -> None:
    from routerscope.sanitize.scan import SYNTHETIC_MARKER, scan_paths

    data = tmp_path / "data" / "configs"
    data.mkdir(parents=True)
    cfg = data / "r1.cfg"
    cfg.write_text(
        "username admin privilege 15\n"
        "interface Gi0/0\n"
        " description Customer A uplink\n"
        " ip address 8.8.4.4 255.255.255.0\n"
        "snmp-server community s3cretComm RO\n",
        encoding="utf-8",
    )
    before = {f.finding.kind for f in scan_paths([tmp_path])}
    assert {"freetext", "username"} <= before
    (tmp_path / "data" / SYNTHETIC_MARKER).write_text("# synthetic\n", encoding="utf-8")
    after = {f.finding.kind for f in scan_paths([tmp_path])}
    assert not after & {"freetext", "username"}
    assert {"ipv4", "secret"} <= after  # strict checks still apply


def test_capability_names_vendor_domains_and_counters_are_left_alone() -> None:
    from routerscope.sanitize import Sanitizer
    from routerscope.sanitize.scan import scan

    text = (
        "remote.address=192.0.2.2 .as=64497 .capabilities=mp,rr,enhanced-refresh,as4 .afi=ip\n"
        "4-byte capability: as4byte advertised\n"
        "0 BGP community entries\n"
        "Technical Support: http://www.cisco.com/techsupport\n"
        "Juniper docs: https://www.juniper.net/documentation\n"
    )
    assert Sanitizer().sanitize(text) == text
    assert scan(text) == []
    # glued ASNs are still found and rewritten
    assert "15169" not in Sanitizer().sanitize("neighbor AS15169-IN\nroute-map AS15169 permit\n")
