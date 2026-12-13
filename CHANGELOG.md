# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Project scaffolding: uv workspace, package skeletons, CI, docs site, community files.
- `netcmd-safety`: fail-closed classifier of CLI commands (read, session, config, destructive, unknown) for Cisco IOS/IOS-XE, IOS-XR, OcNOS, Huawei VRP, Junos, Nokia SR OS and MikroTik RouterOS 7, with plain-text test tables per vendor (#23).
- `netprompt`: prompt, vendor and CLI-mode detection, terminal-noise normalization and session segmentation into prompt/command/output records (#25, #26).
- `netaddr-search`: IPv4/IPv6 prefix parsing and containment, SQLite-friendly bounds, IP/MAC extraction from text, MAC and interface-name normalization (#27).
- Neutral data model (pydantic, frozen) with source provenance on every parsed object, and the vendor plugin protocol and registry over entry points (#28, #33).
- Local storage: SQLite with FTS5 full-text index, versioned snapshots, time-travel queries, typed lookups (prefix, MAC, ASN, community, interface) and mandatory secret redaction before anything is written (#29).
- Ingestion pipeline: importers yield items, the store redacts them and the vendor plugin parses the stored text; plugin failures never stop an import.
- Importers: terminal session logs (SecureCRT, PuTTY, MobaXterm, `script`, ISO-timestamped and plain exports), pasted text, a watched drop folder, and Oxidized/RANCID git history; full-config commands in a session also become config snapshots (#30, #31, #32).
- Config tree parsers (indent, brace, set, RouterOS `/export`) and config parsing for the seven built-in vendors: interfaces, addresses, VRFs, BGP peers, static routes, prefix-lists and VLANs (#34, ADR 0003).
- State command parsers for the seven vendors: BGP peer summary, interfaces, ARP, MAC table and version, with abbreviations; filtered outputs are never parsed as full tables. New model objects `ARPEntry` and `MACEntry` (#86–#93).
- Semantic diff by natural key (volatile fields ignored), hierarchical config diff with parent blocks and per-vendor volatile header lines, and a history service (#35).
- Fixture sanitizer (`tools/sanitize_fixture.py`, `routerscope.sanitize`): secrets, public addresses and ASNs, hostnames, domains, serials, descriptions and user names replaced deterministically; an independent second-opinion scanner; `--check` runs in CI (#39).
- Command line `routerscope` (Typer, `python -m routerscope`): `import`, `watch`, `search`, `locate`, `show`, `diff`, `changes`, `devices`, `history`, `version`, with `--json` everywhere, a per-user database and always-on secret redaction; `Store.find_snapshot_ids` for short snapshot ids (#37).
- ADR 0004: the web UI is server-rendered with FastAPI, Jinja2 and vendored HTMX (no Node.js toolchain).
- Local web UI (`routerscope ui`): search as you type, snapshot view with line anchors and device history, semantic and config diff, device list, read-only JSON API; loopback only, Host check, strict CSP, vendored htmx 2.0.11 (#38).
- `asn:` also finds peers in BGP summary tables and AS paths: ASNs of parsed BGP peers are indexed at their lines, and `AS path:` lists are extracted.
- Desktop launcher `routerscope-app` (`python -m routerscope.app`): creates the per-user database, picks a free loopback port, opens the browser when the server is ready, single instance per database, startup errors in a native message box and a log file (ADR 0006).
- Standalone apps (PyInstaller one-folder, unsigned): Windows zip and Inno Setup installer, macOS arm64 and Linux x64 tar.gz, built and smoke-tested by the `Build apps` workflow; `packaging/build.py` builds them locally. New `docs/install.md`.

### Fixed
- Plain configuration files of Cisco IOS/IOS-XE, IOS-XR, Huawei VRP, OcNOS and Junos are now recognised by their syntax, so they are parsed on import.
- Nokia SR OS MD-CLI configs (braces and flat) are no longer skipped when importing a folder, and Nokia `system name` and indented VRP `sysname` set the device hostname.
- Huawei VRP `display current-configuration` header lines no longer hide the `sysname`.
