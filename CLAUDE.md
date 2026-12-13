# routerscope

Instant search, time-travel diff and a Winbox-like browser for multi-vendor router configs and CLI sessions. Works with any terminal.

> Maintained by Claude. This repo is **public**: never commit private data, real device output, secrets or **any personal information about the maintainer** (files, commit messages, author names, issues, PRs). The public brief is `docs/PROJECT_BRIEF.md`. The maintainer's original brief, with Phase 0/1 instructions and private context, is `contexto/PROJECT_BRIEF.original.pt-BR.md` (local only, git-ignored) — read both before non-trivial work.

## Goal
Daily-use, open-source tool that makes ISP/network engineers faster (and safer): search everything routers showed and everything configured, semantic diff over time, where-used browser, suggestions with fix/rollback snippets, what-if simulation. Focus on vendors other tools miss (Huawei VRP, MikroTik RouterOS 7, Nokia SR OS, OcNOS) plus Cisco IOS/XE/XR and Junos. Second goal: real adoption and external contributors (natural contribution surface: fixtures, parsers, YAML rules, vendor plugins; small reusable libs others depend on). Never inflate metrics.

## Hard constraints
- **No traffic classification of any kind** (OTT/CDN, content-domain catalogs, flow/NetFlow service identification, embedded-cache mapping). If a feature gets close, stop and ask the maintainer.
- A10 (CGNAT subscriber lookup) is on hold until the maintainer explicitly approves.
- Read-only by default; no write to real devices without opt-in + vendor safe mechanism. Unknown commands fail closed in `netcmd-safety`.
- Terminal-independent: no feature may depend on a specific terminal's plugin/API.
- Local-first, no telemetry, secrets in OS keyring. Apache-2.0; no GPL in the core.
- Every fixture goes through `tools/sanitize_fixture.py` before commit.
- Code, docs, issues and commits in English; READMEs also in PT-BR and ES.

## Stack
Python 3.12+, uv workspace, hatchling, ruff, mypy --strict, pytest + hypothesis, mkdocs-material. Planned: SQLite FTS5, FastAPI, Typer, asyncssh, MCP Python SDK.

## Commands
- Install: `uv sync`
- Test: `uv run pytest`
- Lint/format: `uv run ruff check .` / `uv run ruff format .`
- Types: `uv run mypy --strict packages/netcmd-safety/src packages/netprompt/src packages/netaddr-search/src packages/routerscope/src`
- Docs: `uv run --group docs mkdocs serve`
- Build: `uv build --all-packages`

## Structure
- `packages/netcmd-safety`, `packages/netprompt`, `packages/netaddr-search`: small libs for PyPI (`src/` layout).
- `packages/routerscope`: the app (`capture/`, `vendors/`, `model/`, `storage/`, `services/`, `api/`, `ui/`, `cli/`, `mcp/`).
- `rules/` YAML rules · `fixtures/` sanitized device output (byte-exact, `-text` in `.gitattributes`) · `tests/` cross-package · `benchmarks/` · `tools/`.
- `docs/` mkdocs site; `docs/decisions/` ADRs; `docs/launch/` announcement drafts.
- `contexto/`: maintainer's private reference material, git-ignored except README. Read it, never delete it, never copy it to `fixtures/` unsanitized.

## Workflow (Phase 1+)
Feature branch → small Conventional Commits → PR to `main` (even solo) → CI green → merge **locally** (`git merge --no-ff <branch>`, then `git push origin main`; never the GitHub merge button or `gh pr merge`, which author commits with the profile's real name); close issues via PR; update CHANGELOG and docs per feature; ADR for significant decisions.

## Decisions
- ADR 0001 (ADRs), ADR 0002 (license, uv workspace, tooling), ADR 0003 (config tree parser), ADR 0004 (web UI: FastAPI + Jinja2 + vendored HTMX, no Node toolchain), ADR 0005 (UI import: the only write path, CSRF + Origin + Sec-Fetch-Site, off in remote mode), ADR 0006 (desktop launcher, console builds, PyInstaller one-folder).
- Public visibility is switched by the maintainer by hand (a local safety hook blocks it for Claude).
- Commits use the repo-local identity `dalcorsogabriel` + GitHub noreply e-mail (no real name). Check `git log --format='%an %cn'` before every push.
- `netcmd-safety` is allowlist-based and fails closed: control characters (Tab included), non-ASCII lookalikes and backslashes are never safe; RouterOS reads need known menus, a read verb and exact-name parameters. Cases are from documented CLI behaviour, not real devices yet.
- The project is labelled **experimental** everywhere (READMEs, docs home, package READMEs, PyPI classifier `2 - Pre-Alpha`, repo description) until the maintainer has tested it hands-on as a user and says otherwise.
- Long-running reads (`print follow`, `monitor` without `once`) are classified read; the collector must enforce its own timeout.
- ADR 0003: own config tree parsers, no `hier_config`/`clijson`; `ciscoconfparse2` is GPL and stays out of the core.
- Parsers always run on the stored, redacted text; `Store.add_parsed` re-checks every parsed string with the redactor.
- Importers keep content byte-exact as found (Oxidized/RANCID headers included); time comes from log stamps, then headers, then file mtime, never naive.

## Current state
v0.1 is usable end to end as a desktop app (PRs #100–#123): libs, store with redaction, importers, parsers for seven vendors, diff, search, CLI, web UI with import from the browser (drop/pick/paste, sample data, CSRF-guarded write path) and a launcher with PyInstaller builds (Windows Inno Setup installer, macOS/Linux tar.gz) from `build-apps.yml` (artifacts only, no Release). Installer tested on Windows: install, first run, samples, upload, search, uninstall. On 2026-12-13 the installer was copied to the maintainer's Downloads folder for the hands-on test. **Waiting for the maintainer's test.**
## Next steps
1. Maintainer hands-on test with the installer (click-based script given in chat on 2026-12-13); fix what they find before tagging v0.1.0.
2. UX gaps seen in the app test: "remove sample data" (the store has no delete API; the UI tells people to use a new DB file, which an app user cannot do), a quit action / tray so the console window is not needed (ADR 0006), time-zone and vendor override on the upload form.
3. Contributions: #118 waits for the author to drop `fixtures/` (reconstructed output); #119 was closed by its author, invited to reopen. `fixtures/` only takes real captures; reconstructed output goes to `packages/routerscope/tests/data/`.
4. Benchmarks incl. 1 GB (#40), support matrix (#41), release (#42: ADR on release tooling, GitHub Release with the installers, code signing; ask before publishing to PyPI — the four names are unregistered).
5. Wall-clock tests (`sanitize/test_performance.py`, `vendors/test_config_detection.py`) fail when the machine is busy; consider relative bounds.
