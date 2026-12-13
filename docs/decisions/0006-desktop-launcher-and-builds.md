# 6. Desktop launcher and standalone builds

- Status: accepted
- Date: 2026-12-13

## Context

routerscope is meant for network engineers who may not have Python or uv. They should be able to download something, double-click it and get the local web UI in their browser. The UI server already exists (`routerscope ui`, loopback only); what is missing is a launcher that needs no arguments and a way to ship it without a Python install.

## Decisions

### Launcher (`routerscope.app`)

- One entry point for people: `routerscope-app` (`[project.gui-scripts]`, `python -m routerscope.app`). No arguments: the default per-user database is created (private to the user) if missing, port 8765 or the next free loopback port is used, the browser opens once `GET /` answers (readiness is polled, not slept).
- **Single instance per database**: a lock file `routerscope.db.lock` next to the database holds the port. A second launch accepts the lock only if `GET http://127.0.0.1:<port>/` returns 200 with a `<title>` naming routerscope (no change to the API was needed); otherwise the lock is stale and is replaced. A fresh lock whose server is not up yet is waited for (up to 20 s), which covers two launches in the same second.
- The launcher only reuses the existing `build_server`; it creates the database before calling it, with the CLI's private-file helper.
- Errors at startup are logged to `routerscope-app.log` in the data folder and shown in a native message box without new dependencies: `MessageBoxW` (ctypes) on Windows, `osascript` on macOS, `zenity` or `kdialog` on Linux when present (otherwise log only). Boxes appear for frozen builds or when there is no stderr; `ROUTERSCOPE_NO_DIALOG=1` turns them off (used by the smoke check).

### Console window, not windowed, on every OS

The UI has no "Quit" button and adding one is out of scope. A windowed (no console) build would leave a server running with nothing to close. So the builds are **console** programs:

| OS | Behaviour |
|---|---|
| Windows | `routerscope-app.exe` is a console program: double-click opens a small window titled "routerscope" saying where it runs and to close the window to stop. The `[project.gui-scripts]` stub that pip/uv creates has no console, so the launcher allocates one itself (`AllocConsole`); without it, output goes to the log file. |
| macOS | A bare executable opened from Finder runs in Terminal, which is the same console window. |
| Linux | Run from a terminal, or a file manager that offers "run in terminal". |

Revisit when the UI gets a quit action or a tray icon.

### Standalone builds with PyInstaller

- **One-folder** build (`packaging/pyinstaller/routerscope.spec`, driven by `packaging/build.py`): faster start than one-file (nothing is unpacked to a temp folder on every launch) and fewer antivirus false positives. The folder holds both `routerscope-app` and `routerscope`, sharing the libraries.
- Vendor plugins are discovered through `importlib.metadata` entry points, so PyInstaller cannot see them: the spec collects every submodule of the packages and `copy_metadata` ships the dist-info (`entry_points.txt`). Templates and static files come from `collect_data_files`. `routerscope-app --self-check` fails if fewer than 7 plugins or any bundled file are missing, and `packaging/smoke.py` runs it on the frozen app.
- **License**: PyInstaller is GPL-2.0-or-later with a special exception that lets the programs it builds use any license, so the output stays Apache-2.0. It is a build-time tool only: it lives in the `packaging` dependency group, never in a package's `dependencies`, and is not imported by routerscope. Third-party runtime libraries inside the bundle keep their own (permissive) licenses; the bundle includes `LICENSE.txt`.
- **Windows**: zip, plus an Inno Setup installer (`packaging/windows/routerscope.iss`, per user, no administrator rights, Start Menu shortcut, uninstaller that keeps user data). **macOS arm64 / Linux x64**: tar.gz with a short README.
- **Unsigned**. No certificate, no notarization: SmartScreen and Gatekeeper warn on first run, and `docs/install.md` says so. Signing can be added later without changing the layout.
- **CI** (`.github/workflows/build-apps.yml`): manual or on `v*` tags, three runners, smoke check after each build, results uploaded as workflow artifacts only. Creating a GitHub Release is a separate, maintainer-approved step.

## Consequences

- The app folder is large (tens of MB): Python, pydantic, uvicorn, FastAPI and Jinja2 are inside. Acceptable for a desktop download.
- Builds are per OS: macOS and Linux apps can only be produced and verified on CI runners.
- Anyone can rebuild the apps from a clone with one command, which is also the answer to a "my antivirus flags it" report.
