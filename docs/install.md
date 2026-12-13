# Install

> Status: experimental. The apps below are unsigned builds for trying routerscope; commands, the database format and the UI may change without notice.

## Download the app (no Python needed)

Builds are made by the [Build apps](https://github.com/dalcorsogabriel/routerscope/actions/workflows/build-apps.yml) workflow (run it by hand, or it runs on every `v*` tag). For now they are **workflow artifacts**: open a run, download the artifact for your system from the Artifacts section (a GitHub login is required to download artifacts). Published releases will replace this later.

| System | File | How to start |
|---|---|---|
| Windows 10/11, x64 | `routerscope-<version>-windows-x64-setup.exe` (installer, per user, no administrator rights) or `routerscope-<version>-windows-x64.zip` (unzip anywhere) | Start Menu "routerscope", or double-click `routerscope-app.exe` |
| macOS, Apple silicon | `routerscope-<version>-macos-arm64.tar.gz` | Unpack, double-click `routerscope-app` (it opens in Terminal) |
| Linux, x64 | `routerscope-<version>-linux-x64.tar.gz` | Unpack, run `./routerscope-app` (or double-click it if your file manager runs executables) |

Each download holds two programs: `routerscope-app` (the launcher) and `routerscope` (the [command line](cli.md)).

### The apps are not signed

There is no code-signing certificate, so the operating system warns the first time:

- **Windows SmartScreen** says "Windows protected your PC". Click **More info**, then **Run anyway**. The installer and the zip are both affected; a freshly built file also has no reputation yet, which is why the warning appears.
- **macOS Gatekeeper** refuses to open the app. Right-click `routerscope-app`, choose **Open**, then **Open** again; or run `xattr -dr com.apple.quarantine routerscope` in a terminal. The app is not notarized.
- **Linux** has no equivalent warning. Make sure the file is executable (`chmod +x routerscope-app`).

Antivirus tools sometimes flag programs made with PyInstaller. The build is a one-folder app (not a self-extracting single file), which lowers that risk, but it can still happen: you can always build it yourself from source.

### First run

Start `routerscope-app`. A small console window titled "routerscope" opens and says `routerscope is running at http://127.0.0.1:8765/ - close this window to stop`; your default browser opens the same address. The first time, the database is created empty in your data folder; load data with the command line (for example `routerscope import session.log`) and search in the browser. The port is 8765, or the next free one.

Starting the app a second time (for the same database) does not start a second server: it opens the browser on the running one and exits.

Options for power users: `routerscope-app --db PATH`, `--port N` (first port to try), `--no-browser`, `--self-check` (verifies the vendor plugins and bundled files).

### Where the data lives

| System | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\routerscope\` |
| macOS | `~/Library/Application Support/routerscope/` |
| Linux | `$XDG_DATA_HOME/routerscope/` or `~/.local/share/routerscope/` |

It holds `routerscope.db` (everything you imported, secrets already redacted), `routerscope.db.lock` while the app runs, and `routerscope-app.log`. Nothing is sent anywhere: the app only listens on `127.0.0.1`.

If the app cannot start (for example the database is a directory), it shows a message box on Windows and macOS (on Linux when `zenity` or `kdialog` is installed) and always writes the reason to the log.

### Stop

Close the "routerscope" console window (or press Ctrl+C in it). On macOS the window is a Terminal window: close it, or press Ctrl+C. Closing the browser tab does not stop the server.

### Uninstall

- **Windows installer**: Settings > Apps > routerscope > Uninstall.
- **Zip or tar.gz**: delete the folder.

Your data folder is **not** removed; delete it yourself if you want to erase the database.

## From source

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/). Not on PyPI yet:

```sh
git clone https://github.com/dalcorsogabriel/routerscope && cd routerscope
uv tool install --with ./packages/netcmd-safety --with ./packages/netprompt --with ./packages/netaddr-search ./packages/routerscope
routerscope --help
routerscope-app          # same launcher as the downloaded app
```

On Windows the `routerscope-app` that `uv` installs is a windowed program: it opens its own console window so that you can close it to stop the server.

## Build the app yourself

```sh
uv run --group packaging python packaging/build.py             # app folder, smoke check, archive in dist-app/
uv run --group packaging python packaging/build.py --installer # Windows: also the Inno Setup installer
```

See [ADR 0006](decisions/0006-desktop-launcher-and-builds.md) for how the builds are made and why.
