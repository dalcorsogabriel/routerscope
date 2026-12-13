routerscope (experimental)
==========================

Search, diff and browse router configs and CLI sessions. Everything stays on your computer.

Start:  run "routerscope-app" (double-click it). A window titled "routerscope" opens and
        your browser shows the app at http://127.0.0.1:8765/ (the port can differ).
Stop:   close that window (or press Ctrl+C in it).
CLI:    "routerscope" in this folder is the command line (open a terminal here and run
        "routerscope --help").
Data:   Windows  %LOCALAPPDATA%\routerscope\
        macOS    ~/Library/Application Support/routerscope/
        Linux    ~/.local/share/routerscope/   (or $XDG_DATA_HOME/routerscope/)
        The database is routerscope.db; the log is routerscope-app.log.

The app is not code-signed.
  Windows: SmartScreen may say "Windows protected your PC": More info > Run anyway.
  macOS:   Gatekeeper blocks it the first time: right-click > Open, then Open again; or run
           "xattr -dr com.apple.quarantine routerscope" in a terminal.
  Linux:   if the file manager does not run it, run ./routerscope-app in a terminal.

Documentation: https://github.com/dalcorsogabriel/routerscope  (docs/install.md)
License: Apache-2.0 (see LICENSE.txt).
