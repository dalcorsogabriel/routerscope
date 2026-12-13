# Command line

Status: experimental. Code: `routerscope.cli` (Typer). Run `routerscope --help` or
`python -m routerscope --help`.

```text
routerscope [--db PATH] [--debug] COMMAND [ARGS]...
```

| Command | What it does |
|---|---|
| [`import`](#import) | Bring session logs, configs, pasted text, Oxidized or RANCID history into the database |
| [`watch`](#watch) | Import every file saved into a folder, until Ctrl+C |
| [`search`](#search) | Search everything stored ([query language](search.md)) |
| [`locate`](#locate) | Search with the right filter picked for an IP, MAC, ASN, community or interface |
| [`show`](#show) | Print a stored snapshot by id or by device and time |
| [`diff`](#diff) | What changed between two versions |
| [`changes`](#changes) | Timeline of changes of a device |
| [`devices`](#devices) | Devices seen |
| [`history`](#history) | Stored versions of a device |
| [`ui`](#ui) | Open the local web UI |
| `version` | Print the version |

Every command takes `--json` for machine-readable output on **stdout**. Messages for people
(progress, notes, errors) go to **stderr**, so pipes stay clean.

## Global options

| Option | Meaning |
|---|---|
| `--db PATH` (or `ROUTERSCOPE_DB`) | The database file. Put it **before** the command: `routerscope --db my.db search ...` |
| `--debug` | Show Python tracebacks instead of a one-line error |

### Database location

Without `--db` or `ROUTERSCOPE_DB`, the per-user data folder is used:

| OS | Default database |
|---|---|
| Windows | `%LOCALAPPDATA%\routerscope\routerscope.db` |
| macOS | `~/Library/Application Support/routerscope/routerscope.db` |
| Linux | `$XDG_DATA_HOME/routerscope/routerscope.db`, else `~/.local/share/routerscope/routerscope.db` |

`import` and `watch` create the database (and its folder) on first use, readable by your user
only where the OS supports it. Every other command reports `no database at ...` instead of
silently creating an empty one.

### Secrets are always redacted

The store always runs `routerscope.sanitize.redact_secrets` on what it keeps. There is no option
to turn it off, so `show`, `search` and the exports only ever see redacted text (passwords,
SNMP communities, keys, hashes become `<redacted>`).

### Output, color and terminals

* Plain text by default. Colors (bold highlight of matches in `search`, red/green in `diff`) are used
  only on a terminal. `NO_COLOR` turns them off; `FORCE_COLOR` forces them on.
* Control characters in stored text are replaced by `?` before they reach your terminal, so a
  device cannot send escape sequences through a log.
* Output never fails on a console that cannot show a character; it is replaced.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (`diff`: no changes; `search`: also when nothing matched) |
| `1` | `diff`: there are changes (like `diff(1)`). `import`: something could not be imported |
| `2` | Usage error or any other failure (bad option, unknown device, bad query, no database, unreadable database) |
| `3` | `search`/`locate`: the query took too long and was stopped |

Errors are one line starting with `error:` on stderr; a traceback appears only with `--debug`.

## import

```text
routerscope import PATH... [--format F] [--tz TZ] [--vendor V] [--hostname H]
                           [--kind config|output|session] [--command CMD]
routerscope import - ...                      # standard input (paste)
routerscope import --oxidized REPO [--layout single|group] [--model-file F] [--since T] [--until T]
routerscope import --rancid PATH [--since T] [--until T]
```

* **Files** are auto-detected: a terminal log (SecureCRT, PuTTY, MobaXterm, `script`, ISO
  timestamps or a plain export) is split into a session plus one snapshot per command; a file with
  no prompts that looks like a configuration is stored as a config (time = file modification
  time). Force with `--format` (`securecrt`, `putty`, `mobaxterm`, `iso`, `script`, `plain`;
  aliases `windows_terminal`, `tabby`, `iterm`, `termius`), `--kind`, `--vendor` and `--hostname`.
  See [importers](importers.md).
* **Folders** are walked recursively; hidden files and folders and binary files are skipped, and
  files that are neither a log nor a configuration are reported as *skipped* (not errors).
* **`-`** reads standard input as pasted text (prompts are detected; else a config; else give
  `--kind output --command "show ..."`).
* **`--tz`** is the zone of timestamps that carry none: `UTC`, an offset such as `+02:00`, or an IANA
  name such as `Europe/Lisbon` (on Windows IANA names need the `tzdata` package). Default: your
  local zone.
* **`--vendor`** takes a vendor id or alias (`ios`, `xr`, `vrp`, `junos`, `sros`, `routeros`,
  `ocnos`). With `--oxidized` it is the default model for devices not in `--model-file`.
* **`--since/--until`** (`7d`, `12h`, `2026-01-31`, ISO date-time; no zone means UTC) limit the git
  importers. See [git importers](importers-git.md).

The report never contains device content:

```text
$ routerscope import ~/logs --tz +02:00
stored: 41  parsed: 33  errors: 0  skipped: 2
```

```json
{
  "stored": 4, "parsed": 3, "errors": 0, "skipped": 0,
  "sources": [{"source": "session.log", "stored": 4, "parsed": 3, "errors": [], "skipped": null}]
}
```

Exit code `1` if any error was reported, `2` for a usage error.

## watch

```text
routerscope watch FOLDER [--interval 2] [--tz TZ] [--json]
```

Polls the folder and imports each new or changed file (log or config) until Ctrl+C, which exits
with code 0. Point your terminal's session logging at the folder. Each import prints one line
(`--json`: one JSON object per line with `at`, `stored`, `parsed`, `errors`).

## search

```text
routerscope search QUERY... [--limit 20] [--offset N] [--context N] [--history] [--json]
```

The words are joined into one [query](search.md). Words that start with `-` (a negation such as
`-shutdown`) would be read as options, so write the whole query as one quoted argument:
`routerscope search "neighbor -shutdown"`.

Human output, one hit per line (matches in bold on a terminal):

```text
PE1  2026-01-07 11:46:40Z  config  8:  neighbor 192.0.2.11 remote-as 64497
R1  2026-01-05 10:22:11Z  output/display bgp peer  4:   192.0.2.2  4  64497 ...
```

Columns: hostname, capture time (UTC), `config`, `session` or `output/<command>`, `line_no:`, text.
With `--context N` each hit is a block of N lines around it (`:` marks the hit line, `-` the
others) and blocks are separated by `--`. When more results exist, stderr says
`more results: use --offset N`.

An invalid query prints the message and a caret under the problem, exit code 2:

```text
error: not an IP address or prefix: '999.1.1.1'
  ip:999.1.1.1
     ^
```

`--json`:

```json
{
  "query": "ip:192.0.2.11/32",
  "offset": 0, "limit": 20, "has_more": false, "next_offset": null,
  "hits": [{
    "snapshot_id": "<64 hex>", "hostname": "PE1", "vendor": "cisco_ios",
    "kind": "config", "command": null, "captured_at": "2026-01-07T11:46:40+00:00",
    "line_no": 8, "text": " neighbor 192.0.2.11 remote-as 64497",
    "spans": [{"start": 10, "end": 20, "kind": "ip"}],
    "context": [{"line_no": 7, "text": "router bgp 64496", "is_hit": false}]
  }]
}
```

`query` is the canonical query that ran, `kind` is `config`, `command_output` or `session`,
`context` is empty unless `--context` is given.

## locate

```text
routerscope locate VALUE [--limit N] [--offset N] [--context N] [--history] [--json]
```

A shortcut for `search` that picks the filter from the value and tells you which (on stderr; in
`--json` as `"filter"` and `"value"` next to the usual search fields):

| Value | Filter used |
|---|---|
| `192.0.2.1`, `192.0.2.0/24`, `2001:db8::1` | `ip:` |
| `0000.5e00.5301`, `00:00:5e:00:53:01` | `mac:` |
| `AS64500` | `asn:` |
| `64500:100`, `64500:1:2`, `no-export` | `community:` |
| `Gi0/0/1`, `ether1`, `ge-0/0/1` | `iface:` |
| anything else | the text, as a phrase |

```text
$ routerscope locate 192.0.2.11
filter: ip:192.0.2.11
PE1  2026-01-07 11:46:40Z  config  8:  neighbor 192.0.2.11 remote-as 64497
```

## show

```text
routerscope show SNAPSHOT_ID [--lines A-B] [--json]
routerscope show --device H [--kind config|output|session | --command CMD] [--at TIME] [--json]
```

Prints the stored (redacted) text. `SNAPSHOT_ID` is the id or a prefix of at least 6 hex digits (see
`history`); an ambiguous prefix lists the candidates and exits 2. `--lines` takes `A-B`, `A`, `A-`
or `-B`. By device it prints the latest config (or the latest output of `--command`), or the
version in effect at `--at` (`2026-01-31` means the end of that day, UTC).

`--json`: `{"snapshot": {...as in history...}, "first_line": 1, "last_line": 2, "text": "..."}`.

## diff

```text
routerscope diff --device H [--kind config|output|session | --command CMD]
                 [--since T | --until T | --at T]
routerscope diff OLD_ID NEW_ID
      [--semantic-only | --text-only] [--include-volatile] [--show-whitespace] [--json]
```

By default the version before the latest (a different content) against the latest. `--since`
compares the version in effect then with the latest; `--until` ignores later versions; `--at`
shows what changed at that time. See [diff](diff.md) for the model.

The output has a `== semantic changes ==` section (objects by natural key, when both versions
were parsed; `--text-only` hides it) and a `== text diff ==` section (block-aware for configs,
plain lines for command output; `--semantic-only` hides it, and is an error when no parsed
objects are stored). `--include-volatile` also reports counters and uptimes; `--show-whitespace`
treats whitespace-only differences as changes.

Exit code `0` when nothing changed (also with fewer than two versions, which is said on stderr),
`1` when there are changes, `2` on errors.

`--json`:

```json
{
  "changed": true,
  "old": {"id": "...", "hostname": "PE1", "vendor": "cisco_ios", "kind": "config",
          "command": null, "captured_at": "2026-01-06T11:46:40+00:00"},
  "new": {"...": "same keys"},
  "text_kind": "config",
  "text": {"vendor": "cisco_ios", "stats": {"added": 3, "removed": 3}, "changes": [], "tree": []},
  "semantic": {"added": 1, "removed": 1, "changed": 1, "changes": []}
}
```

`text_kind` is `config` or `lines`; `text` and `semantic` are `null` when not shown or not
available; with fewer than two versions `old` and `new` are `null` and `changed` is `false`.

## changes

```text
routerscope changes --device H [--kind ... | --command CMD] [--since 7d] [--until T]
                    [--include-volatile] [--json]
```

One line per change between consecutive versions, oldest first (changes that only touch noise are
skipped):

```text
2026-01-07 11:46:40Z  9d6264c47858 -> 15cc90e162c7  +3 -3  objects +1 -1 ~1
```

`+a -r` count added and removed statements; `objects` counts semantic changes when parsed
objects exist. `--json`: `{"device": "PE1", "changes": [{"old": {...}, "new": {...}, "stats":
{"added": 3, "removed": 3}, "semantic": {"added": 1, "removed": 1, "changed": 1}}]}`. Use the
ids with `diff OLD NEW` for the details.

## devices

```text
routerscope devices [--vendor V] [--json]
```

`hostname  vendor  snapshots  first seen  last seen`. `--json`:
`{"devices": [{"hostname", "vendor", "snapshots", "first_seen", "last_seen"}]}`.

## history

```text
routerscope history --device H [--kind config|output|session | --command CMD] [--json]
```

Every stored version, oldest first: `id (12 hex)  time  config|session|output/<command>  N lines
importer`. `--json`: `{"device": "PE1", "versions": [{"id", "hostname", "vendor", "kind",
"command", "captured_at", "size", "line_count", "source": {"kind", "uri", "importer",
"git_commit"}}]}`.

## ui

```text
routerscope ui [--port 8765] [--host 127.0.0.1] [--no-browser] [--allow-remote]
```

Serves the local web UI (import, search, results, history, diff) on `http://127.0.0.1:8765/` until
Ctrl+C and opens a browser tab. A missing database is created, so a first run can import from the
browser. Only the import page writes to it. A non-loopback `--host` is refused unless
`--allow-remote` is given: the UI has no login, so browser imports are switched off in that mode.
Exit code 2 when the port cannot be opened. See [Web UI](ui.md).
