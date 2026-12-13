# Local web UI

> Status: experimental. Code: `routerscope.ui` (templates, assets, launcher, import page) and `routerscope.api` (the FastAPI app and the JSON API). Decisions: [ADR 0004](decisions/0004-web-ui-htmx.md) (the stack), [ADR 0005](decisions/0005-ui-import-write-path.md) (importing from the browser).

A small browser UI over your local database: import your files, search as you type, open a result with its surrounding history, and diff versions. The pages that show data are read-only; the only thing that writes is the [import page](#import). It works offline: the pages are server-rendered with Jinja2 and enhanced by one vendored copy of [htmx](https://htmx.org); nothing is fetched from the internet and there is no Node.js toolchain.

## Start it

```bash
routerscope ui                              # opens http://127.0.0.1:8765/ on the default database
routerscope --db /path/to/routerscope.db ui --port 9000 --no-browser
python -m routerscope.ui --db /path/to/routerscope.db   # same, without the CLI
```

or from Python:

```python
from routerscope.ui import serve

serve("/path/to/routerscope.db", host="127.0.0.1", port=8765, open_browser=True)
```

On a first run the database is created for you (`routerscope ui` and the desktop launcher), so a fresh install can open the UI and import everything from the browser. `python -m routerscope.ui` still needs `--db` to exist unless `--create` is given; `create_app(path)` refuses a missing file unless called with `create=True`. Stop the server with Ctrl+C.

## Pages

| URL | What |
|---|---|
| `/` | Search box (press `/` to focus it). Results appear as you type, grouped by snapshot with device, time, kind and command; matches are highlighted; "More results" pages on. Query syntax help is in a collapsible block; an invalid query shows the message with a caret under the offending character. The URL (`/?q=...`) is shareable and works without JavaScript. |
| `/snapshots/{id}` | The stored text with line numbers. `#L12` or `#L12-L15` highlights lines (shift-click a line number to extend a range). The sidebar lists the device's versions (same kind and command) with links and a "diff" link to the previous one. Long snapshots are paged, 1000 lines per page (`?page=2`). |
| `/diff?old={id}&new={id}` | Diff of two snapshots of the same kind. Configs: a "What changed" table from the semantic diff when parsed data exists, then the hierarchical diff with parent blocks as context and line numbers of both sides. Command output and sessions: a line diff. |
| `/devices/{hostname}/diff` | The previous version against the latest (`?kind=` and `?command=` select command output). |
| `/devices` | Every hostname with vendor, observation count and span, and links to its latest config and its diff. |
| `/import` | Import files, a folder or pasted text (below). |

All of them are plain links and GET forms, so reading works with JavaScript turned off; htmx only avoids full page loads. Importing needs JavaScript.

## Import

Open **Import** in the top bar (or press "Import files" on the empty home page).

* **Files and folders.** Drop files or a folder on the zone, or use "Choose files" / "Choose a folder". Session logs (`.log`, `.txt`), config backups (`.cfg`, `.conf`, `.txt`) and any other text work; what each file is (a terminal log, a configuration, or neither) is detected exactly as `routerscope import` does, because both use the same code (`routerscope.services.importing`). Folders keep their relative paths in the report. Hidden files and folders (names starting with `.`) are ignored and binary files are skipped.
* **Paste.** "Paste terminal output or a config", with an optional hostname and an optional "this is the output of command" (needed for a bare command output that has no prompts and is not a config).
* **Result.** Shown on the same page, per file: stored and parsed counts, or "skipped" with the reason (the same sentences as the CLI), then the totals and links to the devices that were found (latest snapshot, search, diff).
* **Sample data.** On an empty database, "Try it with sample data" imports a small synthetic set shipped in the package (`routerscope/samples/`): one configuration for each of the seven vendors, two versions of one Cisco IOS device (so the diff has something to show) and one session log. Everything in it is invented and uses documentation addresses and ASNs only. Samples are stored with the source importer `sample`. There is no delete operation in the store yet, so samples cannot be removed one by one: to start clean, point routerscope at a new database file (`routerscope --db PATH ui`).

Uploaded text goes only to the local database through the normal ingestion pipeline, so secrets are redacted before anything is stored. Uploads are read into memory, never written to disk (apart from the database) and never executed.

### Limits

| Limit | Value | Over the limit |
|---|---|---|
| One file | 50 MB | `413`, naming the file; nothing from that upload is stored |
| One upload request (all files) | 200 MB | `413` |
| Files per upload request | 500 | `413` |
| Pasted text | 10 MB | `413` |

The constants are `MAX_FILE_BYTES`, `MAX_REQUEST_BYTES`, `MAX_FILES` and `MAX_PASTE_BYTES` in `routerscope/ui/imports.py`. For bigger material use the command line (`routerscope import PATH`), or the same folder in several uploads.

### Routes that write

| Route | What |
|---|---|
| `POST /import/files` | `multipart/form-data`, field `files` (any number of parts; a folder upload sends relative paths as file names) |
| `POST /import/paste` | form fields `text`, `hostname`, `command` |
| `POST /import/samples` | no body; imports the sample set |

Every other route is `GET` (a test enforces an explicit allowlist of these three). With an `HX-Request` header the answer is a small HTML fragment (the page swaps it in); otherwise a whole page.

## JSON API

Read-only, under `/api/`. Strings are JSON-escaped, and `<`, `>` and `&` are also written as `<`, `>`, `&`.

| Endpoint | Returns |
|---|---|
| `GET /api/search?q=&limit=50&offset=0` | `hits` (snapshot id, hostname, vendor, kind, command, `captured_at`, `line_no`, `text`, `spans` as code-point offsets), `has_more`, `next_offset`. `limit` 1..1000, `offset` 0..10000. |
| `GET /api/devices` | `devices`: hostname, vendor, observations, first and last seen. |
| `GET /api/snapshots/{id}` | Snapshot metadata and the number of observations. |
| `GET /api/snapshots/{id}/lines?from=&to=` | Lines `from`..`to` (1-based, inclusive, at most 5000; default the first 200). |
| `GET /api/diff?old=&new=` | `SnapshotDiff.to_dict()`: `text_kind` (`config` or `lines`), `text` and `semantic`. |
| `GET /api/diff/device?hostname=&kind=&command=` | The same for a device's previous version against the latest. |

Errors are JSON `{"error": {"status": 422, "message": "...", "position": 4}}` (`position` only for query errors). Status codes: 400 (bad host header, snapshots of different kinds, invalid hostname), 404 (unknown snapshot, route, or fewer than two versions), 405 (anything but GET), 408 (search time limit), 422 (invalid query or parameter), 503 (database busy), 500 (`Internal error`; details go to the server log, never to the client).

## Security model

The UI has no login, so it is built to be reachable only from the same machine.

* **Loopback only.** `serve()` refuses any `host` that is not `localhost`, `127.0.0.0/8` or `::1`, unless `--allow-remote` (`allow_remote=True`) is given, which logs a warning and turns the Host check off. Only use that on a network you trust: anyone who reaches the port can read everything in the database.
* **Host header check.** Requests whose `Host` is not `127.0.0.1`, `localhost` or `[::1]` with the bound port get `400`, which stops DNS-rebinding attacks from a web page you visit.
* **Writes are limited to the import endpoints and guarded** (see [ADR 0005](decisions/0005-ui-import-write-path.md)). The UI listens on loopback, but any web page you visit can make your browser send a POST to `127.0.0.1`, so every POST must prove it comes from the app's own pages, and a refusal is a `403` sent before the body is read:
    * a per-app random token (`secrets.token_urlsafe`, new at every start), embedded in the page as `<meta name="csrf-token">` and sent by htmx as the `X-CSRF-Token` header (`hx-headers` on `<body>`, no inline script); it is compared in constant time and is never accepted from the URL or the body;
    * an `Origin` header that equals the app's own origin (`http://<Host>`); a missing or `null` Origin is refused;
    * `Sec-Fetch-Site: same-origin` when the browser sends it (`cross-site`, `same-site` and `none` are refused);
    * the Host check above still applies, there is no CORS, and the CSP is unchanged (`form-action 'self'`, no inline scripts or styles);
    * **no imports in `--allow-remote` mode**: the UI has no login, so a server that listens on the network answers `403` to every import and the page says so. Import with the command line on that machine.
    * Size limits are enforced while the body streams in (see Limits), so an oversized request is cut off early.
    The database file itself is created readable by the current user only (where the OS supports it).
* **Redaction.** The store is opened with `redact_secrets`, and what is shown is the stored, already redacted text.
* **Escaping.** Templates auto-escape; highlighting escapes each piece around `<mark>`; JSON is encoded, never concatenated. Hostnames are validated by the store, but commands and content are arbitrary text and are always treated as such.
* **Headers.** `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; ...; frame-ancestors 'none'` (no inline scripts or styles, nothing external), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store` on dynamic pages. There is no CORS, and no `/docs` or OpenAPI page (they load scripts from a CDN).
* **No requests out.** Fonts are the system's, `htmx.min.js` is vendored (`routerscope/ui/static/VENDORED.md` has the exact version, hash and license; a test pins the hash) and a test scans the templates and assets for external URLs.
* **Limits.** `limit`, `offset`, line ranges and page numbers are validated; searches stop after the service's time limit; diffs show at most 20000 rows (the JSON API has all of them).

## Known gaps

* A snapshot page shows the line with `#L` anchors but does not re-highlight the search terms inside the page.
* "More results" can repeat a snapshot heading when a snapshot's hits continue on the next page.
* Identical content seen on several devices is listed once, under its newest observation (see [Search](search.md)).
* Plain line diffs number only changed lines.

## Development

`uv run pytest packages/routerscope/tests/ui` runs the route, API, import and security tests (`test_import.py`, `test_import_security.py`). The browser smoke tests (search, open a result, open the diff, first run with sample data, upload, drop and paste, and a cross-site form POST that must be refused, in headless Chromium) need `uv run playwright install chromium` once; without it they are skipped.
