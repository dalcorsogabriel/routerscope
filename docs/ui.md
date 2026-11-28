# Local web UI

> Status: experimental. Code: `routerscope.ui` (templates, assets, launcher) and `routerscope.api` (the FastAPI app and the JSON API). Decision: [ADR 0004](decisions/0004-web-ui-htmx.md).

A small, read-only browser UI over your local database: search as you type, open a result with its surrounding history, and diff versions. It works offline: the pages are server-rendered with Jinja2 and enhanced by one vendored copy of [htmx](https://htmx.org); nothing is fetched from the internet and there is no Node.js toolchain.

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

The database must already exist (the UI never creates one). Stop the server with Ctrl+C.

## Pages

| URL | What |
|---|---|
| `/` | Search box (press `/` to focus it). Results appear as you type, grouped by snapshot with device, time, kind and command; matches are highlighted; "More results" pages on. Query syntax help is in a collapsible block; an invalid query shows the message with a caret under the offending character. The URL (`/?q=...`) is shareable and works without JavaScript. |
| `/snapshots/{id}` | The stored text with line numbers. `#L12` or `#L12-L15` highlights lines (shift-click a line number to extend a range). The sidebar lists the device's versions (same kind and command) with links and a "diff" link to the previous one. Long snapshots are paged, 1000 lines per page (`?page=2`). |
| `/diff?old={id}&new={id}` | Diff of two snapshots of the same kind. Configs: a "What changed" table from the semantic diff when parsed data exists, then the hierarchical diff with parent blocks as context and line numbers of both sides. Command output and sessions: a line diff. |
| `/devices/{hostname}/diff` | The previous version against the latest (`?kind=` and `?command=` select command output). |
| `/devices` | Every hostname with vendor, observation count and span, and links to its latest config and its diff. |

All of them are plain links and GET forms, so the basics work with JavaScript turned off; htmx only avoids full page loads.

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
* **Read-only.** Every route is `GET`; nothing writes to the database. The server starts only on an existing file.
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

`uv run pytest packages/routerscope/tests/ui` runs the route, API and security tests. The browser smoke test (search, open a result, open the diff, in headless Chromium) needs `uv run playwright install chromium` once; without it the test is skipped.
