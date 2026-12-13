# 5. Importing from the web UI: the one write path

- Status: accepted
- Date: 2026-12-13

## Context

The web UI ([ADR 0004](0004-web-ui-htmx.md)) was read-only: every route was `GET`, a test enforced it, and `create_app` refused a missing database. Getting data in needed the command line. That excludes the people we most want to reach: someone who has just installed the app, does not live in a terminal and wants to drop a folder of backups on a page.

Adding a write endpoint to a server that listens on `127.0.0.1` is not free. Binding to loopback does not stop a web page in the user's browser from sending `POST http://127.0.0.1:8765/...` (a cross-site form, or a request after DNS rebinding), and a multipart POST needs no CORS preflight. An unprotected import endpoint would let any site the user visits fill the database with content of its choosing (and use CPU and disk). The existing Host check defends against rebinding only.

## Decision

The UI gets **one write path, local import over POST**, and nothing else writes.

- **Routes.** `POST /import/files` (multipart, files and folders), `POST /import/paste` and `POST /import/samples`. Every other route stays `GET`; the GET-only test becomes an explicit allowlist of these three.
- **Same logic as the CLI.** The file, folder and paste handling moved to `routerscope.services.importing`, used by both, so detection and messages are identical. Everything goes through `ingest()`: redaction is always on.
- **Request provenance, checked before the body is read (403).**
    1. a per-app random token (`secrets.token_urlsafe`, regenerated at start) embedded in each page as a meta tag and sent by htmx as an `X-CSRF-Token` header via `hx-headers` (no inline script), compared in constant time, never read from the URL or the body;
    2. `Origin` must equal the app's own origin (`http://<Host>`); a missing or `null` Origin is refused;
    3. `Sec-Fetch-Site`, when present, must be `same-origin`.
  The Host check and the strict CSP are unchanged. There is no CORS.
- **Off in remote mode.** With `--allow-remote` there is no authentication and the Host check is off, so imports answer 403. Importing from the browser is only for the loopback case.
- **Limits.** 50 MB per file, 200 MB and 500 files per upload request and 10 MB of pasted text, enforced while the body streams in; over the limit is a 413 with a clear message. Uploads are held in memory (never in a temporary file) and are never executed.
- **First run.** `create_app(..., create=True)` creates a missing database (private file permissions, helper moved to `routerscope.storage`), and `routerscope ui` uses it. `create` defaults to `False`, so library callers keep the old refusal.
- **Samples.** A small synthetic set ships in the wheel and is imported by `POST /import/samples`, tagged with the source importer `sample`.
- **New dependency.** `python-multipart` (Apache-2.0), which FastAPI/Starlette need for form parsing.

## Consequences

- A fresh install can open the UI and import everything without a terminal.
- The UI is no longer read-only. The guarantees that remain: nothing is ever written to a device, nothing leaves the machine, secrets are redacted before storing, and no write is accepted from another origin or from the network.
- The token and Origin checks protect against other web pages, not against other programs on the same machine: a local process can read the page and get the token, as it could open the database file. That is the same trust boundary as the CLI.
- Uploads of more than 200 MB must use the CLI or several uploads.
- Samples cannot be deleted yet because the store has no delete operation; the documented way to start clean is a new database file. A "remove sample data" action can be added with a delete API.
- A future authenticated remote mode could enable imports there; it needs its own decision.
