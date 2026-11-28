# 4. Server-rendered web UI with HTMX

- Status: accepted
- Date: 2026-11-28

## Context

v0.1 needs a minimal local web UI (issue #38): a search box with results, a result view with the surrounding lines and their history, and a diff view. It runs on the user's machine, bound to `127.0.0.1`, next to the Python package. The plan asked us to choose between Svelte and HTMX, picking the lightest option to maintain and the fastest to load.

What matters for this project:

- **Install story.** Users install with `pip`/`uv`/`pipx`. Nothing may require Node.js on their machine, and a release must not depend on a JavaScript build that most contributors cannot run.
- **Contributors.** The contribution surface is Python (parsers, rules, vendor plugins). A UI that a Python contributor can change without learning a front-end toolchain keeps the project approachable.
- **Local-first and private.** No CDN at runtime, no telemetry, no external fonts. Every asset is shipped inside the wheel.
- **Workload.** Search-as-you-type over a local SQLite index, pages of results, diffs rendered from data the server already has. There is little client-side state.

## Options

| | Svelte (SvelteKit or Vite SPA) | HTMX + server-rendered templates |
|---|---|---|
| Toolchain | Node.js, npm, a bundler; built assets committed or built in CI | none: Jinja2 templates in the package and one vendored `htmx.min.js` (~50 KB, BSD-2-Clause) |
| API | needs a JSON API designed for the UI | renders HTML from the same service functions the CLI calls; a JSON API can still be added for other clients |
| Contributors | front-end skills and a second build | Python + HTML |
| Rich interactions | strong (client state, transitions) | partial page swaps cover search-as-you-type, paging and tabs; small vanilla JS where needed |
| Supply chain | npm dependency tree | one pinned, vendored file |

## Decision

**FastAPI + Jinja2 templates + vendored HTMX**, no Node.js toolchain.

- HTMX handles search-as-you-type (`hx-get` with a short debounce), result paging and swapping the detail/diff panes. Anything else is a few lines of plain JavaScript in the package.
- `htmx.min.js` is vendored at an exact version under `routerscope/ui/static/` with its license file and a checksum test, so the UI works offline and nothing is fetched at runtime.
- The server binds to `127.0.0.1` by default. Templates auto-escape; every value shown comes from stored (already redacted) text.
- FastAPI and Jinja2 become runtime dependencies of the `routerscope` app only, never of the three libraries. They are MIT and BSD licensed.

## Consequences

- No JavaScript build in CI or releases; the UI ships inside the wheel.
- A future richer UI (for example a where-used graph) can be added as a separate optional front end consuming a JSON API, without replacing this one.
- UI tests use Playwright against the running local server (smoke tests), plus plain HTTP tests of the routes.
