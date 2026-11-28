# Vendored front-end assets

Nothing here is fetched at runtime; the files are shipped inside the wheel. A test
(`packages/routerscope/tests/ui/test_static.py`) checks the hash below.

| File | Upstream | Version | SHA-256 | License |
|---|---|---|---|---|
| `htmx.min.js` | https://github.com/bigskysoftware/htmx (`dist/htmx.min.js`, as published on npm `htmx.org`) | 2.0.11 | `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717` | 0BSD (Zero-Clause BSD) |

Downloaded from `https://unpkg.com/htmx.org@2.0.11/dist/htmx.min.js`; the jsDelivr copy
(`https://cdn.jsdelivr.net/npm/htmx.org@2.0.11/dist/htmx.min.js`) has the same hash.

To update: download the new release file, replace `htmx.min.js`, update this table and the
hash in the test in the same commit, and re-run the UI tests.

## License of htmx 2.0.11 (from the `v2.0.11` tag)

Zero-Clause BSD
=============

Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED “AS IS” AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE
FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
