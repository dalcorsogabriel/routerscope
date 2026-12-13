"""Smoke check of a built (frozen) app folder: ``python packaging/smoke.py <folder>``.

Proves that the executables start and that the vendor plugins and package data are inside:
CLI version, launcher ``--self-check`` (7 plugins, templates, static files), import + search of
a synthetic config, the launcher serving ``GET /`` and the single-instance behaviour.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CONFIG = """\
hostname SMOKE-R1
!
interface GigabitEthernet0/0
 description uplink
 ip address 192.0.2.1 255.255.255.0
!
router bgp 64500
 neighbor 192.0.2.2 remote-as 64501
!
end
"""
VENDORS = (
    "cisco_ios",
    "cisco_xr",
    "huawei_vrp",
    "ipinfusion_ocnos",
    "juniper_junos",
    "mikrotik_ros7",
    "nokia_sros",
)


def _exe(folder: Path, name: str) -> str:
    return str(folder / (name + (".exe" if sys.platform == "win32" else "")))


def _run(cmd: list[str], env: dict[str, str], timeout: float = 120) -> str:
    print("$", " ".join(cmd), flush=True)
    done = subprocess.run(
        cmd, env=env, capture_output=True, text=True, timeout=timeout, encoding="utf-8"
    )
    print(done.stdout + done.stderr, end="", flush=True)
    if done.returncode != 0:
        raise SystemExit(f"FAILED (exit {done.returncode}): {' '.join(cmd)}")
    return done.stdout


def _get(port: int) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/")
        response = conn.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        conn.close()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def smoke(folder: Path) -> None:
    folder = folder.resolve()
    cli, app = _exe(folder, "routerscope"), _exe(folder, "routerscope-app")
    with tempfile.TemporaryDirectory(prefix="routerscope-smoke-") as tmp_name:
        tmp = Path(tmp_name)
        env = {
            **os.environ,
            "HOME": str(tmp),
            "USERPROFILE": str(tmp),
            "LOCALAPPDATA": str(tmp),
            "XDG_DATA_HOME": str(tmp),
            "ROUTERSCOPE_NO_DIALOG": "1",
            "NO_COLOR": "1",
        }
        started = time.monotonic()
        out = _run([cli, "version"], env)
        print(f"cli startup: {time.monotonic() - started:.2f} s")
        assert out.startswith("routerscope "), out

        out = _run([app, "--self-check"], env)
        missing = [v for v in VENDORS if v not in out]
        assert not missing, f"vendor plugins missing from the frozen app: {missing}"

        db = tmp / "smoke.db"
        sample = tmp / "smoke.cfg"
        sample.write_text(CONFIG, encoding="utf-8")
        _run([cli, "--db", str(db), "import", str(sample)], env)
        out = _run([cli, "--db", str(db), "search", "--json", "neighbor 192.0.2.2"], env)
        assert "SMOKE-R1" in out, "search did not find the imported config"
        out = _run([cli, "--db", str(db), "search", "--json", "ip:192.0.2.0/24"], env)
        assert "SMOKE-R1" in out, "typed address search did not find the imported config"

        port = _free_port()
        launcher_db = tmp / "launcher" / "routerscope.db"
        log = tmp / "launcher.out"
        print(f"$ {app} --db {launcher_db} --port {port} --no-browser (background)", flush=True)
        with log.open("w", encoding="utf-8") as sink:
            proc = subprocess.Popen(
                [app, "--db", str(launcher_db), "--port", str(port), "--no-browser"],
                env=env,
                stdout=sink,
                stderr=subprocess.STDOUT,
            )
        try:
            started = time.monotonic()
            deadline = started + 60
            body = ""
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise SystemExit(
                        f"launcher exited early ({proc.returncode}):\n{log.read_text()}"
                    )
                try:
                    status, body = _get(port)
                except OSError:
                    time.sleep(0.2)
                    continue
                if status == 200:
                    break
            else:
                raise SystemExit(f"launcher never answered on port {port}:\n{log.read_text()}")
            print(f"launcher answered GET / in {time.monotonic() - started:.2f} s")
            assert "routerscope" in body and "<title>" in body, body[:300]
            assert launcher_db.is_file(), "launcher did not create the database"
            lock = json.loads(launcher_db.with_name(launcher_db.name + ".lock").read_text())
            assert lock["port"] == port, lock
            for asset in ("/static/htmx.min.js", "/static/app.css"):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", asset)
                assert conn.getresponse().status == 200, f"{asset} not served"
                conn.close()
            # import from the browser path: sample data through the guarded POST (uploads need
            # python-multipart and the packaged samples, both easy to lose when freezing)
            token = re.search(r'<meta name="csrf-token" content="([^"]+)"', body)
            assert token, "no CSRF token on the home page"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
            conn.request(
                "POST",
                "/import/samples",
                headers={
                    "X-CSRF-Token": token.group(1),
                    "Origin": f"http://127.0.0.1:{port}",
                    "Sec-Fetch-Site": "same-origin",
                    "HX-Request": "true",
                },
            )
            reply = conn.getresponse()
            page = reply.read().decode("utf-8", "replace")
            conn.close()
            assert reply.status == 200, f"sample import failed: {reply.status} {page[:300]}"
            out = _run([cli, "--db", str(launcher_db), "devices", "--json"], env)
            assert '"PE1"' in out and '"XR1"' in out, f"samples not imported: {out[:300]}"
            print("sample data imported through the browser endpoint")
            out = _run([app, "--db", str(launcher_db), "--no-browser"], env, timeout=60)
            assert "already running" in out, "second launch did not find the running instance"
        finally:
            proc.kill()
            proc.wait(30)
    print("SMOKE OK")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python packaging/smoke.py <app-folder>")
    smoke(Path(sys.argv[1]))
