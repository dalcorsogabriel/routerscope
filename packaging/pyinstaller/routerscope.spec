# PyInstaller spec: one folder holding two executables, `routerscope-app` (launcher) and
# `routerscope` (CLI), that share all libraries. Both are console programs (ADR 0006).
# Run through packaging/build.py. PyInstaller is a build-time tool only.
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

here = Path(SPECPATH)  # noqa: F821

# Vendor plugins are found through importlib.metadata entry points and imported by name, so
# PyInstaller cannot see them: ship every submodule and the dist-info (entry_points.txt).
hiddenimports = []
# python_multipart is imported lazily by FastAPI only when a form/upload route is used
for name in ("routerscope", "netcmd_safety", "netprompt", "netaddr_search", "uvicorn", "python_multipart"):
    hiddenimports += collect_submodules(name)
datas = collect_data_files("routerscope")  # ui/templates, ui/static and samples/
for dist in ("routerscope", "netcmd-safety", "netprompt", "netaddr-search"):
    datas += copy_metadata(dist)
excludes = ["tkinter", "pytest", "hypothesis", "playwright", "mypy", "ruff"]


def analysis(script):
    return Analysis(  # noqa: F821
        [str(here / script)],
        pathex=[],
        datas=datas,
        hiddenimports=hiddenimports,
        excludes=excludes,
        noarchive=False,
    )


app_a = analysis("entry_app.py")
cli_a = analysis("entry_cli.py")
app_exe = EXE(  # noqa: F821
    PYZ(app_a.pure), app_a.scripts, [], exclude_binaries=True,  # noqa: F821
    name="routerscope-app", console=True, upx=False,
)
cli_exe = EXE(  # noqa: F821
    PYZ(cli_a.pure), cli_a.scripts, [], exclude_binaries=True,  # noqa: F821
    name="routerscope", console=True, upx=False,
)
COLLECT(  # noqa: F821
    app_exe, app_a.binaries, app_a.datas,
    cli_exe, cli_a.binaries, cli_a.datas,
    upx=False, name="routerscope",
)
