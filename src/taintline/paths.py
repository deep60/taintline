"""Where the bundled lab servers live.

From a source checkout (and the Docker image, which installs the checkout) they are in `<repo>/lab`.
A wheel from PyPI carries a copy inside the package at `taintline/_lab` (see pyproject.toml), so
`pip install taintline && taintline demo` works with no checkout."""
from __future__ import annotations

from pathlib import Path

_HERE = Path(__file__).resolve().parent


def lab_dir() -> Path:
    packaged = _HERE / "_lab"
    if (packaged / "servers").is_dir():
        return packaged
    return _HERE.parents[1] / "lab"


def load_sink():
    """The bundled collaborator sink module (lab/collaborator/server.py), wherever it was installed."""
    import importlib.util
    path = lab_dir() / "collaborator" / "server.py"
    spec = importlib.util.spec_from_file_location("taintline_sink", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
