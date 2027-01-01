# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Local-only data-boundary guard tests
"""Verify runtime dependency and network-client drift is rejected."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_data_boundary import data_boundary_errors


def _repository(path: Path, *, dependencies: str, source: str) -> Path:
    """Write the minimal surfaces consumed by the data-boundary guard."""
    package = path / "src" / "rigor_foundry"
    package.mkdir(parents=True)
    (path / "pyproject.toml").write_text(
        f'[project]\nname = "sample"\ndependencies = {dependencies}\n',
        encoding="utf-8",
    )
    subsystem = package / "subsystem"
    subsystem.mkdir()
    (subsystem / "core.py").write_text(source, encoding="utf-8")
    return path


def test_data_boundary_accepts_approved_local_runtime_dependency(tmp_path: Path) -> None:
    """Declared cryptography and YAML parsing do not permit network-capable drift."""
    root = _repository(
        tmp_path / "repository",
        dependencies='["cryptography>=50,<52", "PyYAML>=6.0.3,<7"]',
        source="from pathlib import Path\n\ndef read(path: Path) -> str:\n    return path.read_text()\n",
    )
    assert data_boundary_errors(root) == []


@pytest.mark.parametrize(
    "dependencies",
    [
        '["cryptography>=50,<52"]',
        '["cryptography>=50,<52", "PyYAML>=5,<7"]',
        '["cryptography>=50,<52", "PyYAML>=6.0.3,<7", "requests>=2"]',
    ],
)
def test_yaml_enrollment_keeps_the_runtime_dependency_set_exact(
    tmp_path: Path, dependencies: str
) -> None:
    """Missing, weakened or extra runtime declarations still fail the real guard."""
    root = _repository(tmp_path / "repository", dependencies=dependencies, source="VALUE = 1\n")
    assert data_boundary_errors(root) == [
        "project.dependencies must equal the approved local-only runtime dependency set"
    ]


def test_approved_yaml_runtime_does_not_authorise_network_imports(tmp_path: Path) -> None:
    """The exact declared parser dependency leaves direct network refusal intact."""
    root = _repository(
        tmp_path / "repository",
        dependencies='["cryptography>=50,<52", "PyYAML>=6.0.3,<7"]',
        source="import requests\n",
    )
    assert data_boundary_errors(root) == [
        "network-capable import 'requests' in local-only core: src/rigor_foundry/subsystem/core.py"
    ]


@pytest.mark.parametrize(
    ("source", "module"),
    [
        ("import _socket\n", "_socket"),
        ("import _ssl\n", "_ssl"),
        ("import aiohttp\n", "aiohttp"),
        ("import asyncio.streams\n", "asyncio"),
        ("import ftplib\n", "ftplib"),
        ("from http import client\n", "http"),
        ("import httpx as client\n", "httpx"),
        ("import imaplib\n", "imaplib"),
        ("import nntplib\n", "nntplib"),
        ("import poplib\n", "poplib"),
        ("import requests\n", "requests"),
        ("import smtplib\n", "smtplib"),
        ("def late():\n    import socket\n", "socket"),
        ("class Late:\n    async def call(self):\n        import socket\n", "socket"),
        ("if True:\n    pass\nelif True:\n    import socket\n", "socket"),
        ("for one in ():\n    pass\nelse:\n    import socket\n", "socket"),
        ("while True:\n    with one:\n        import socket\n", "socket"),
        ("try:\n    pass\nexcept ValueError:\n    import socket\n", "socket"),
        ("try:\n    pass\nexcept* ValueError:\n    import socket\n", "socket"),
        ("try:\n    pass\nfinally:\n    import socket\n", "socket"),
        ("match one:\n    case 1:\n        import socket\n", "socket"),
        ("import ｓｏｃｋｅｔ\n", "socket"),
        ("import socketserver\n", "socketserver"),
        ("import ssl\n", "ssl"),
        ("import telnetlib\n", "telnetlib"),
        ("from urllib.request import urlopen\n", "urllib"),
        ("import urllib3\n", "urllib3"),
        ("import webbrowser\n", "webbrowser"),
        ("import websockets.sync\n", "websockets"),
        ("from wsgiref import simple_server\n", "wsgiref"),
        ("import xmlrpc.client\n", "xmlrpc"),
    ],
)
def test_each_network_module_is_found_alone_in_a_text(
    tmp_path: Path, source: str, module: str
) -> None:
    """An import counts at any depth and in any spelling that Python reads as the name.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    source : str
        A module of the package.
    module : str
        What it imports.
    """
    root = _repository(
        tmp_path / "repository",
        dependencies='["cryptography>=50,<52", "PyYAML>=6.0.3,<7"]',
        source=source,
    )
    assert data_boundary_errors(root) == [
        f"network-capable import '{module}' in local-only core: "
        "src/rigor_foundry/subsystem/core.py"
    ]


def test_a_module_that_does_not_parse_is_refused_without_a_network_name(tmp_path: Path) -> None:
    """A text that nobody could read has not passed."""
    root = _repository(
        tmp_path / "repository",
        dependencies='["cryptography>=50,<52", "PyYAML>=6.0.3,<7"]',
        source="def broken(:\n",
    )
    with pytest.raises(SyntaxError):
        data_boundary_errors(root)


def test_data_boundary_rejects_dependencies_and_network_clients(tmp_path: Path) -> None:
    """Both packaging drift and direct network imports are explicit failures."""
    root = _repository(
        tmp_path / "repository",
        dependencies='["requests>=2"]',
        source="import socket\nfrom urllib import request\n",
    )
    assert data_boundary_errors(root) == [
        "project.dependencies must equal the approved local-only runtime dependency set",
        "network-capable import 'socket' in local-only core: src/rigor_foundry/subsystem/core.py",
        "network-capable import 'urllib' in local-only core: src/rigor_foundry/subsystem/core.py",
    ]


@pytest.mark.parametrize(
    "source",
    [
        "import urllib.parse\n",
        "import urllib.parse as parsing\n",
        "from urllib import parse\n",
        "from urllib import parse as parsing\n",
        "from urllib.parse import urlsplit\n",
        "from urllib.parse import urlsplit as split, quote\n",
        "from urllib.parse import SplitResult, ParseResultBytes\n",
        "from . import local_helper\n",
    ],
)
def test_data_boundary_accepts_explicit_url_parsing_imports(tmp_path: Path, source: str) -> None:
    """Explicit pure parsing imports remain permitted through the repository API."""
    root = _repository(
        tmp_path / "repository",
        dependencies='["cryptography>=50,<52", "PyYAML>=6.0.3,<7"]',
        source=source,
    )
    assert data_boundary_errors(root) == []


@pytest.mark.parametrize(
    ("source", "module"),
    [
        ("import urllib\n", "urllib"),
        ("import urllib.request as parsing\n", "urllib"),
        ("import urllib.parse, urllib.request\n", "urllib"),
        ("import urllib.parse.request\n", "urllib"),
        ("from urllib import parse, request\n", "urllib"),
        ("from urllib import request as parse\n", "urllib"),
        ("from urllib import unknown\n", "urllib"),
        ("from urllib import *\n", "urllib"),
        ("from urllib.request import urlopen\n", "urllib"),
        ("from urllib.parse import *\n", "urllib"),
        ("from urllib.parse import unknown\n", "urllib"),
        ("from urllib.parse import urlsplit, __builtins__\n", "urllib"),
        ("from .urllib import parse\n", "urllib"),
        ("from .urllib.parse import urlsplit\n", "urllib"),
        ("from . import urllib as parsing\n", "urllib"),
        ("from .. import socket\n", "socket"),
        ("if False:\n    import urllib.request\n", "urllib"),
        ("def deferred():\n    from urllib import request\n", "urllib"),
    ],
)
def test_parser_exception_refuses_root_mixed_unknown_and_relative_imports(
    tmp_path: Path, source: str, module: str
) -> None:
    """Parser enrollment cannot admit clients through aliases or another AST shape."""
    root = _repository(
        tmp_path / "repository",
        dependencies='["cryptography>=50,<52", "PyYAML>=6.0.3,<7"]',
        source=source,
    )
    assert data_boundary_errors(root) == [
        f"network-capable import {module!r} in local-only core: src/rigor_foundry/subsystem/core.py"
    ]


def test_data_boundary_cli_accepts_explicit_parser_import_in_current_core() -> None:
    """The actual module command accepts the enrolled parser and emits fixed status."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_data_boundary"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 0, (completed.stdout, completed.stderr)
    assert completed.stdout == "Data-boundary guard passed\n"
    assert completed.stderr == ""
