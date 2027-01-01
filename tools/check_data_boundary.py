# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Local-only data-boundary guard
"""Reject undeclared runtime dependencies and network clients in the core package."""

from __future__ import annotations

import ast
import tomllib
from collections.abc import Iterator
from pathlib import Path

from tools._repository import ROOT, redacted_guard_exit_code

_NETWORK_MODULES = frozenset(
    {
        "_socket",
        "_ssl",
        "aiohttp",
        "asyncio",
        "ftplib",
        "http",
        "httpx",
        "imaplib",
        "nntplib",
        "poplib",
        "requests",
        "smtplib",
        "socket",
        "socketserver",
        "ssl",
        "telnetlib",
        "urllib",
        "urllib3",
        "webbrowser",
        "websockets",
        "wsgiref",
        "xmlrpc",
    }
)
_ALLOWED_RUNTIME_DEPENDENCIES = ("cryptography>=50,<52", "PyYAML>=6.0.3,<7")
_URL_PARSING_NAMES = frozenset(
    {
        "urlparse",
        "urlunparse",
        "urlsplit",
        "urlunsplit",
        "urljoin",
        "urldefrag",
        "urlencode",
        "parse_qs",
        "parse_qsl",
        "quote",
        "quote_plus",
        "quote_from_bytes",
        "unquote",
        "unquote_plus",
        "unquote_to_bytes",
        "DefragResult",
        "ParseResult",
        "SplitResult",
        "DefragResultBytes",
        "ParseResultBytes",
        "SplitResultBytes",
    }
)


def _statements(tree: ast.Module) -> Iterator[ast.AST]:
    """Yield every statement of a module at any depth, without the expressions.

    An import is a statement, and most of the nodes of a module belong to expressions.
    """
    waiting: list[ast.AST] = [tree]
    while waiting:
        node = waiting.pop()
        yield node
        for field in ("body", "orelse", "finalbody", "handlers", "cases"):
            waiting += getattr(node, field, ())


def _imported_network_modules(path: Path) -> tuple[str, ...]:
    """Return network-capable top-level imports in one Python module."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in _statements(tree):
        names: tuple[str, ...] = ()
        if isinstance(node, ast.Import):
            names = tuple(alias.name for alias in node.names if alias.name != "urllib.parse")
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and (
                (
                    node.module == "urllib.parse"
                    and all(alias.name in _URL_PARSING_NAMES for alias in node.names)
                )
                or (node.module == "urllib" and all(alias.name == "parse" for alias in node.names))
            ):
                continue
            names = (
                (node.module,)
                if node.module is not None
                else tuple(alias.name for alias in node.names)
            )
        modules.update(
            name.split(".", maxsplit=1)[0]
            for name in names
            if name.split(".", maxsplit=1)[0] in _NETWORK_MODULES
        )
    return tuple(sorted(modules))


def data_boundary_errors(root: Path = ROOT) -> list[str]:
    """Return violations of the fixed-dependency, local-only core contract."""
    errors: list[str] = []
    with (root / "pyproject.toml").open("rb") as stream:
        configuration = tomllib.load(stream)
    project = configuration.get("project")
    dependencies = project.get("dependencies") if isinstance(project, dict) else None
    if dependencies != list(_ALLOWED_RUNTIME_DEPENDENCIES):
        errors.append(
            "project.dependencies must equal the approved local-only runtime dependency set"
        )

    package = root / "src" / "rigor_foundry"
    for path in sorted(package.rglob("*.py")):
        for module in _imported_network_modules(path):
            relative = path.relative_to(root).as_posix()
            errors.append(f"network-capable import {module!r} in local-only core: {relative}")
    return errors


def main() -> int:
    """Validate the local-only core data boundary and return a process exit code."""
    return redacted_guard_exit_code("Data-boundary guard", data_boundary_errors)


if __name__ == "__main__":
    raise SystemExit(main())
