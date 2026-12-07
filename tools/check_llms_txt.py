# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — llms.txt documentation index guard
"""Render and check ``docs/llms.txt``, the documentation index for language models."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

import yaml

from tools._repository import ROOT, redacted_guard_exit_code

LLMS_PATH = Path("docs/llms.txt")


def page_url(site_url: str, page: str) -> str:
    """Return the published URL of one navigation page under directory URLs.

    Parameters
    ----------
    site_url:
        Site root, ending in ``/``.
    page:
        Navigation target relative to ``docs/``, ending in ``.md``.

    Returns
    -------
    str
        ``site_url`` for the root index page, the directory URL for a nested index
        page, and otherwise the page path without ``.md`` followed by ``/``.

    Raises
    ------
    ValueError
        If ``page`` is not a Markdown path.
    """
    if not page.endswith(".md"):
        raise ValueError("navigation target is not a Markdown page")
    stem = page.removesuffix(".md")
    if stem == "index":
        return site_url
    if stem.endswith("/index"):
        return f"{site_url}{stem.removesuffix('index')}"
    return f"{site_url}{stem}/"


def render(config_text: str) -> str:
    """Render ``llms.txt`` from the text of ``mkdocs.yml``.

    Parameters
    ----------
    config_text:
        The MkDocs configuration as text.

    Returns
    -------
    str
        The llms.txt document: title, summary, provenance note and one link per
        navigation page, in navigation order.

    Raises
    ------
    ValueError
        If the configuration is not a mapping, lacks a site name, description or
        URL, has a site URL without a trailing ``/``, or has an empty or nested
        navigation.
    """
    config = yaml.safe_load(config_text)
    if not isinstance(config, dict):
        raise ValueError("mkdocs.yml must be a mapping")
    name = config.get("site_name")
    description = config.get("site_description")
    site_url = config.get("site_url")
    if not (isinstance(name, str) and isinstance(description, str) and isinstance(site_url, str)):
        raise ValueError("mkdocs.yml needs site_name, site_description and site_url")
    if not site_url.endswith("/"):
        raise ValueError("site_url must end with '/'")
    navigation = config.get("nav")
    if not isinstance(navigation, list) or not navigation:
        raise ValueError("mkdocs.yml needs a non-empty navigation list")
    lines = [
        f"# {name}",
        "",
        f"> {description}",
        "",
        "This index lists every page of the published documentation. It is generated",
        "from mkdocs.yml by tools/check_llms_txt.py; change the navigation, not this file.",
        "",
        "## Documentation",
        "",
    ]
    for entry in navigation:
        if not (isinstance(entry, dict) and len(entry) == 1):
            raise ValueError("each navigation entry must map one title to one page")
        ((title, page),) = entry.items()
        if not (isinstance(title, str) and isinstance(page, str)):
            raise ValueError("navigation sections are not supported by this index")
        lines.append(f"- [{title}]({page_url(site_url, page)})")
    return "\n".join(lines) + "\n"


def llms_errors(root: Path = ROOT) -> list[str]:
    """Return why the committed index differs from the navigation, if it does.

    Parameters
    ----------
    root:
        Repository containing ``mkdocs.yml`` and ``docs/llms.txt``.

    Returns
    -------
    list[str]
        Empty when ``docs/llms.txt`` equals the rendered index.

    Raises
    ------
    OSError
        If ``mkdocs.yml`` cannot be read.
    ValueError
        If the navigation cannot be rendered.
    """
    expected = render((root / "mkdocs.yml").read_text(encoding="utf-8"))
    path = root / LLMS_PATH
    if not path.is_file():
        return [f"{LLMS_PATH} is missing"]
    if path.read_text(encoding="utf-8") != expected:
        return [f"{LLMS_PATH} differs from the mkdocs.yml navigation"]
    return []


def main(argv: Sequence[str] | None = None, root: Path = ROOT) -> int:
    """Check ``docs/llms.txt``, or rewrite it with ``--write``.

    Parameters
    ----------
    argv:
        Command-line arguments; ``None`` reads ``sys.argv``.
    root:
        Repository root.

    Returns
    -------
    int
        Zero when the index is current or was written; one otherwise.
    """
    parser = argparse.ArgumentParser(description="Check or write docs/llms.txt from mkdocs.yml.")
    parser.add_argument(
        "--write", action="store_true", help="rewrite docs/llms.txt from mkdocs.yml"
    )
    arguments = parser.parse_args(argv)
    if arguments.write:
        (root / LLMS_PATH).write_text(
            render((root / "mkdocs.yml").read_text(encoding="utf-8")), encoding="utf-8"
        )
        print(f"wrote {LLMS_PATH}")
        return 0
    return redacted_guard_exit_code("llms.txt guard", lambda: llms_errors(root))


if __name__ == "__main__":
    raise SystemExit(main())
