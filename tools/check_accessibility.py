# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — accessibility of the documentation site
"""Check every page of the built site against WCAG 2.2 A and AA with axe-core in Chrome.

Each page of a copy of the site gets the pinned axe-core and a small runner. The Chrome of
the machine loads the page with every host name unresolvable and prints it, and the runner
leaves its result there as a comment. A violation of any impact fails. So does a page that
asks for something from another site, or whose stylesheet does not load, because axe-core
would then judge the look of the browser and not the one of the site.

A page with two planted faults comes first. A browser that does not report both could let
every page pass.

The method, the runner and the planted page come from PROBANTIA's ``check_accessibility.py``
and keep its licence.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Final

from tools._repository import ROOT
from tools.command_limit import COMMAND_SECONDS
from tools.lint_executables import AXE, default_path, verify_installed

CHROME: Final = Path("/usr/bin/google-chrome")
SITE_PATH: Final = "/rigor-foundry/"
"""Where the published site lies on its server; its 404 page names its files from there."""
_TAGS: Final = ("wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa")
_ATTEMPTS: Final = 3
_AT_ONCE: Final = 4
_LISTENER: Final = (
    "window.unloaded=[];window.addEventListener('error',function(e){var t=e.target;"
    "if(t instanceof HTMLLinkElement&&t.relList.contains('stylesheet'))"
    "{window.unloaded.push(t.getAttribute('href'));}},true);"
)
"""The first script of a page. Chrome keeps an empty sheet for a stylesheet that is absent,
so only the error event tells of it; that event does not bubble and has to be captured."""
_RUNNER: Final = (
    "function leave(text){document.documentElement.appendChild(document.createComment(text));}"
    "function go(){axe.run(document,{runOnly:{type:'tag',values:"
    + json.dumps(_TAGS)
    + "}}).then(function(r){"
    "var remote=performance.getEntriesByType('resource').map(function(e){return e.name;})"
    ".filter(function(n){return n.indexOf('file:')!==0;});"
    "leave('AXE-RESULT '+JSON.stringify({remote:remote,unloaded:window.unloaded,"
    "violations:r.violations.map(function(v){return {id:v.id,"
    "targets:v.nodes.map(function(n){return n.target.join(' ');})};})})"
    ".replace(/-/g,'\\\\u002d'));});}"
    "window.addEventListener('load',function(){setTimeout(go,1000);});"
)
"""Starts one second after the page has loaded, because the scripts of the theme still change
the page before. A hyphen is escaped, so no text can end the comment."""
_RESULT: Final = re.compile(r"<!--AXE-RESULT (.*?)-->", re.DOTALL)
_PLANTED: Final = (
    '<!doctype html><html lang="en"><head><title>planted</title>'
    '<link rel="stylesheet" href="absent.css"></head>'
    '<body><main><h1>planted</h1><img src="absent.png"></main></body></html>'
)
_PLANTED_REPORTS: Final = [
    "planted.html: the stylesheet absent.css does not load",
    "planted.html: image-alt: img",
]


class BrowserError(RuntimeError):
    """The browser gave no result that could be judged."""


def instrument(page: Path, axe: Path) -> None:
    """Put the listener, axe-core and the runner into one page of the copy.

    Parameters
    ----------
    page : Path
        The page, which is changed.
    axe : Path
        The axe-core script.

    Raises
    ------
    BrowserError
        When the page has not exactly one head and one end of its body.
    """
    text = page.read_text(encoding="utf-8")
    if text.count("<head>") != 1 or text.count("</body>") != 1:
        raise BrowserError(f"{page.name} has not one <head> and one </body>")
    if page.name == "404.html":
        text = re.sub(rf'((?:href|src)="){re.escape(SITE_PATH)}', r"\1./", text)
    scripts = f'<script src="{axe.as_uri()}"></script><script>{_RUNNER}</script></body>'
    text = text.replace("<head>", f"<head><script>{_LISTENER}</script>")
    page.write_text(text.replace("</body>", scripts), encoding="utf-8")


def page_reports(chrome: Path, page: Path, name: str, profile: Path) -> list[str]:
    """Load one page and return what is wrong with it.

    Parameters
    ----------
    chrome : Path
        The browser.
    page : Path
        The page, with the runner in it.
    name : str
        How the reports call it.
    profile : Path
        A new directory for the browser's own files.

    Returns
    -------
    list[str]
        One report for each request to another site, each absent stylesheet and each
        violation; empty for a good page.

    Raises
    ------
    BrowserError
        When the browser fails, or leaves no result in three attempts.
    """
    profile.mkdir()
    # Chrome makes a socket below TMPDIR, whose path may have 107 bytes: a relative one fits.
    environment = {"HOME": str(profile), "PATH": "/usr/bin:/bin", "TMPDIR": "."}
    command = [str(chrome), "--headless=new", "--disable-gpu", "--no-first-run"]
    command += [f"--user-data-dir={profile}", "--host-resolver-rules=MAP * ~NOTFOUND"]
    command += ["--virtual-time-budget=60000", "--dump-dom", page.as_uri()]
    for _ in range(_ATTEMPTS):
        completed = subprocess.run(
            command,
            cwd=profile,
            env=environment,
            check=False,
            capture_output=True,
            encoding="utf-8",
            timeout=COMMAND_SECONDS,
        )
        if completed.returncode != 0:
            raise BrowserError(f"{name}: the browser failed: {completed.stderr[-2000:].strip()}")
        if match := _RESULT.search(completed.stdout):
            result = json.loads(match[1])
            return [
                *(f"{name}: asks for {address}" for address in result["remote"]),
                *(f"{name}: the stylesheet {sheet} does not load" for sheet in result["unloaded"]),
                *(
                    f"{name}: {violation['id']}: {', '.join(violation['targets'])}"
                    for violation in result["violations"]
                ),
            ]
    raise BrowserError(f"{name}: axe-core left no result in {_ATTEMPTS} attempts")


def site_reports(chrome: Path, axe: Path, site: Path) -> tuple[str, ...]:
    """Return everything that is wrong with the pages of a built site.

    Parameters
    ----------
    chrome : Path
        The browser.
    axe : Path
        The axe-core script.
    site : Path
        The built site.

    Returns
    -------
    tuple[str, ...]
        The reports, in the order of the pages; empty when every page is accessible.

    Raises
    ------
    BrowserError
        When the browser does not report both planted faults.
    """
    pages = sorted(path.relative_to(site).as_posix() for path in site.rglob("*.html"))
    if not pages:
        return (f"{site} holds no page to check",)
    with tempfile.TemporaryDirectory(prefix="rigor-pages-") as directory:
        place = Path(directory)
        copy = place / "site"
        shutil.copytree(site, copy)
        planted = place / "planted.html"
        planted.write_text(_PLANTED, encoding="utf-8")
        for page in (planted, *(copy / page for page in pages)):
            instrument(page, axe)
        if page_reports(chrome, planted, planted.name, place / "p") != _PLANTED_REPORTS:
            raise BrowserError("the browser does not report the two planted faults")
        with ThreadPoolExecutor(max_workers=_AT_ONCE) as pool:
            reports = pool.map(
                lambda item: page_reports(chrome, copy / item[1], item[1], place / str(item[0])),
                enumerate(pages),
            )
            return tuple(report for page in reports for report in page)


def main(argv: Sequence[str] | None = None) -> int:
    """Check the built documentation site.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        ``[--chrome PATH] [--axe PATH] [--site PATH]``; None reads the process arguments.

    Returns
    -------
    int
        0 when every page is accessible, 1 otherwise.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", type=Path, default=CHROME)
    parser.add_argument("--axe", type=Path, default=default_path(AXE))
    parser.add_argument("--site", type=Path, default=ROOT / "site")
    arguments = parser.parse_args(argv)
    try:
        verify_installed(AXE, arguments.axe)
        reports = site_reports(arguments.chrome, arguments.axe.resolve(), arguments.site.resolve())
    except (OSError, UnicodeError, subprocess.TimeoutExpired, ValueError, BrowserError) as error:
        print(error, file=sys.stderr)
        return 1
    for report in reports:
        print(report, file=sys.stderr)
    if reports:
        return 1
    print("Every page of the site is accessible")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
