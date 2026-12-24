# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the accessibility check
"""Load small sites in the real Chrome of the machine and judge them with axe-core."""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.check_accessibility import CHROME, BrowserError, instrument, main, site_reports
from tools.lint_executables import AXE, default_path

_AXE = default_path(AXE).resolve()


def _page(head: str = "", body: str = "") -> str:
    """Return a page that is accessible but for what is added."""
    return (
        f'<!doctype html><html lang="en"><head><title>t</title>{head}</head>'
        f"<body><main><h1>t</h1>{body}</main></body></html>"
    )


def _site(place: Path, **pages: str) -> Path:
    """Write the pages, named by path, and return the site."""
    for name, text in pages.items():
        path = place / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return place


def test_every_fault_of_every_page_is_named(tmp_path: Path) -> None:
    """A violation, a remote request and an absent stylesheet are reported by page.

    The path of the site is longer than Chrome's socket may be. The site itself is not
    changed, and the 404 page finds the files that it names from the root of the server.
    """
    pages = {
        "index.html": _page(),
        "404.html": _page('<link rel="stylesheet" href="/rigor-foundry/assets/a.css">'),
        "assets/a.css": "h1 { color: black; }\n",
        "image/index.html": _page(body='<img src="../assets/a.css"><p>a--b</p>'),
        "remote/index.html": _page(body='<img alt="a" src="https://example.invalid/a.png">'),
        "sheet/index.html": _page('<link rel="stylesheet" href="none.css">'),
    }
    site = _site(tmp_path / ("long-" * 30), **pages)
    assert site_reports(CHROME, _AXE, site) == (
        "image/index.html: image-alt: img",
        "remote/index.html: asks for https://example.invalid/a.png",
        "sheet/index.html: the stylesheet none.css does not load",
    )
    assert {name: (site / name).read_text(encoding="utf-8") for name in pages} == pages


def test_the_result_of_a_page_cannot_be_cut_short_by_its_text(tmp_path: Path) -> None:
    """A selector that holds the end of a comment stays a part of the result."""
    body = '<img id="a--&gt;b" src="data:,">'
    (report,) = site_reports(CHROME, _AXE, _site(tmp_path, **{"index.html": _page(body=body)}))
    assert report.startswith("index.html: image-alt: #a--")


@pytest.mark.parametrize("text", ["<p>a</p>", _page() + "</body>", "<head><head></body>"])
def test_a_page_without_one_head_and_one_body_is_refused(tmp_path: Path, text: str) -> None:
    """A page that cannot take the runner is an error, never a pass.

    Parameters
    ----------
    tmp_path : Path
        Where the page is.
    text : str
        Its text.
    """
    page = _site(tmp_path, **{"a.html": text}) / "a.html"
    with pytest.raises(BrowserError, match=r"a\.html has not one <head> and one </body>"):
        instrument(page, _AXE)
    assert page.read_text(encoding="utf-8") == text


def test_a_script_that_judges_nothing_is_refused(tmp_path: Path) -> None:
    """Without a result, and with one that lacks the planted faults, no page can pass."""
    site = _site(tmp_path / "site", **{"index.html": _page()})
    silent = tmp_path / "silent.js"
    silent.write_text("", encoding="utf-8")
    with pytest.raises(BrowserError, match=r"planted\.html: axe-core left no result in 3"):
        site_reports(CHROME, silent, site)
    blind = tmp_path / "blind.js"
    blind.write_text(
        "var axe = {run: function () { return Promise.resolve({violations: []}); }};",
        encoding="utf-8",
    )
    with pytest.raises(BrowserError, match="does not report the two planted faults"):
        site_reports(CHROME, blind, site)


def test_the_command_reports_a_fault_and_refuses_what_it_cannot_judge(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command ends with 1 for a fault, no page, another script and no browser.

    Parameters
    ----------
    tmp_path : Path
        Where the sites are.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    good = _site(tmp_path / "good", **{"index.html": _page()})
    assert main(["--site", str(good)]) == 0
    assert capsys.readouterr().out == "Every page of the site is accessible\n"
    bad = _site(tmp_path / "bad", **{"index.html": _page(body='<img src="data:,">')})
    assert main(["--site", str(bad)]) == 1
    assert capsys.readouterr().err == "index.html: image-alt: img\n"
    assert main(["--site", str(tmp_path / "none")]) == 1
    assert "holds no page to check" in capsys.readouterr().err
    other = tmp_path / "axe.min.js"
    other.write_text("", encoding="utf-8")
    assert main(["--site", str(good), "--axe", str(other)]) == 1
    assert "is not the pinned axe.min.js 4.14.1" in capsys.readouterr().err
    assert main(["--site", str(good), "--chrome", str(tmp_path / "none")]) == 1
    assert "No such file or directory" in capsys.readouterr().err
    assert main(["--site", str(good), "--chrome", "/bin/false"]) == 1
    assert "planted.html: the browser failed" in capsys.readouterr().err
