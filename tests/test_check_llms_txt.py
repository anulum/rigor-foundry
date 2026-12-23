# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — llms.txt documentation index guard tests
"""Verify that docs/llms.txt is rendered from, and stays equal to, the MkDocs navigation."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_llms_txt import LLMS_PATH, llms_errors, main, page_url, render

SITE = "https://example.org/site/"
CONFIG = (
    "site_name: Example\n"
    "site_description: An example site\n"
    f"site_url: {SITE}\n"
    "nav:\n"
    "  - Home: index.md\n"
    "  - Guide: guide.md\n"
    "  - Decision: adr/0001-choice.md\n"
    "  - Reference: reference/index.md\n"
)


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """Copy the real navigation and index into an isolated repository."""
    root = tmp_path / "repository"
    for relative in ("mkdocs.yml", str(LLMS_PATH)):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    return root


def test_committed_index_matches_the_navigation() -> None:
    """The committed docs/llms.txt is the current rendering of mkdocs.yml."""
    assert llms_errors() == []


@pytest.mark.parametrize(
    ("page", "url"),
    (
        ("index.md", SITE),
        ("guide.md", f"{SITE}guide/"),
        ("adr/0001-choice.md", f"{SITE}adr/0001-choice/"),
        ("reference/index.md", f"{SITE}reference/"),
    ),
)
def test_page_url_follows_directory_urls(page: str, url: str) -> None:
    """Root and nested index pages map to directories; other pages gain a trailing slash."""
    assert page_url(SITE, page) == url


def test_page_url_rejects_non_markdown_targets() -> None:
    """Only Markdown pages appear in the navigation index."""
    with pytest.raises(ValueError, match="not a Markdown page"):
        page_url(SITE, "assets/logo.png")


def test_render_lists_every_page_in_navigation_order() -> None:
    """The index has the title, the summary and one link per page, in order."""
    assert render(CONFIG).splitlines() == [
        "# Example",
        "",
        "> An example site",
        "",
        "This index lists every page of the published documentation. It is generated",
        "from mkdocs.yml by tools/check_llms_txt.py; change the navigation, not this file.",
        "",
        "## Documentation",
        "",
        f"- [Home]({SITE})",
        f"- [Guide]({SITE}guide/)",
        f"- [Decision]({SITE}adr/0001-choice/)",
        f"- [Reference]({SITE}reference/)",
    ]


@pytest.mark.parametrize(
    ("config", "message"),
    (
        ("- not a mapping\n", "must be a mapping"),
        (CONFIG.replace("site_name: Example\n", ""), "needs site_name"),
        (CONFIG.replace("site_description: An example site\n", ""), "needs site_name"),
        (CONFIG.replace(f"site_url: {SITE}\n", ""), "needs site_name"),
        (
            CONFIG.replace(f"site_url: {SITE}", "site_url: https://example.org/site"),
            "must end with",
        ),
        (CONFIG.split("nav:")[0] + "nav: []\n", "non-empty navigation"),
        (CONFIG.split("nav:")[0], "non-empty navigation"),
        (CONFIG + "  - Plain entry.md\n", "one title to one page"),
        (CONFIG + "  - {A: a.md, B: b.md}\n", "one title to one page"),
        (CONFIG + "  - Section:\n      - Inner: inner.md\n", "sections are not supported"),
    ),
)
def test_render_rejects_unsupported_configuration(config: str, message: str) -> None:
    """Missing site identity, a bad site URL and unsupported navigation shapes fail loudly."""
    with pytest.raises(ValueError, match=message):
        render(config)


def test_drift_and_absence_are_reported(repository: Path) -> None:
    """An edited navigation or a deleted index no longer matches."""
    config = repository / "mkdocs.yml"
    config.write_text(
        config.read_text(encoding="utf-8").replace("- Home: index.md", "- Start: index.md", 1),
        encoding="utf-8",
    )
    assert llms_errors(repository) == [f"{LLMS_PATH} differs from the mkdocs.yml navigation"]
    (repository / LLMS_PATH).unlink()
    assert llms_errors(repository) == [f"{LLMS_PATH} is missing"]


def test_cli_checks_and_rewrites_the_index(
    repository: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Check mode reports drift with a fixed message; write mode restores the index."""
    assert main([], root=repository) == 0
    (repository / LLMS_PATH).write_text("stale\n", encoding="utf-8")
    assert main([], root=repository) == 1
    assert "llms.txt guard failed" in capsys.readouterr().out
    assert main(["--write"], root=repository) == 0
    assert capsys.readouterr().out == f"wrote {LLMS_PATH}\n"
    assert llms_errors(repository) == []


def test_module_command_accepts_the_canonical_repository() -> None:
    """The enrolled module command succeeds on this repository with fixed output."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_llms_txt"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )

    assert completed.returncode == 0
    assert completed.stdout == "llms.txt guard passed\n"
    assert completed.stderr == ""
