# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the link check
"""Run the pinned Lychee over real repositories and a real server on this machine."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.check_links import link_reports, main
from tools.lint_executables import LYCHEE, default_path

_LYCHEE = default_path(LYCHEE)
_OURS = "https://github.com/anulum/rigor-foundry"


class _Site(BaseHTTPRequestHandler):
    """Answer with the status that the address names."""

    def do_GET(self) -> None:
        """Send the status and no body; one that leads elsewhere names a page that is there."""
        self.send_response(int(self.path.strip("/")))
        if self.path.startswith("/3"):
            self.send_header("Location", "/200")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        """Keep the test's output free of the requests.

        Parameters
        ----------
        format : str
            The unused message.
        *args : object
            Its unused values.
        """


@contextmanager
def _site() -> Iterator[str]:
    """Serve on a free port of this machine and yield the address."""
    with ThreadingHTTPServer(("127.0.0.1", 0), _Site) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def _repository(path: Path, **pages: str) -> Path:
    """Commit the pages, whose names stand for ``NAME.md``, and return the repository."""
    repository = GitRepository.create(path)
    for name, text in pages.items():
        repository.write_text(f"{name}.md", text)
    repository.commit()
    return repository.root


def test_every_link_of_this_repository_holds() -> None:
    """The pages of this repository name files and headings that are there."""
    assert link_reports(_LYCHEE) == ()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[a](docs/b.md) [b](docs/b.md#second-part) [c](#top)\n", None),
        ("[a](docs/none.md)\n", "3:1: docs/none.md: File not found"),
        ("[a](docs/b.md#third)\n", "3:1: docs/b.md#third: Cannot find fragment"),
        ("[a](#bottom)\n", "3:1: a.md#bottom: Cannot find fragment"),
        ("[a][gone]\n\n[gone]: docs/none.md\n", "3:1: docs/none.md: File not found"),
        ('<a href="docs/none.md">a</a>\n', "3:10: docs/none.md: File not found"),
        ("[a](/docs/b.md) [b](/none.md)\n", "3:17: none.md: File not found"),
        (f"[a]({_OURS}/blob/main/docs/b.md) [b]({_OURS}/tree/main/docs)\n", None),
        (f"[a]({_OURS}/blob/main/docs/none.md)\n", "3:1: docs/none.md: File not found"),
        (
            "[a](https://raw.githubusercontent.com/anulum/rigor-foundry/main/none.py)\n",
            "3:1: none.py: File not found",
        ),
        ("`[a](docs/none.md)`\n\n```\n[b](docs/none.md)\n```\n", None),
        ("[a](https://example.invalid/none) <mailto:nobody@example.invalid>\n", None),
    ],
)
def test_a_local_link_needs_its_file_and_its_heading(
    tmp_path: Path, text: str, expected: str | None
) -> None:
    """A link to a file or heading that is absent is named with its page and place.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    text : str
        What the page says below its title.
    expected : str | None
        How the one report goes on after the page's name; None when every link holds.
    """
    root = _repository(
        tmp_path / "a b", **{"a": f"# Top\n\n{text}", "docs/b": "# B\n\n## Second part\n"}
    )
    reports = link_reports(_LYCHEE, root)
    if expected is None:
        assert reports == ()
    else:
        (report,) = reports
        assert report.startswith(f"a.md:{expected}")


def test_a_page_that_is_not_read_is_reported(tmp_path: Path) -> None:
    """A repository without a page and a page whose name is a pattern do not pass."""
    assert link_reports(_LYCHEE, _repository(tmp_path / "pattern", **{"a[1]": "# A\n"})) == (
        "Lychee did not read every page: [WARN] a[1].md: No files found for this input source",
    )
    empty = GitRepository.create(tmp_path / "empty")
    empty.write_text("a.txt", "[a](none.md)\n")
    empty.commit()
    assert link_reports(_LYCHEE, empty.root) == ("no Markdown page was found to check",)


def test_a_hint_beside_a_warning_hides_nothing(tmp_path: Path) -> None:
    """A page that was not read is reported when an address of another page leads elsewhere."""
    with _site() as address:
        root = _repository(tmp_path / "both", **{"a": f"[a]({address}/301)\n", "b[1]": "# B\n"})
        assert link_reports(_LYCHEE, root, online=True) == (
            "Lychee did not read every page: [WARN] b[1].md: No files found for this input source",
        )


def test_nothing_in_the_repository_lowers_the_check(tmp_path: Path) -> None:
    """Lychee's own settings files beside the pages have no effect."""
    repository = GitRepository.create(tmp_path / "settings")
    repository.write_text("a.md", "# A\n\n[a](none.md)\n")
    repository.write_text("lychee.toml", 'exclude = [".*"]\n')
    repository.write_text(".lycheeignore", ".*\n")
    repository.commit()
    (report,) = link_reports(_LYCHEE, repository.root)
    assert report.startswith("a.md:3:1: none.md: File not found")


def test_only_the_online_check_asks_other_sites(tmp_path: Path) -> None:
    """An address without its page is found online.

    One that refuses programs is accepted, and so is one that leads to another. Lychee gives a
    hint about the second, which is no finding.
    """
    with _site() as address:
        page = (
            f"# A\n\n[a]({address}/200) [b]({address}/403) [c]({address}/429)"
            f" [f]({address}/301) [g]({address}/308)\n"
        )
        good = _repository(tmp_path / "good", a=page)
        assert link_reports(_LYCHEE, good, online=True) == ()
        bad = _repository(tmp_path / "bad", a=f"{page}\n[d]({address}/404) [e](none.md)\n")
        (local,) = link_reports(_LYCHEE, bad)
        assert "none.md: File not found" in local
        first, second = sorted(link_reports(_LYCHEE, bad, online=True))
    assert first == f"a.md:5:1: {address}/404: Rejected status code: 404 Not Found"
    assert second == local


def test_the_command_reports_the_links_and_refuses_another_lychee(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command ends with 1 for a broken link, another executable and no repository.

    Parameters
    ----------
    tmp_path : Path
        Where the repositories are.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    good = _repository(tmp_path / "good", a="# A\n\n[a](a.md)\n")
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_links", "--root", str(good)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.stdout == "Every link of the Markdown pages holds\n"
    assert main(["--root", str(good)]) == 0
    assert capsys.readouterr().out == completed.stdout
    bad = _repository(tmp_path / "bad", a="# A\n\n[a](b.md)\n")
    assert main(["--root", str(bad)]) == 1
    assert capsys.readouterr().err.startswith("a.md:3:1: b.md: File not found")
    other = tmp_path / "lychee"
    other.write_bytes(b"#!/bin/sh\n")
    assert main(["--root", str(good), "--lychee", str(other)]) == 1
    assert "pinned" in capsys.readouterr().err
    (tmp_path / "plain").mkdir()
    assert main(["--root", str(tmp_path / "plain")]) == 1
    assert "not a git repository" in capsys.readouterr().err
