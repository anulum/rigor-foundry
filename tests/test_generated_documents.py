# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the rows of the generated documents over releases that the generator made
"""Read the practices page and the topics of repositories that commit a real release."""

from __future__ import annotations

import json
import os
import time
from functools import cache
from pathlib import Path

import pytest
from release_commit_support import (
    REPOSITORY,
    audited_repository,
    commit_documents,
    release_documents,
)
from repository_audit_git_repository import GitRepository

from rigor_foundry.conformance import STATEMENT, Claim, digest, encode
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_repository import (
    RemoteFacts,
    RepoKind,
    Tier0Snapshot,
    read_committed_tree,
)
from rigor_foundry.tier0_rules_p import evaluate_publication_rows
from rigor_foundry.tier0_view import build_view

RUN = f"https://github.com/{REPOSITORY}/actions/runs/7/job/9"
ENFORCED = Claim("Ruff", "enforced in CI", RUN, "ruff")
TYPED = Claim("Mypy", "enforced in CI", RUN, "mypy")
PLANNED = Claim("Fuzzing", "planned", "", "fuzzing")
TOPICS = ("ruff", "mypy")
LINKS = b'[project.urls]\nCompliance = "https://x/C"\nPractices = "https://x/P"\n'


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _row(root: Path, row_id: str, topics: tuple[str, ...] | None = TOPICS) -> str:
    """Return one row of the public repository at ``root``."""
    committed = read_committed_tree(_runner(), root.name, root, RepoKind.FLAGSHIP)
    remote = RemoteFacts(present=True, visibility="public", topics=topics)
    return evaluate_publication_rows(build_view(committed, Tier0Snapshot(remote=remote)))[row_id]


def _release(
    root: Path,
    *practices: Claim,
    files: dict[str, bytes] | None = None,
    rehearsal: bool = False,
) -> tuple[GitRepository, dict[str, bytes]]:
    """Return a repository that commits ``files`` and then the documents of its release."""
    repository, _first = audited_repository(root)
    for name, data in {"pyproject.toml": LINKS, **(files or {})}.items():
        repository.write_bytes(name, data)
    documents = release_documents(repository.commit(), practices=practices, rehearsal=rehearsal)
    commit_documents(repository, documents)
    return repository, documents


def _rebind(documents: dict[str, bytes], name: str, data: bytes, **predicate: object) -> None:
    """Replace a document and let the statement bind it, as somebody without a key could."""
    documents[name] = data
    statement = json.loads(documents[STATEMENT])
    statement["predicate"] |= predicate
    for subject in statement["subject"]:
        subject["digest"]["sha256"] = digest(documents[subject["name"]])
    documents[STATEMENT] = encode(statement)


def test_the_generated_practices_and_topics_are_read_whole(tmp_path: Path) -> None:
    """Both rows hold, also after later work and with a practice that is only planned."""
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, TYPED, PLANNED)
    assert (_row(repository.root, "P09"), _row(repository.root, "P14")) == ("y", "y")
    repository.write_bytes("src/atlas.py", b"VALUE = 2\n")
    repository.write_bytes("README.md", b"# Another README\n")
    repository.commit()
    assert (_row(repository.root, "P09"), _row(repository.root, "P14")) == ("y", "y")


def test_a_changed_page_is_not_the_generated_one(tmp_path: Path) -> None:
    """One word that somebody adds by hand breaks the digest."""
    repository, documents = _release(tmp_path / "atlas", ENFORCED, TYPED)
    repository.write_bytes("PRACTICES.md", documents["PRACTICES.md"] + b"More.\n")
    repository.write_bytes("discoverability.json", documents["discoverability.json"] + b"\n")
    repository.commit()
    assert (_row(repository.root, "P09"), _row(repository.root, "P14")) == ("gap", "gap")


def test_the_documents_of_a_rehearsal_do_not_count(tmp_path: Path) -> None:
    """They say themselves that they prove nothing."""
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, TYPED, rehearsal=True)
    assert (_row(repository.root, "P09"), _row(repository.root, "P14")) == ("gap", "gap")


@pytest.mark.parametrize("statement", [b"", b"[]", b"{}", b'{"predicate": {}}'])
def test_a_malformed_statement_binds_nothing(tmp_path: Path, statement: bytes) -> None:
    """The rows are open then; the audit does not end."""
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, TYPED)
    repository.write_bytes(STATEMENT, statement)
    repository.commit()
    assert (_row(repository.root, "P09"), _row(repository.root, "P14")) == ("gap", "gap")


def test_a_link_is_no_page(tmp_path: Path) -> None:
    """Git keeps the target of a link as its content."""
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, TYPED)
    page = repository.root / "PRACTICES.md"
    page.unlink()
    os.symlink("README.md", page)
    repository.commit()
    assert _row(repository.root, "P09") == "gap"


@pytest.mark.parametrize(
    "evidence",
    [
        "https://github.com/example/atlas/actions",
        "https://github.com/example/other/actions/runs/7/job/9",
        "https://github.com/example/atlas/actions/runs/0/job/9",
        "https://github.com/example/atlas/actions/runs/7",
        f"{RUN}/logs",
        ".github/workflows/ci.yml",
    ],
)
def test_an_enforced_practice_names_its_run(tmp_path: Path, evidence: str) -> None:
    """One practice without a job of this repository is enough to leave the row open."""
    other = Claim("Mypy", "enforced in CI", evidence, "mypy")
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, other)
    assert _row(repository.root, "P09") == "gap"


@pytest.mark.parametrize("field", ["revision", "lock_digest"])
def test_the_page_and_the_statement_name_the_same_release(tmp_path: Path, field: str) -> None:
    """A page from another commit or lock stays open even when the statement binds it."""
    repository, documents = _release(tmp_path / "atlas", ENFORCED)
    length = len(json.loads(documents[STATEMENT])["predicate"][field])
    _rebind(documents, "PRACTICES.md", documents["PRACTICES.md"], **{field: "0" * length})
    commit_documents(repository, documents)
    assert _row(repository.root, "P09") == "gap"


@pytest.mark.parametrize(
    ("topics", "status"),
    [
        (("mypy", "ruff"), "y"),
        (("ruff",), "gap"),
        (("mypy", "ruff", "audit"), "gap"),
        ((), "gap"),
        (None, "check"),
    ],
)
def test_the_topics_are_exactly_the_generated_ones(
    tmp_path: Path, topics: tuple[str, ...] | None, status: str
) -> None:
    """Their order does not count, and topics that nobody read are no gap."""
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, TYPED)
    assert _row(repository.root, "P14", topics) == status


@pytest.mark.parametrize("data", [b"no JSON", b"[]", b"{}", b'{"topics": "ruff"}'])
def test_a_list_of_topics_that_is_none_leaves_the_row_open(tmp_path: Path, data: bytes) -> None:
    """The statement binds the file, but it lists no topics."""
    repository, documents = _release(tmp_path / "atlas", ENFORCED)
    _rebind(documents, "discoverability.json", data)
    commit_documents(repository, documents)
    assert _row(repository.root, "P14", ("ruff",)) == "gap"


def test_the_structured_data_belongs_to_the_release(tmp_path: Path) -> None:
    """Without the file that the statement binds there is nothing to compare a page with."""
    repository, documents = _release(tmp_path / "atlas", ENFORCED, TYPED)
    repository.write_bytes("software.jsonld", documents["software.jsonld"] + b"\n")
    repository.commit()
    assert _row(repository.root, "P14") == "gap"


@pytest.mark.parametrize(
    "rows", [None, [1], [{"name": "Ruff"}], [{**vars(ENFORCED), "status": 1}], [{"x": "y"}]]
)
def test_a_statement_with_malformed_practices_binds_nothing(tmp_path: Path, rows: object) -> None:
    """The practices are read from the statement, so each one needs all of its texts."""
    repository, documents = _release(tmp_path / "atlas", ENFORCED)
    _rebind(documents, "PRACTICES.md", documents["PRACTICES.md"], practices=rows)
    commit_documents(repository, documents)
    assert _row(repository.root, "P09") == "gap"


def test_a_name_cannot_hide_an_enforced_practice(tmp_path: Path) -> None:
    """A bar in a name breaks the table of the page, and the statement still has the row."""
    hidden = Claim("Mypy | strict", "enforced in CI", "docs/typing.md", "mypy")
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, hidden)
    assert _row(repository.root, "P09") == "gap"


def test_no_generated_topic_is_no_answer(tmp_path: Path) -> None:
    """A release without a tested standard or an enforced practice has no topic to show."""
    repository, _documents = _release(tmp_path / "atlas", PLANNED)
    assert _row(repository.root, "P14", ()) == "gap"


@pytest.mark.parametrize("line", LINKS.splitlines(keepends=True)[1:])
def test_the_package_links_both_pages(tmp_path: Path, line: bytes) -> None:
    """One link is not enough."""
    files = {"pyproject.toml": LINKS.replace(line, b"")}
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, TYPED, files=files)
    assert _row(repository.root, "P14") == "gap"


def _site_row(root: Path, files: dict[str, bytes], page: str, block: bytes = b"") -> str:
    """Return P14 of a release whose site shows ``block``, or else the generated data."""
    repository, documents = _release(root, ENFORCED, TYPED, files=files)
    data = block or documents["software.jsonld"]
    script = b'<head><script type="application/ld+json">' + data + b"</script></head>\n"
    repository.write_bytes(page, script)
    repository.commit()
    return _row(repository.root, "P14")


@pytest.mark.parametrize(
    ("files", "page", "status"),
    [
        ({"mkdocs.yml": b"site_name: Atlas\n"}, "docs/index.md", "y"),
        ({"mkdocs.yml": b"docs_dir: 'handbook'\n"}, "handbook/a/index.html", "y"),
        ({"mkdocs.yml": b"docs_dir: handbook\n"}, "docs/index.md", "check"),
        ({"mkdocs.yml": b"theme:\n  custom_dir: overrides\n"}, "overrides/main.html", "y"),
        ({"mkdocs.yml": b"site_name: Atlas\n"}, "overrides/main.html", "check"),
        ({"mkdocs.yml": b"site_name: Atlas\n"}, "docs/index.txt", "check"),
        ({"mkdocs.yml": b"site_name: Atlas\n"}, "docs-old/index.md", "check"),
        ({"web/mkdocs.yaml": b"docs_dir: ./pages\n"}, "web/pages/index.md", "y"),
        ({"zensical.toml": b'[project]\nsite_name = "Atlas"\n'}, "docs/index.md", "y"),
        ({"zensical.toml": b'[project]\ndocs_dir = "handbook"\n'}, "handbook/a.md", "y"),
        ({"zensical.toml": b'[project]\ndocs_dir = "handbook"\n'}, "docs/index.md", "check"),
        ({"zensical.toml": b'[project.theme]\ncustom_dir = "own"\n'}, "own/main.html", "y"),
        ({"docs/source/conf.py": b"project = 'x'\n"}, "docs/source/_templates/a.html", "y"),
        ({"docs/source/conf.py": b"project = 'x'\n"}, "docs/index.html", "check"),
        ({}, "docs/index.md", "y"),
    ],
)
def test_only_a_page_of_the_site_shows_its_structured_data(
    tmp_path: Path, files: dict[str, bytes], page: str, status: str
) -> None:
    """The configuration names the folders; a repository without a site needs no page."""
    assert _site_row(tmp_path / "atlas", files, page) == status


@pytest.mark.parametrize("block", [b"{}", b"[]", b'{"@type": "Person"}', b"{{ data }}"])
def test_other_structured_data_is_not_the_generated_one(tmp_path: Path, block: bytes) -> None:
    """Any other block leaves the row at ``check``: the site may still add the right one."""
    site = {"mkdocs.yml": b"site_name: Atlas\n"}
    assert _site_row(tmp_path / "atlas", site, "docs/index.md", block) == "check"


def test_another_script_is_no_structured_data(tmp_path: Path) -> None:
    """The type of the script counts, and the next one on the page is read as well."""
    site = {"mkdocs.yml": b"site_name: Atlas\n"}
    repository, documents = _release(tmp_path / "atlas", ENFORCED, TYPED, files=site)
    data = documents["software.jsonld"]
    plain = b"<script>" + data + b"</script> Application/LD+JSON\n"
    repository.write_bytes("docs/index.md", plain)
    repository.commit()
    assert _row(repository.root, "P14") == "check"
    typed = b"<SCRIPT id='x' TYPE='Application/LD+JSON'>" + data + b"</script>\n"
    repository.write_bytes("docs/index.md", plain + typed)
    repository.commit()
    assert _row(repository.root, "P14") == "y"


@pytest.mark.parametrize("part", [b"<script", b"<script application/ld+json>"])
def test_a_page_of_open_scripts_is_read_in_linear_time(tmp_path: Path, part: bytes) -> None:
    """A reader that starts over at each opening needs far more than for plain words.

    Both pages have 400 kB and are read in this process, so the limit follows the machine,
    and its other work does not count.
    """
    site = {"mkdocs.yml": b"site_name: Atlas\n"}
    repository, _documents = _release(tmp_path / "atlas", ENFORCED, TYPED, files=site)
    spent: list[float] = []
    for repeated in (b"plain words in a row\n", part):
        page = b"application/ld+json\n" + repeated * (400_000 // len(repeated))
        repository.write_bytes("docs/index.md", page)
        repository.commit()
        started = time.process_time()
        assert _row(repository.root, "P14") == "check"
        spent.append(time.process_time() - started)
    assert spent[1] < 5 * spent[0]
