# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 publication and target rows over real committed repositories
"""Evaluate the publication and target rows over real committed repositories.

The cases for P06 and P08-P14 and the README rules are ported from the test suite
of the ecosystem's reviewed Tier 0 v2 checker; there they were written over
hand-built repository records, here every view is built by
:func:`rigor_foundry.tier0_view.build_view` from a repository committed with Git.
The GitHub mirror's settings are the audit's captured input, a
:class:`~rigor_foundry.tier0_repository.RemoteFacts` value, and are given as data.
Nothing is substituted. The file stays AGPL-3.0-or-later with the rows it holds.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_repository import (
    RemoteFacts,
    RepoKind,
    Tier0Snapshot,
    read_committed_tree,
)
from rigor_foundry.tier0_rules_p import (
    P_ROWS,
    RELEASED_AND_NOT_FOR_SALE,
    SALE_NOT_STATED,
    T_ROWS,
    badge_entries,
    evaluate_publication_rows,
    evaluate_target_rows,
    has_ci_and_docs_badges,
    no_unverified_conformance_badges,
    publication_notes,
    readme_end_order,
)
from rigor_foundry.tier0_view import Tier0View, build_view

PUBLIC = RemoteFacts(present=True, visibility="public")
PROTECTED = RemoteFacts(
    present=True,
    visibility="public",
    has_pages=True,
    homepage="https://example.invalid/docs/",
    discussions=True,
    secret_scanning=True,
    push_protection=True,
    branches=frozenset({"main", "gh-pages"}),
    checks=("gate",),
    pvr=True,
    topics=("assurance",),
)
BARE = RemoteFacts(
    present=True,
    visibility="public",
    has_pages=False,
    homepage="",
    discussions=False,
    secret_scanning=False,
    push_protection=False,
    branches=frozenset({"main"}),
    checks=(),
    pvr=False,
    topics=(),
)
END = """# Project

## Licence

Text.

<!-- standards:start -->
## Standards

SARIF · SLSA
<!-- standards:end -->

<!-- logo-block:start -->
<p align="center"><img src="docs/assets/logo.svg" alt="logo"></p>
<!-- logo-block:end -->

## Text and data mining reservation

Reserved.
"""
BADGES = (
    "[![CI](https://github.com/x/y/actions/workflows/ci.yml/badge.svg)](https://x)\n"
    "[![Docs](https://img.shields.io/badge/docs-mkdocs-blue.svg)](https://x)\n"
    "[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/12340/badge)](https://x)\n"
    "[![REUSE](https://api.reuse.software/badge/github.com/x/y)](https://x)\n"
    "[![Scorecard](https://api.securityscorecards.dev/projects/github.com/x/y/badge)](https://x)\n"
    "[![SWH](https://archive.softwareheritage.org/badge/origin/https://github.com/x/y/)](https://x)\n"
)
URLS = 'Compliance = "https://x/COMPLIANCE.md"\nPractices = "https://x/PRACTICES.md"\n'
COMPLETE = {
    "README.md": BADGES + END,
    "COMPLIANCE.md": "# Compliance\n",
    "PRACTICES.md": "# Practices\n",
    "Makefile": "timeline:\n\trigor vuln-timeline\n",
    "pyproject.toml": '[project]\nname = "demo"\n[project.urls]\n' + URLS,
}


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _view(
    root: Path,
    files: dict[str, str],
    snapshot: Tier0Snapshot | None = None,
    kind: RepoKind = RepoKind.FLAGSHIP,
) -> Tier0View:
    """Commit ``files`` into a new repository and return its view."""
    repository = GitRepository.create(root)
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    committed = read_committed_tree(_runner(), root.name, repository.root, kind)
    return build_view(committed, snapshot or Tier0Snapshot(remote=PUBLIC))


def _row(view: Tier0View, row_id: str) -> str:
    """Return one publication row's status."""
    return evaluate_publication_rows(view)[row_id]


def test_a_complete_public_repository_reaches_every_publication_row(tmp_path: Path) -> None:
    """Plain rows are ``y``, P12 is ``n/a``, and pages that no generator wrote do not count."""
    snapshot = Tier0Snapshot(remote=PROTECTED, pypi_published=True)
    statuses = evaluate_publication_rows(_view(tmp_path / "complete", COMPLETE, snapshot))
    assert list(statuses) == [row_id for row_id, _rule in P_ROWS]
    assert list(statuses) == [f"P{index:02d}" for index in range(1, 15)]
    assert statuses["P08"] == "check"
    assert statuses["P09"] == statuses["P14"] == "gap"
    assert statuses["P12"] == "n/a"
    assert {row for row, status in statuses.items() if status == "y"} == set(statuses) - {
        "P08",
        "P09",
        "P12",
        "P14",
    }


@pytest.mark.parametrize(
    "change",
    [
        {"checks": ("", "ci")},
        {"checks": ("ci", "  ")},
        {"topics": ("", "audit")},
        {"topics": ("audit", "  ")},
    ],
)
def test_one_nonblank_name_counts_in_either_position(
    tmp_path: Path, change: dict[str, tuple[str, ...]]
) -> None:
    """Count one real check or topic even when another entry is blank."""
    remote = RemoteFacts(**{**PROTECTED.__dict__, **change})
    snapshot = Tier0Snapshot(remote=remote, pypi_published=True)
    view = _view(tmp_path / "mixed", COMPLETE, snapshot)
    assert _row(view, "P02") == "y"


def test_publication_rows_wait_for_a_public_mirror(tmp_path: Path) -> None:
    """Without a mirror, or with a private one, every publication row is ``pending``."""
    for name, remote in (
        ("absent", RemoteFacts()),
        ("private", RemoteFacts(present=True, visibility="private")),
    ):
        view = _view(tmp_path / name, COMPLETE, Tier0Snapshot(remote=remote, pypi_published=True))
        assert set(evaluate_publication_rows(view).values()) == {"pending"}


def test_an_empty_public_repository_shows_each_rows_gap(tmp_path: Path) -> None:
    """A bare public repository is ``gap`` except P11 (no badge claims) and the n/a rows."""
    snapshot = Tier0Snapshot(remote=BARE, pypi_published=False)
    statuses = evaluate_publication_rows(
        _view(tmp_path / "bare", {"README.md": "# x\n"}, snapshot)
    )
    assert statuses["P11"] == "y"
    assert statuses["P12"] == statuses["P13"] == "n/a"
    assert {row for row, status in statuses.items() if status == "gap"} == set(statuses) - {
        "P11",
        "P12",
        "P13",
    }


def test_target_rows_are_targets_for_every_repository(tmp_path: Path) -> None:
    """The seven target rows read ``target`` whatever the repository holds."""
    for name, snapshot in (
        ("public", Tier0Snapshot(remote=PROTECTED)),
        ("private", Tier0Snapshot()),
    ):
        statuses = evaluate_target_rows(_view(tmp_path / name, {"README.md": "# x\n"}, snapshot))
        assert list(statuses) == [row_id for row_id, _rule in T_ROWS]
        assert list(statuses) == [f"T{index:02d}" for index in range(1, 8)]
        assert set(statuses.values()) == {"target"}


@pytest.mark.parametrize(
    ("change", "row_id"),
    [
        ({"has_pages": False}, "P01"),
        ({"homepage": ""}, "P01"),
        ({"branches": frozenset({"main"})}, "P01"),
        ({"checks": ()}, "P02"),
        ({"checks": ("  ",)}, "P02"),
        ({"topics": ()}, "P02"),
        ({"topics": ("  ",)}, "P02"),
        ({"secret_scanning": False}, "P02"),
        ({"push_protection": False}, "P02"),
        ({"pvr": False}, "P02"),
        ({"discussions": False}, "P02"),
    ],
)
def test_mirror_rows_need_every_setting(
    tmp_path: Path, change: dict[str, object], row_id: str
) -> None:
    """P01 and P02 are ``y`` only with every mirror setting; one missing makes a ``gap``."""
    full = _view(tmp_path / "full", {"README.md": "# x\n"}, Tier0Snapshot(remote=PROTECTED))
    assert _row(full, row_id) == "y"
    facts = {**PROTECTED.__dict__, **change}
    lacking = _view(
        tmp_path / "lacking", {"README.md": "# x\n"}, Tier0Snapshot(remote=RemoteFacts(**facts))
    )
    assert _row(lacking, row_id) == "gap"


@pytest.mark.parametrize(
    ("row_id", "line"),
    [
        ("P03", "[![OpenSSF](https://www.bestpractices.dev/projects/1/badge)](https://x)"),
        ("P04", "[![REUSE](https://api.reuse.software/badge/github.com/x/y)](https://x)"),
        ("P05", "[![Scorecard](https://scorecard.dev/viewer/?uri=github.com/x/y)](https://x)"),
        ("P07", "Archived as swh:1:dir:0123."),
    ],
)
def test_readme_badge_rows_read_the_committed_readme(
    tmp_path: Path, row_id: str, line: str
) -> None:
    """Each badge row is ``y`` with its badge in the README and ``gap`` without it."""
    assert _row(_view(tmp_path / "with", {"README.md": line + "\n"}), row_id) == "y"
    assert _row(_view(tmp_path / "without", {"README.md": "# x\n"}), row_id) == "gap"


@pytest.mark.parametrize(
    ("row_id", "path", "present"),
    [("P08", "COMPLIANCE.md", "check"), ("P09", "PRACTICES.md", "gap")],
)
def test_generated_documents_never_pass_on_presence(
    tmp_path: Path, row_id: str, path: str, present: str
) -> None:
    """A page written by hand is no generated one; nobody checks the signature of P08 yet."""
    assert _row(_view(tmp_path / "present", {path: "# x\n"}), row_id) == present
    assert _row(_view(tmp_path / "absent", {"README.md": "# x\n"}), row_id) == "gap"


def test_private_repositories_are_pending_for_public_rows(tmp_path: Path) -> None:
    """Ported: a private mirror leaves a generated row ``pending``."""
    private = Tier0Snapshot(remote=RemoteFacts(present=True, visibility="private"))
    assert (
        _row(_view(tmp_path / "private", {"COMPLIANCE.md": "# x\n"}, private), "P08") == "pending"
    )


def test_profile_readme_row_applies_only_to_profile_repositories(tmp_path: Path) -> None:
    """Ported: P12 is ``n/a`` for a flagship and ``check`` for a profile README."""
    flagship = _view(tmp_path / "flagship", {"README.md": "# x\n"})
    assert _row(flagship, "P12") == "n/a"
    profile = _view(tmp_path / "profile", {"profile/README.md": "# x\n"}, kind=RepoKind.PROFILE)
    assert _row(profile, "P12") == "check"
    empty_profile = _view(tmp_path / "empty-profile", {"notes.md": "# x\n"}, kind=RepoKind.PROFILE)
    assert _row(empty_profile, "P12") == "gap"


def test_without_a_statement_a_release_stands_in_for_the_sale(tmp_path: Path) -> None:
    """P13 waits for a statement about a released repository unless the handling is there."""
    released = Tier0Snapshot(remote=PUBLIC, pypi_published=True)
    tagged = Tier0Snapshot(remote=PUBLIC, release_tags=("v1.0.0",))
    assert _row(_view(tmp_path / "check", {"README.md": "# x\n"}, released), "P13") == "check"
    assert (
        _row(_view(tmp_path / "y", {"Makefile": "rigor vuln-timeline\n"}, released), "P13") == "y"
    )
    assert _row(_view(tmp_path / "tagged", {"Makefile": "cra-report\n"}, tagged), "P13") == "y"
    unreleased = Tier0Snapshot(remote=PUBLIC, pypi_published=False)
    assert _row(_view(tmp_path / "none", {"README.md": "# x\n"}, unreleased), "P13") == "n/a"
    private = Tier0Snapshot(
        remote=RemoteFacts(present=True, visibility="private"), pypi_published=True
    )
    assert _row(_view(tmp_path / "private", {"README.md": "# x\n"}, private), "P13") == "pending"


@pytest.mark.parametrize("released", [True, False, None])
@pytest.mark.parametrize(
    ("sellable", "text", "status"),
    [
        (True, "rigor vuln-timeline\n", "y"),
        (True, "true\n", "gap"),
        (False, "rigor vuln-timeline\n", "n/a"),
        (False, "true\n", "n/a"),
    ],
)
def test_the_owners_statement_decides_whether_sold_software_is_asked(
    tmp_path: Path, released: bool | None, sellable: bool, text: str, status: str
) -> None:
    """A release changes nothing about P13 once the profile says what is for sale.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    released : bool | None
        Whether the package is published; ``None`` when nobody looked.
    sellable : bool
        What the repository profile states.
    text : str
        The Makefile, with or without the handling of vulnerabilities.
    status : str
        The status of the row.
    """
    snapshot = Tier0Snapshot(
        remote=PUBLIC, pypi_published=released, deployable_and_sellable=sellable
    )
    view = _view(tmp_path / "stated", {"Makefile": f"check:\n\t{text}"}, snapshot)
    statuses = evaluate_publication_rows(view)
    assert statuses["P13"] == status
    hidden = {"P13": RELEASED_AND_NOT_FOR_SALE} if released and not sellable else {}
    assert publication_notes(view, statuses) == hidden


@pytest.mark.parametrize(
    ("remote", "published", "text", "notes"),
    [
        (PUBLIC, True, "true\n", {"P13": SALE_NOT_STATED}),
        (PUBLIC, None, "true\n", {"P13": SALE_NOT_STATED}),
        (PUBLIC, True, "rigor vuln-timeline\n", {}),
        (PUBLIC, False, "true\n", {}),
        (RemoteFacts(present=True, visibility="private"), True, "true\n", {}),
    ],
)
def test_a_missing_statement_is_noted_only_where_the_answer_waits_for_it(
    tmp_path: Path,
    remote: RemoteFacts,
    published: bool | None,
    text: str,
    notes: dict[str, str],
) -> None:
    """A repository that need not answer yet is not asked.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    remote : RemoteFacts
        The mirror, public or private.
    published : bool | None
        Whether the package is published; ``None`` when nobody looked.
    text : str
        The Makefile, with or without the handling of vulnerabilities.
    notes : dict[str, str]
        The notes on the rows.
    """
    snapshot = Tier0Snapshot(remote=remote, pypi_published=published)
    view = _view(tmp_path / "silent", {"Makefile": f"check:\n\t{text}"}, snapshot)
    assert publication_notes(view, evaluate_publication_rows(view)) == notes


def test_end_order_accepts_the_required_order() -> None:
    """Ported: legal text, Standards block, logo block, then the reservation."""
    assert readme_end_order(END)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda text: text.replace("<!-- logo-block:start -->", ""),
        lambda text: text.replace("## Standards\n", "## Conformance\n"),
        lambda text: text.replace(
            "<!-- standards:end -->\n\n", "<!-- standards:end -->\n\nStray text.\n\n"
        ),
        lambda text: text + "\n## Credits\n\nLater section.\n",
        lambda text: text.replace("## Text and data mining reservation", "## Contact"),
        lambda text: text + "\n<!-- standards:start -->\n",
        lambda text: text.replace("<!-- standards:start -->", "<!-- x -->").replace(
            "<!-- logo-block:end -->", "<!-- logo-block:end -->\n<!-- standards:start -->"
        ),
    ],
)
def test_end_order_rejects_each_named_deviation(mutate: Callable[[str], str]) -> None:
    """Ported and extended: a missing, renamed, duplicated or misplaced part is refused."""
    assert not readme_end_order(mutate(END))


def test_end_order_allows_subsections_inside_the_reservation() -> None:
    """Ported: a deeper heading after the reservation stays inside it."""
    assert readme_end_order(END + "\n### Scope\n\nDetail.\n")


@pytest.mark.parametrize(
    ("alt", "badge", "ok"),
    [
        ("Scorecard", "https://api.securityscorecards.dev/projects/github.com/x/y/badge", True),
        ("OpenSSF Best Practices", "https://www.bestpractices.dev/projects/12340/badge", True),
        ("CI", "https://github.com/x/y/actions/workflows/ci.yml/badge.svg", True),
        ("PyPI", "https://img.shields.io/pypi/v/x", True),
        ("REUSE compliant", "https://api.reuse.software/badge/github.com/x/y", True),
        ("License: AGPL v3", "https://img.shields.io/badge/License-AGPL%20v3-blue.svg", True),
        ("Sponsor", "https://img.shields.io/badge/Sponsor-GitHub-ea4aaa", True),
        ("Python 3.11+", "https://img.shields.io/badge/python-3.11%2B-blue", True),
        ("Coverage", "https://img.shields.io/endpoint?url=https://example.org/b.json", True),
        ("Custom status", "https://example.org/badge/mine.svg", True),
        (
            "ISO note with many unrelated words between and finally gold",
            "https://img.shields.io/badge/info-blue",
            True,
        ),
        ("ISO 9001", "https://img.shields.io/badge/ISO_9001-compliant-brightgreen", False),
        ("SOC 2 Certified", "https://img.shields.io/badge/security-SOC2_certified-green", False),
        ("CRA compliant", "https://img.shields.io/badge/EU-CRA-blue", False),
        ("SLSA", "https://img.shields.io/badge/SLSA-Level%203%20verified-brightgreen", False),
        ("GDPR certified", "https://example.org/badge/privacy.svg", False),
        ("fair4rs compliant", "https://example.org/badge/fair.svg", False),
    ],
)
def test_badges_keep_normal_ones_and_refuse_unverified_conformance(
    alt: str, badge: str, ok: bool
) -> None:
    """Ported: informational badges stay; a self-asserted conformance claim does not."""
    assert no_unverified_conformance_badges(f"[![{alt}]({badge})](https://x)\n") is ok


def test_badges_in_html_and_plain_logos() -> None:
    """Ported and extended: HTML badges are read, a logo is no badge, a tag without a source is skipped."""
    assert no_unverified_conformance_badges(
        '<img src="https://img.shields.io/badge/License-AGPL-blue">'
    )
    assert not no_unverified_conformance_badges(
        '<img alt="ISO 9001 compliant" src="https://img.shields.io/badge/ISO-9001-green">'
    )
    assert no_unverified_conformance_badges(
        '<img src="docs/assets/logo.svg" alt="ISO style logo">'
    )
    assert badge_entries('<img alt="no source">\n<img src="https://x/badge.svg">') == [
        ("", "https://x/badge.svg")
    ]
    assert badge_entries("![a note] without an address, ![CI](https://x/badge.svg)") == [
        ("CI", "https://x/badge.svg")
    ]


CI = '<img src="https://github.com/x/y/actions/workflows/ci.yml/badge.svg" alt="CI">\n'


@pytest.mark.parametrize(
    ("readme", "ok"),
    [
        (
            "[![CI](https://github.com/x/y/actions/workflows/ci.yml/badge.svg)](https://x)\n"
            "[![Docs](https://img.shields.io/badge/docs-mkdocs-blue.svg)](https://x)\n",
            True,
        ),
        (CI + '<img src="https://img.shields.io/badge/docs-mkdocs-blue.svg" alt="Docs">\n', True),
        (
            CI + '<img src="https://github.com/x/y/actions/workflows/docs.yml/badge.svg"'
            ' alt="Documentation">\n',
            True,
        ),
        (
            CI + '<img src="https://github.com/x/y/actions/workflows/docs-pages.yml/badge.svg"'
            ' alt="Docs Pages">\n',
            True,
        ),
        (CI, False),
        (CI + '<img src="docs/assets/header.png" alt="Docs screenshot">\n', False),
        ('<img src="https://img.shields.io/badge/docs-mkdocs-blue.svg" alt="Docs">\n', False),
    ],
)
def test_ci_and_docs_badges_in_markdown_and_html(readme: str, ok: bool) -> None:
    """Ported and extended: a CI workflow badge and a documentation badge are both required."""
    assert has_ci_and_docs_badges(readme) is ok


@pytest.mark.parametrize(("readme", "ok"), [(CI, True), ("# Demo\n", False)])
def test_the_ci_badge_is_required_without_a_documentation_badge(readme: str, ok: bool) -> None:
    """Where no documentation badge is asked for, the CI badge still is."""
    assert has_ci_and_docs_badges(readme, docs=False) is ok
