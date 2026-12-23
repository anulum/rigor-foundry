# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the official REUSE commit hook
"""Read the official REUSE hook from configurations and from committed repositories."""

from __future__ import annotations

from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_repository import RepoKind, Tier0Snapshot, read_committed_tree
from rigor_foundry.tier0_reuse_hook import reuse_hook_commands
from rigor_foundry.tier0_rules_f import evaluate_foundation_rows
from rigor_foundry.tier0_view import build_view

GITHUB = "https://github.com/fsfe/reuse-tool"


def _configuration(hook: str, *, repository: str = GITHUB, head: str = "") -> str:
    """Return a configuration that uses one hook of one repository."""
    return f"{head}repos:\n  - repo: {repository}\n    rev: v6.2.0\n    hooks:\n      - {hook}\n"


@pytest.mark.parametrize(
    "repository",
    [
        GITHUB,
        f"{GITHUB}.git",
        f"{GITHUB}/",
        "https://GitHub.com/fsfe/reuse-tool",
        "https://codeberg.org/fsfe/reuse-tool",
    ],
)
def test_the_official_hook_runs_reuse_lint(repository: str) -> None:
    """Both homes of the project are official, however their address is written."""
    text = _configuration("id: reuse", repository=repository)
    assert reuse_hook_commands(text) == ("reuse lint",)


@pytest.mark.parametrize(
    "repository",
    [
        "https://github.com/someone/reuse-tool",
        "https://github.com/fsfe/reuse-tool-fork",
        "https://example.org/github.com/fsfe/reuse-tool",
        "https://githubxcom/fsfe/reuse-tool",
        "local",
    ],
)
def test_another_repository_is_not_the_official_one(repository: str) -> None:
    """The same hook id elsewhere says nothing about the command."""
    assert reuse_hook_commands(_configuration("id: reuse", repository=repository)) == ()


@pytest.mark.parametrize(
    ("hook", "commands"),
    [
        ("{id: reuse, args: [--root, docs, lint]}", ("reuse --root docs lint",)),
        ("{id: reuse, args: [lint-file]}", ("reuse lint-file",)),
        ("{id: reuse, args: []}", ("reuse",)),
        ("{id: reuse, entry: 'true'}", ("true lint",)),
        ("{id: reuse, stages: [pre-push, manual]}", ("reuse lint",)),
        ("{id: reuse, stages: []}", ("reuse lint",)),
        ("{id: reuse, stages: [manual]}", ()),
        ("id: reuse-lint-file", ()),
        ("name: reuse", ()),
    ],
)
def test_the_configuration_overrides_the_manifest(hook: str, commands: tuple[str, ...]) -> None:
    """The values of the configuration replace the hook's own, as pre-commit does it."""
    assert reuse_hook_commands(_configuration(hook)) == commands


def test_the_default_stages_count_where_the_hook_names_none() -> None:
    """A default of ``manual`` stops the hook, and the hook's own stage starts it again."""
    head = "default_stages: [manual]\n"
    assert reuse_hook_commands(_configuration("id: reuse", head=head)) == ()
    own = _configuration("{id: reuse, stages: [pre-commit]}", head=head)
    assert reuse_hook_commands(own) == ("reuse lint",)


def test_every_official_hook_of_a_configuration_is_read() -> None:
    """Other repositories and hooks around the official one do not hide it."""
    text = (
        "repos:\n"
        "  - repo: https://github.com/astral-sh/ruff-pre-commit\n"
        "    rev: v0.17.6\n"
        "    hooks:\n      - id: ruff-check\n"
        f"  - repo: {GITHUB}\n"
        "    rev: v6.2.0\n"
        "    hooks:\n      - id: reuse-lint-file\n      - id: reuse\n"
        "  - repo: https://codeberg.org/fsfe/reuse-tool\n"
        "    rev: v6.3.0\n"
        "    hooks:\n      - id: reuse\n        args: [--debug, lint]\n"
    )
    assert reuse_hook_commands(text) == ("reuse lint", "reuse --debug lint")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "repos: [\n",
        "- id: reuse\n",
        "fail_fast: true\n",
        "repos: none\n",
        "repos:\n  - reuse\n",
        "repos:\n  - hooks:\n      - id: reuse\n",
        f"repos:\n  - repo: {GITHUB}\n    rev: v6.2.0\n",
        f"repos:\n  - repo: {GITHUB}\n    hooks: reuse\n",
        _configuration("reuse"),
        _configuration("{id: reuse, args: lint}"),
    ],
)
def test_a_configuration_without_a_readable_hook_names_no_command(text: str) -> None:
    """An unreadable or incomplete configuration never counts as a run of the linter."""
    assert reuse_hook_commands(text) == ()


@pytest.mark.parametrize(("hook", "status"), [("reuse", "y"), ("reuse-lint-file", "gap")])
def test_the_licence_rows_accept_the_official_hook(tmp_path: Path, hook: str, status: str) -> None:
    """F36 and F38 hold in a committed repository that runs REUSE only through its hook."""
    repository = GitRepository.create(tmp_path / "hooked")
    repository.write_text("NOTICE", "Notice\n")
    repository.write_text("logo.png", "image\n")
    repository.write_text("REUSE.toml", "version = 1\n")
    repository.write_text(".pre-commit-config.yaml", _configuration(f"id: {hook}"))
    repository.commit()
    committed = read_committed_tree(GitRunner(), "hooked", repository.root, RepoKind.FLAGSHIP)
    statuses = evaluate_foundation_rows(build_view(committed, Tier0Snapshot()))
    assert (statuses["F36"], statuses["F38"]) == (status, status)
