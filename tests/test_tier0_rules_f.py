# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 foundation rows over real committed repositories
"""Evaluate the 37 foundation rows over real committed repositories.

Every view is built by :func:`rigor_foundry.tier0_view.build_view` from a repository
committed with Git and read through
:func:`rigor_foundry.tier0_repository.read_committed_tree`. The remote facts are a
captured :class:`rigor_foundry.tier0_repository.Tier0Snapshot`, which is the rows'
declared input, not a stand-in. Nothing is substituted.
"""

from __future__ import annotations

import hashlib
import subprocess
from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner, GitTrustPolicy
from rigor_foundry.tier0_repository import (
    RemoteFacts,
    RepoKind,
    Tier0Snapshot,
    read_committed_tree,
)
from rigor_foundry.tier0_rules_f import F_ROWS, evaluate_foundation_rows
from rigor_foundry.tier0_view import Tier0View, at, build_view, stage

AGPL_TEXT = "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n"
MIRROR = RemoteFacts(present=True, visibility="public", branches=frozenset({"main"}), linear=True)

WORKFLOW = (
    "jobs:\n  scan:\n    steps:\n"
    "      - uses: step-security/harden-runner@0123\n"
    "      - uses: github/codeql-action/init@0123\n"
    "      - uses: ossf/scorecard-action@0123\n"
    "      - uses: anchore/sbom-action@0123  # syft\n"
    "      - uses: actions/dependency-review-action@0123\n"
    "      - run: python -m pytest --python 3.15\n"
)
CONFIG = (
    "[tool.mypy]\nstrict = true\n"
    "gitleaks typos semgrep osv-scanner lychee pa11y towncrier bandit actionlint\n"
    "commitlint shellcheck hadolint yamllint markdownlint taplo vale\n"
    "mkdocs build --strict llms.txt reuse lint Work-Item:\n"
)
COMPLETE = {
    "LICENSE": AGPL_TEXT,
    "NOTICE": "Notice\n",
    "SECURITY.md": "# Security\n",
    "CONTRIBUTING.md": "# Contributing\n",
    "CODE_OF_CONDUCT.md": "# Conduct\n",
    "GOVERNANCE.md": "# Governance\n",
    "SUPPORT.md": "# Support\n",
    ".github/CODEOWNERS": "* @owner\n",
    ".github/ISSUE_TEMPLATE/bug.md": "# Bug\n",
    "CITATION.cff": "cff-version: 1.2.0\nlicense: AGPL-3.0-or-later\n",
    ".zenodo.json": "{}\n",
    "codemeta.json": "{}\n",
    "pyproject.toml": '[project]\nname = "x"\nlicense = "AGPL-3.0-or-later"\nrequires-python = ">=3.12"\n',
    "Makefile": CONFIG,
    ".github/workflows/ci.yml": WORKFLOW,
    ".devcontainer/devcontainer.json": "{}\n",
    "mkdocs.yml": "site_name: x\n",
    "docs/THREAT_MODEL.md": "# Threat model\n",
    "SECURITY-INSIGHTS.yml": "header: {}\n",
    "MAINTAINERS.md": "# Maintainers\n",
    "docs/policy.md": "We follow SPEC 0 for supported versions.\n",
    ".editorconfig": "root = true\n",
    "REUSE.toml": 'version = 1\n[[annotations]]\npath = "*"\nSPDX-License-Identifier = "AGPL-3.0-or-later"\n',
    "logo.png": "image\n",
    "run.sh": "echo run\n",
    "Dockerfile": "FROM scratch\n",
}


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _committed(root: Path, files: dict[str, str]) -> GitRepository:
    """Commit ``files`` into a new repository at ``root``."""
    repository = GitRepository.create(root)
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    return repository


def _view(root: Path, files: dict[str, str], snapshot: Tier0Snapshot | None = None) -> Tier0View:
    """Commit ``files`` and return the repository's view under ``snapshot``."""
    repository = _committed(root, files)
    committed = read_committed_tree(_runner(), root.name, repository.root, RepoKind.FLAGSHIP)
    return build_view(committed, snapshot or Tier0Snapshot())


def test_a_complete_repository_satisfies_every_local_foundation_row(tmp_path: Path) -> None:
    """Each marker present in committed files yields ``y``; only rows that need a signed head differ."""
    statuses = evaluate_foundation_rows(
        _view(tmp_path / "complete", COMPLETE, Tier0Snapshot(remote=MIRROR))
    )
    assert list(statuses) == [row_id for row_id, _rule in F_ROWS]
    assert len(statuses) == 37
    assert "F33" not in statuses
    unsigned = {"F20"}
    assert {row for row, status in statuses.items() if status != "y"} == unsigned
    assert statuses["F20"] == "gap"


def test_an_empty_repository_is_measured_without_inventing_markers(tmp_path: Path) -> None:
    """Without files or a mirror the rows report gaps, inapplicable rows and pending mirror rows."""
    statuses = evaluate_foundation_rows(_view(tmp_path / "empty", {"README.md": "# x\n"}))
    assert statuses["F11"] == statuses["F30"] == "pending"
    assert statuses["F12"] == "gap"
    for row in ("F14", "F21", "F22", "F23", "F26", "F31", "F36"):
        assert statuses[row] == "n/a", row
    assert statuses["F35"] == "y"
    assert statuses["F37"] == "check"
    assert statuses["F32"] == "gap"
    assert statuses["F01"] == statuses["F19"] == statuses["F38"] == "gap"


@pytest.mark.parametrize(
    ("site", "command", "status"),
    [
        ("mkdocs.yml", "mkdocs build --strict", "y"),
        ("mkdocs.yml", "mkdocs build -f x.yml --strict --site-dir out", "y"),
        ("zensical.toml", "zensical build --clean --strict", "y"),
        ("mkdocs.yml", "zensical build --strict", "y"),
        ("zensical.toml", "zensical build", "gap"),
        # MkDocs counts no warning when it is quiet, so nothing can stop this build.
        ("mkdocs.yml", "mkdocs build --strict --quiet", "gap"),
        ("mkdocs.yml", "mkdocs build --strict -q", "gap"),
        ("mkdocs.yml", "mkdocs build -q --strict", "gap"),
        ("mkdocs.yml", "mkdocs build --strict && python -m pytest -q", "y"),
        ("mkdocs.yml", "mkdocs build --strictly", "gap"),
        ("mkdocs.yml", "mkdocs build && other --strict", "gap"),
        ("mkdocs.yml", "mkdocs build --site-dir a --quiet --strict", "gap"),
    ],
)
def test_a_strict_build_of_the_site_can_fail(
    tmp_path: Path, site: str, command: str, status: str
) -> None:
    """A site of MkDocs or Zensical needs a build that a broken link stops."""
    files = {site: "", "Makefile": f"docs:\n\t{command}\n"}
    assert dict(F_ROWS)["F26"](_view(tmp_path / "site", files)) == status


@pytest.mark.parametrize(
    ("markdown", "status"),
    [
        ("markdownlint-cli2 docs", "y"),
        ("mdformat --check docs", "y"),
        ("pymarkdown scan docs", "y"),
        (".venv/bin/rumdl check --config pyproject.toml", "y"),
        ("trumdl check docs", "gap"),
        ("vale docs", "gap"),
    ],
)
def test_the_format_of_the_texts_has_one_check_for_each_language(
    tmp_path: Path, markdown: str, status: str
) -> None:
    """F24 asks for YAML, Markdown and TOML, and takes any known checker of Markdown."""
    files = {"Makefile": f"formats:\n\tyamllint .\n\ttaplo format --check\n\t{markdown}\n"}
    assert dict(F_ROWS)["F24"](_view(tmp_path / "formats", files)) == status


def test_mirror_rows_read_the_captured_branches_and_linear_history(tmp_path: Path) -> None:
    """F11 refuses extra branches and F30 needs linear history once a mirror is captured."""
    mirror = RemoteFacts(present=True, branches=frozenset({"main", "feature"}), linear=False)
    statuses = evaluate_foundation_rows(
        _view(tmp_path / "mirror", {"README.md": "# x\n"}, Tier0Snapshot(remote=mirror))
    )
    assert statuses["F11"] == statuses["F30"] == "gap"


def test_f07_accepts_default_codeql_setup_from_the_mirror(tmp_path: Path) -> None:
    """F07 counts GitHub's default CodeQL setup when no workflow names CodeQL."""
    files = dict(COMPLETE, **{".github/workflows/ci.yml": WORKFLOW.replace("codeql", "scan")})
    snapshot = Tier0Snapshot(remote=RemoteFacts(present=True, codeql_default=True))
    assert evaluate_foundation_rows(_view(tmp_path / "codeql", files, snapshot))["F07"] == "y"
    off = Tier0Snapshot(remote=RemoteFacts(present=True, codeql_default=False))
    assert evaluate_foundation_rows(_view(tmp_path / "plain", files, off))["F07"] == "gap"


def test_f20_needs_required_signatures_and_a_pinned_trusted_signature(tmp_path: Path) -> None:
    """F20 holds only with required signatures and a ``G`` signature against a pinned list."""
    repository = _committed(tmp_path / "signed", {"README.md": "# x\n"})
    key = tmp_path / "key"
    repository.git_command("config", "gpg.format", "ssh")
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(key)],
        check=True,
        capture_output=True,
    )
    allowed = tmp_path / "allowed"
    allowed.write_text(f"fixture@example.invalid {key.with_suffix('.pub').read_text()}")
    repository.git_command("config", "user.signingkey", str(key))
    repository.git_command("config", "gpg.ssh.allowedSignersFile", str(allowed))
    repository.write_text("NOTES.md", "signed\n")
    repository.git_command("add", "NOTES.md")
    repository.git_command("commit", "-q", "-S", "-m", "docs: signed head")
    committed = read_committed_tree(_runner(), "signed", repository.root, RepoKind.FLAGSHIP)
    signatures = RemoteFacts(present=True, signatures=True)
    assert committed.signature_status() == "G"
    # The repository's own configuration verifies it, but an unpinned list depends on the host.
    assert dict(F_ROWS)["F20"](build_view(committed, Tier0Snapshot(remote=signatures))) == "gap"
    pinned = Tier0Snapshot(remote=signatures, allowed_signers=allowed)
    assert dict(F_ROWS)["F20"](build_view(committed, pinned)) == "y"
    optional = RemoteFacts(present=True, signatures=False)
    for remote, status in ((optional, "gap"), (RemoteFacts(present=True), "check")):
        snapshot = Tier0Snapshot(remote=remote, allowed_signers=allowed)
        assert dict(F_ROWS)["F20"](build_view(committed, snapshot)) == status


def test_f20_reads_no_signature_on_an_unborn_head(tmp_path: Path) -> None:
    """An unborn head has no revision and no signature status."""
    repository = GitRepository.create(tmp_path / "unborn")
    committed = read_committed_tree(_runner(), "unborn", repository.root, RepoKind.FLAGSHIP)
    assert committed.signature_status() == ""
    signatures = Tier0Snapshot(remote=RemoteFacts(present=True, signatures=True))
    assert dict(F_ROWS)["F20"](build_view(committed, signatures)) == "gap"


def test_f32_reads_the_baseline_or_an_approved_decision(tmp_path: Path) -> None:
    """F32 accepts the AGPL baseline or a cited approved decision, and nothing else."""
    rule = dict(F_ROWS)["F32"]
    decision = hashlib.sha256(b"sealed decision").hexdigest()
    apache = {
        "LICENSE": "Apache License\nVersion 2.0\n",
        "pyproject.toml": '[project]\nname = "x"\n',
    }
    cited = dict(apache, **{"REUSE.toml": f"# Decision record: sha256:{decision}\nversion = 1\n"})
    approved = Tier0Snapshot(approved_decision_digests=frozenset({decision}))
    architecture_only = {
        "LICENSE": AGPL_TEXT,
        "pyproject.toml": "[tool.ruff]\nline-length = 99\n",
        "REUSE.toml": 'version = 1\nSPDX-License-Identifier = "AGPL-3.0-or-later"\n',
        "CITATION.cff": "license: AGPL-3.0-or-later\n",
    }
    assert rule(_view(tmp_path / "baseline", COMPLETE)) == "y"
    assert rule(_view(tmp_path / "architecture", architecture_only)) == "y"
    assert rule(_view(tmp_path / "approved", cited, approved)) == "y"
    assert rule(_view(tmp_path / "unknown", cited)) == "check"
    assert rule(_view(tmp_path / "uncited", apache)) == "gap"
    assert rule(_view(tmp_path / "nolicence", {"pyproject.toml": "[tool.x]\n"})) == "gap"
    internal = dict(cited, **{"REUSE.toml": "# see .coordination/decisions\nversion = 1\n"})
    assert rule(_view(tmp_path / "internal", internal, approved)) == "gap"


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        pytest.param(
            {"pyproject.toml": '[project]\nname = "x"\n'}, "gap", id="project-without-floor"
        ),
        pytest.param(
            {"pyproject.toml": "[tool.ruff]\ntarget-version = 'py312'\n"}, "y", id="tool-floor"
        ),
        pytest.param(
            {"Cargo.toml": '[package]\nedition = "2024"\nrust-version = "1.85"\n'}, "y", id="rust"
        ),
        pytest.param(
            {"Cargo.toml": '[package]\nedition = "2024"\n'}, "gap", id="rust-without-msrv"
        ),
        pytest.param({"src/a.ts": "export {};\n", "tsconfig.json": "{}\n"}, "y", id="typescript"),
        pytest.param(
            {"src/a.ts": "export {};\n", "src/a.d.ts": "export {};\n"},
            "gap",
            id="typescript-without-config",
        ),
        pytest.param({"types/a.d.ts": "export {};\n"}, "y", id="declarations-only"),
        pytest.param({"src/a.jl": "x = 1\n", "Project.toml": 'name = "x"\n'}, "y", id="julia"),
        pytest.param({"src/a.jl": "x = 1\n"}, "gap", id="julia-without-project"),
    ],
)
def test_f35_requires_each_present_language_to_declare_its_floor(
    tmp_path: Path, files: dict[str, str], expected: str
) -> None:
    """F35 holds when every language present declares its edition or compatibility floor."""
    assert dict(F_ROWS)["F35"](_view(tmp_path / "editions", files)) == expected


def test_view_properties_read_the_committed_texts_and_the_snapshot(tmp_path: Path) -> None:
    """The view's facts come from committed texts and the captured snapshot only."""
    files = {
        "pyproject.toml": '[project]\nname = "x"\n[build-system]\nrequires = ["maturin"]\n',
        "crates/core/Cargo.toml": "[package]\n",
        "tools/check.py": "print('x')\n",
        "paper/paper.md": "# Paper\n",
        "release.cle.json": "{}\n",
        ".github/actions/setup/action.yml": "runs: {}\n",
        "LICENSE.md": "Licence\n",
        "docs/conf.py": "x = 1\n",
        "notes.txt": "SPEC-0 applies\n",
        "deps.lock": "SPEC-0 pinned\n",
    }
    snapshot = Tier0Snapshot(
        remote=RemoteFacts(present=True, visibility="public"), release_tags=("v1.0.0",)
    )
    view = _view(tmp_path / "facts", files, snapshot)
    assert view.cargo and view.native and view.project and view.public and view.site
    assert view.released
    assert view.license_text == "Licence\n"
    assert view.tool_scripts == {"tools/check.py": "print('x')\n"}
    assert view.paper == "# Paper\n" and view.cle_docs == "{}\n"
    assert view.wf == "runs: {}\n" and view.workflows == {}
    assert view.tree(r"SPEC-0") and not view.tree(r"spec-0") and view.tree(r"spec-0", icase=True)
    assert view.tree(r"SPEC-0 pinned") is False
    assert view.tracked_files() == list(view.committed.files)
    assert set(files) <= set(view.tracked_files())
    unpublished = build_view(view.committed, Tier0Snapshot(pypi_published=True))
    assert unpublished.released and not unpublished.public


def test_stage_orders_pending_before_applicability_and_marker(tmp_path: Path) -> None:
    """A row is pending before its stage, n/a when it does not apply, then marker-driven.

    An applicability or a marker that depends on an unread fact gives ``check``.
    """
    private = _view(tmp_path / "private", {"README.md": "# x\n"})
    project = _view(tmp_path / "project", {"pyproject.toml": '[project]\nname = "x"\n'})
    assert stage(private, "P", lambda: True) == "pending"
    assert stage(private, "C", lambda: True) == "pending"
    assert stage(private, "R", lambda: True) == "pending"
    assert stage(project, "C", lambda: True, applies=False) == "n/a"
    assert stage(project, "C", lambda: True) == "y"
    assert stage(project, "C", lambda: False, absent="owner") == "owner"
    assert stage(private, "C", lambda: True, applies=None) == "pending"
    assert stage(project, "C", lambda: True, applies=None) == "check"
    assert stage(project, "C", lambda: None, absent="owner") == "check"
    assert at("T", lambda view: view.project)(project) == "y"


def test_f20_verifies_against_the_snapshots_allowed_signers(tmp_path: Path) -> None:
    """With an allowed-signers file in the snapshot, F20 reads the head's signature against it."""
    repository = _committed(tmp_path / "pinned", {"README.md": "# x\n"})
    key = tmp_path / "key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(key)],
        check=True,
        capture_output=True,
    )
    repository.git_command("config", "gpg.format", "ssh")
    repository.git_command("config", "user.signingkey", str(key))
    repository.write_text("NOTES.md", "signed\n")
    repository.git_command("add", "NOTES.md")
    repository.git_command("commit", "-q", "-S", "-m", "docs: signed head")
    allowed = tmp_path / "allowed"
    allowed.write_text(f"fixture@example.invalid {key.with_suffix('.pub').read_text()}")
    committed = read_committed_tree(_runner(), "pinned", repository.root, RepoKind.FLAGSHIP)
    pinned = Tier0Snapshot(
        remote=RemoteFacts(present=True, signatures=True), allowed_signers=allowed
    )
    assert committed.signature_status(allowed) == "G"
    assert dict(F_ROWS)["F20"](build_view(committed, pinned)) == "y"
    repository.git_command("config", "log.showSignature", "true")
    shown = read_committed_tree(_runner(), "pinned", repository.root, RepoKind.FLAGSHIP)
    assert shown.signature_status(allowed) == "G"
    assert dict(F_ROWS)["F20"](build_view(shown, pinned)) == "y"


def test_f20_refuses_a_signature_the_pinned_list_does_not_trust(tmp_path: Path) -> None:
    """An empty list, a list naming another key and an unsigned head are all gaps."""
    repository = _committed(tmp_path / "untrusted", {"README.md": "# x\n"})
    key, other = tmp_path / "key", tmp_path / "other"
    for path in (key, other):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(path)],
            check=True,
            capture_output=True,
        )
    repository.git_command("config", "gpg.format", "ssh")
    repository.git_command("config", "user.signingkey", str(key))
    repository.write_text("NOTES.md", "signed\n")
    repository.git_command("add", "NOTES.md")
    repository.git_command("commit", "-q", "-S", "-m", "docs: signed head")
    empty = tmp_path / "empty"
    empty.write_text("")
    foreign = tmp_path / "foreign"
    foreign.write_text(f"fixture@example.invalid {other.with_suffix('.pub').read_text()}")
    committed = read_committed_tree(_runner(), "untrusted", repository.root, RepoKind.FLAGSHIP)
    signatures = RemoteFacts(present=True, signatures=True)
    for allowed in (empty, foreign):
        assert committed.signature_status(allowed) == "U"
        snapshot = Tier0Snapshot(remote=signatures, allowed_signers=allowed)
        assert dict(F_ROWS)["F20"](build_view(committed, snapshot)) == "gap"
    unsigned = _committed(tmp_path / "unsigned", {"README.md": "# x\n"})
    plain = read_committed_tree(_runner(), "unsigned", unsigned.root, RepoKind.FLAGSHIP)
    assert plain.signature_status(foreign) == "N"
    snapshot = Tier0Snapshot(remote=signatures, allowed_signers=foreign)
    assert dict(F_ROWS)["F20"](build_view(plain, snapshot)) == "gap"


def _verifier(path: Path, marker: Path) -> Path:
    """Write a fake signature verifier that marks its run and claims a good signature."""
    path.write_text(
        "#!/bin/sh\n"
        f"touch '{marker}'\n"
        "echo 'Good \"git\" signature for fixture@example.invalid with ED25519 key SHA256:x'\n"
        "exit 0\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def test_f20_never_runs_a_verifier_the_audited_repository_names(tmp_path: Path) -> None:
    """A repository-configured verifier neither runs nor turns an untrusted key into ``G``."""
    repository = _committed(tmp_path / "forged", {"README.md": "# x\n"})
    key, other = tmp_path / "key", tmp_path / "other"
    for path in (key, other):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(path)],
            check=True,
            capture_output=True,
        )
    repository.git_command("config", "gpg.format", "ssh")
    repository.git_command("config", "user.signingkey", str(key))
    repository.write_text("NOTES.md", "signed\n")
    repository.git_command("add", "NOTES.md")
    repository.git_command("commit", "-q", "-S", "-m", "docs: signed head")
    marker = tmp_path / "verifier-ran"
    fake = _verifier(tmp_path / "fake-verifier", marker)
    for key_name in ("gpg.ssh.program", "gpg.program", "gpg.x509.program"):
        repository.git_command("config", key_name, str(fake))
    foreign = tmp_path / "foreign"
    foreign.write_text(f"fixture@example.invalid {other.with_suffix('.pub').read_text()}")
    committed = read_committed_tree(_runner(), "forged", repository.root, RepoKind.FLAGSHIP)
    assert committed.signature_status(foreign) == "U"
    snapshot = Tier0Snapshot(
        remote=RemoteFacts(present=True, signatures=True), allowed_signers=foreign
    )
    assert dict(F_ROWS)["F20"](build_view(committed, snapshot)) == "gap"
    assert not marker.exists()


def test_f20_reports_no_status_without_a_trusted_ssh_keygen(tmp_path: Path) -> None:
    """Without ``ssh-keygen`` below the trusted roots, no signature status is reported."""
    repository = _committed(tmp_path / "signed", {"README.md": "# x\n"})
    tools = tmp_path / "tools"
    tools.mkdir()
    git = tools / "git"
    git.write_text('#!/bin/sh\nexec /usr/bin/git "$@"\n', encoding="utf-8")
    git.chmod(0o755)
    runner = GitRunner(GitTrustPolicy(trusted_roots=(str(tools),)))
    assert runner.trusted_program("ssh-keygen") is None
    committed = read_committed_tree(runner, "signed", repository.root, RepoKind.FLAGSHIP)
    assert committed.signature_status() == ""
