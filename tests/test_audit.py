# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Repository conformance audit tests
"""Exercise the production repository through its composed audit boundary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Collection
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from rigor_foundry.group_workspace import GROUP_WORKSPACE
from tools._repository import (
    ROOT,
    RepositoryError,
    files_read_once,
    read_text,
    redacted_guard_exit_code,
    run,
    visible_files,
)
from tools.audit import (
    ADOPTER_LICENCE_FILES,
    EXPECTED_ORIGIN,
    GROUP_ENVIRONMENT_LINK,
    audit_errors,
    group_environment_linked,
)
from tools.check_action_pins import action_pin_errors
from tools.check_data_boundary import data_boundary_errors
from tools.check_dependency_waivers import dependency_waiver_errors
from tools.check_descriptive_production_naming import descriptive_naming_errors
from tools.check_headers import header_errors, header_lines
from tools.check_metadata import metadata_errors


def _snapshot_visible_repository(destination: Path) -> GitRepository:
    """Copy the current Git-visible worktree into one isolated repository."""
    repository = GitRepository.create(destination)
    for relative in visible_files():
        source = ROOT / relative
        target = repository.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.is_symlink():
            target.symlink_to(source.readlink())
        elif source.is_file():
            shutil.copy2(source, target)
    repository.git_command("remote", "add", "origin", EXPECTED_ORIGIN)
    return repository


def _group_checkout(group: Path, *, place: str = "repositories") -> tuple[Path, Path]:
    """Lay out one group's shared environment and a checkout whose ``.venv`` links to it.

    Parameters
    ----------
    group : Path
        The group directory to create.
    place : str
        The directory that holds the checkout.

    Returns
    -------
    tuple[Path, Path]
        The checkout and the shared environment.
    """
    environment = group / GROUP_WORKSPACE / ".venv"
    environment.mkdir(parents=True)
    environment.chmod(0o755)
    checkout = group / place / "rigor-foundry"
    checkout.mkdir(parents=True)
    (checkout / ".venv").symlink_to(GROUP_ENVIRONMENT_LINK)
    return checkout, environment


def test_only_the_exact_group_link_is_an_accepted_environment(tmp_path: Path) -> None:
    """Another text, place, kind, owner or mode of the linked environment is refused.

    Parameters
    ----------
    tmp_path : Path
        Holds one group layout for each case.
    """
    uid = os.geteuid()
    checkout, environment = _group_checkout(tmp_path / "exact")
    assert group_environment_linked(checkout, uid)
    assert not group_environment_linked(checkout, uid + 1)
    reached = tmp_path / "reached"
    reached.symlink_to(checkout)
    assert group_environment_linked(reached, uid)
    for mode in (0o775, 0o757):
        environment.chmod(mode)
        assert not group_environment_linked(checkout, uid)
    environment.chmod(0o700)
    assert group_environment_linked(checkout, uid)

    elsewhere, _ = _group_checkout(tmp_path / "elsewhere", place="scratch")
    assert not group_environment_linked(elsewhere, uid)

    other = checkout.parent / "other"
    other.mkdir(mode=0o755)
    hop = checkout.parent / "hop"
    hop.symlink_to(f"../{GROUP_WORKSPACE}/.venv")
    for text in ("../other", "../hop", str(environment), GROUP_ENVIRONMENT_LINK + "/"):
        (checkout / ".venv").unlink()
        (checkout / ".venv").symlink_to(text)
        assert (checkout / ".venv").is_dir()
        assert not group_environment_linked(checkout, uid)


def test_a_group_link_that_reaches_no_plain_directory_is_refused(tmp_path: Path) -> None:
    """A missing target, a file, a link loop and a further link are not the environment.

    Parameters
    ----------
    tmp_path : Path
        Holds one group layout for each case.
    """
    uid = os.geteuid()
    checkout, environment = _group_checkout(tmp_path / "group")
    environment.rmdir()
    assert not group_environment_linked(checkout, uid)
    environment.write_text("", encoding="utf-8")
    environment.chmod(0o600)
    assert not group_environment_linked(checkout, uid)
    environment.unlink()
    environment.symlink_to(".venv")
    assert not group_environment_linked(checkout, uid)
    environment.unlink()
    real = tmp_path / "real"
    real.mkdir(mode=0o755)
    environment.symlink_to(real)
    assert (checkout / ".venv").is_dir()
    assert not group_environment_linked(checkout, uid)

    moved, _ = _group_checkout(tmp_path / "moved")
    workspace = tmp_path / "moved" / GROUP_WORKSPACE
    workspace.rename(tmp_path / "workspace")
    workspace.symlink_to(tmp_path / "workspace")
    assert (moved / ".venv").is_dir()
    assert not group_environment_linked(moved, uid)


def test_the_audit_accepts_the_group_link_and_refuses_another(tmp_path: Path) -> None:
    """The composed audit applies the rule, and its strict checks follow the link.

    Parameters
    ----------
    tmp_path : Path
        Holds the group layout with a snapshot of this repository.
    """
    checkout, _ = _group_checkout(tmp_path / "group")
    link = checkout / ".venv"
    link.unlink()
    checkout.rmdir()
    root = _snapshot_visible_repository(checkout).root
    link.symlink_to(GROUP_ENVIRONMENT_LINK)
    assert [error for error in audit_errors(root, strict_authoring=True) if ".venv" in error] == []
    link.unlink()
    link.symlink_to("/proc/self")
    assert [error for error in audit_errors(root, strict_authoring=True) if ".venv" in error] == [
        ".venv must be a physical directory, not a symlink",
        ".venv must reside on the same filesystem as the worktree",
    ]


def test_repository_passes_portable_conformance_audit() -> None:
    """All required surfaces and nested guards agree on the worktree."""
    assert audit_errors() == []


def test_repository_audit_rejects_force_added_memory_in_clean_clone(tmp_path: Path) -> None:
    """The normal audit accepts no local memory, but rejects forced publication."""
    repository = _snapshot_visible_repository(tmp_path / "repository")
    format_name = "Clau" + "de JSONL"
    repository.write_text("format-probe.md", f"Read the selected {format_name} source.\n")
    header = "\n".join((ROOT / "tools/check_data_boundary.py").read_text().splitlines()[:7])
    repository.write_text(
        "src/rigor_foundry/parse_probe.py", header + "\nfrom urllib.parse import urlsplit\n"
    )
    repository.commit()
    assert audit_errors(repository.root) == []
    memory = repository.root / "agentic_project_memory"
    memory.mkdir(mode=0o700)
    record = memory / "memory_index.md"
    record.write_text("# Private project record\n")
    record.chmod(0o600)
    repository.git_command("add", "--force", "agentic_project_memory/memory_index.md")
    assert "private-root-content-cached" in audit_errors(repository.root)


def test_a_term_that_a_file_may_not_hold_is_named_with_the_file(tmp_path: Path) -> None:
    """The generator and its test may name an adopter's licence, and no page a quality label."""
    repository = _snapshot_visible_repository(tmp_path / "repository")
    term = "AGPL-" + "3.0"
    assert sorted(ADOPTER_LICENCE_FILES) == [
        "src/rigor_foundry/conformance.py",
        "tests/test_addendum_g.py",
    ]
    for admitted in ADOPTER_LICENCE_FILES:
        assert term in (repository.root / admitted).read_text(encoding="utf-8")
    repository.commit()
    assert audit_errors(repository.root) == []
    retired = "Commercial " + "license available"
    generator = repository.root / "src/rigor_foundry/conformance.py"
    generator.write_text(
        generator.read_text(encoding="utf-8") + f"# {retired}\n", encoding="utf-8"
    )
    repository.write_text("licence-probe.md", f"Released under {term}-or-later.\n")
    label = "El" + "ite"
    repository.write_text("label-probe.md", f"An {label} tool.\n")
    repository.write_text("other-probe.md", f"The {label}s are another word.\n")
    repository.commit()
    assert audit_errors(repository.root) == [
        "internal quality label is public in label-probe.md",
        f"legacy or incompatible public term in licence-probe.md: {term}",
        f"legacy or incompatible public term in src/rigor_foundry/conformance.py: {retired}",
    ]


def test_hybrid_modules_carry_their_agpl_terms_and_declarations_only_the_identifier(
    tmp_path: Path,
) -> None:
    """A module REUSE.toml declares AGPL carries its header; a declaration file gains no more."""
    repository = _snapshot_visible_repository(tmp_path / "repository")
    module = "src/rigor_foundry/hybrid_probe.py"
    reuse = repository.root / "REUSE.toml"
    declared = '    "src/rigor_foundry/tier0_commit_hooks.py",\n'
    reuse_text = reuse.read_text(encoding="utf-8")
    assert reuse_text.count(declared) == 1
    reuse.write_text(
        reuse_text.replace(declared, declared + f'    "{module}",\n'), encoding="utf-8"
    )
    header = "\n".join((*header_lines(2026, agpl=True), "# RigorFoundry — hybrid licence probe"))
    repository.write_text(module, f'{header}\n"""Probe one declared hybrid module."""\n')
    repository.commit()
    assert audit_errors(repository.root) == []

    retired = "Commercial " + "license available"
    readme = repository.root / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + f"\n{retired}\n", encoding="utf-8")
    repository.commit()
    assert audit_errors(repository.root) == [
        f"legacy or incompatible public term in README.md: {retired}"
    ]


def test_visible_inventory_omits_tracked_paths_deleted_during_authoring(tmp_path: Path) -> None:
    """A planned rename does not make validators dereference the removed source path."""
    repository = GitRepository.create(tmp_path / "repository")
    obsolete = repository.write_text("obsolete.txt", "old\n")
    repository.commit()
    obsolete.unlink()
    assert Path("obsolete.txt") not in visible_files(repository.root)


def test_repository_runner_executes_bounded_non_git_commands(tmp_path: Path) -> None:
    """The shared runner captures a direct process without invoking a shell."""
    completed = run(
        sys.executable,
        "-c",
        "print('bounded-command')",
        cwd=tmp_path,
    )

    assert completed.returncode == 0
    assert completed.stdout == "bounded-command\n"
    assert completed.stderr == ""


def test_visible_inventory_fails_closed_outside_git(tmp_path: Path) -> None:
    """Inventory failure is a typed repository error, not an empty result."""
    with pytest.raises(RepositoryError):
        visible_files(tmp_path)


def test_repository_text_reader_rejects_invalid_utf8(tmp_path: Path) -> None:
    """An invalid UTF-8 file is classified as non-text."""
    (tmp_path / "invalid.txt").write_bytes(b"\xff")

    assert read_text(Path("invalid.txt"), tmp_path) is None


def test_files_are_read_once_only_inside_the_block(tmp_path: Path) -> None:
    """The first reading counts until the block ends, for text and for binary content.

    Parameters
    ----------
    tmp_path : Path
        Holds the files that change between two readings.
    """
    text, binary = tmp_path / "page.md", tmp_path / "data.bin"
    text.write_text("first", encoding="utf-8")
    binary.write_bytes(b"\0")
    with files_read_once():
        assert read_text(Path("page.md"), tmp_path) == "first"
        assert read_text(Path("data.bin"), tmp_path) is None
        with pytest.raises(FileNotFoundError):
            read_text(Path("late.md"), tmp_path)
        text.write_text("second", encoding="utf-8")
        binary.write_bytes(b"text now")
        (tmp_path / "late.md").write_text("late", encoding="utf-8")
        assert read_text(Path("page.md"), tmp_path) == "first"
        assert read_text(Path("data.bin"), tmp_path) is None
        assert read_text(Path("late.md"), tmp_path) == "late"
        with files_read_once():
            assert read_text(Path("page.md"), tmp_path) == "second"
        assert read_text(Path("page.md"), tmp_path) == "first"
    assert read_text(Path("page.md"), tmp_path) == "second"
    assert read_text(Path("data.bin"), tmp_path) == "text now"


def test_the_guards_of_one_audit_share_the_reading_of_a_page() -> None:
    """A page that every guard judges is opened once.

    The interpreter reports each opened file to an audit hook, so the count is the real one.
    """
    page = ROOT / "CODE_OF_CONDUCT.md"
    program = (
        "import sys\nfrom tools.audit import audit_errors\nopened = []\n"
        "sys.addaudithook(lambda event, given: event == 'open' and opened.append(str(given[0])))\n"
        "print(audit_errors(), opened.count(sys.argv[1]))\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", program, str(page)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "[] 1\n"


def test_redacted_guard_exit_code_keeps_validator_exceptions_private(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An unexpected validator exception remains behind the fixed CLI boundary."""

    def raise_repository_error() -> Collection[object]:
        """Raise private diagnostic text to exercise the public redaction boundary."""
        raise RepositoryError("credential-bearing\nFORGED-LOG-LINE.py")

    assert redacted_guard_exit_code("Repository audit", raise_repository_error) == 1
    output = capsys.readouterr()
    assert output.out == (
        "Repository audit failed; finding details are redacted from process output.\n"
    )
    assert output.err == ""


def test_repository_guard_clis_redact_adversarial_repository_details(
    tmp_path: Path,
) -> None:
    """Every CI-facing repository guard suppresses values and forged log lines."""
    repository = _snapshot_visible_repository(tmp_path / "repository")
    value = "credential-value"
    forged_line = "FORGED-LOG-LINE.py"
    adversarial_leaf = f"password={value}\n{forged_line}"
    format_name = "Clau" + "de JSONL"
    repository.write_text(
        adversarial_leaf, f"password = {value}\nGenerated by {format_name}; source format.\n"
    )
    audit_source = repository.root / "tools/audit.py"
    audit_source.write_text(
        audit_source.read_text() + f"\n# Generated by {format_name}; source.\n"
    )
    repository.write_text(
        f"src/rigor_foundry/{adversarial_leaf}",
        f"import socket\npassword = {value}\n",
    )
    repository.write_text(
        ".github/workflows/adversarial.yml",
        f"steps:\n  - uses: supplier/{value}\n",
    )
    coded_leaf = "internal_" + "g" + "4_owner.py"
    repository.write_text(f"src/rigor_foundry/{coded_leaf}", "VALUE = 1\n")

    project = repository.root / "pyproject.toml"
    project.write_text(
        project.read_text(encoding="utf-8").replace(
            'name = "rigor-foundry"',
            f'name = "{value}"',
            1,
        ),
        encoding="utf-8",
    )
    waiver_path = repository.root / ".github" / "dependency-waivers.json"
    waiver = json.loads(waiver_path.read_text(encoding="utf-8"))
    waiver["waivers"].append({"advisory_id": "PYSEC-2026-2132"})
    waiver_path.write_text(
        json.dumps(waiver, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    assert adversarial_leaf in "\n".join(header_errors(repository.root))
    assert value in "\n".join(action_pin_errors(repository.root))
    assert value in "\n".join(metadata_errors(repository.root))
    assert coded_leaf in "\n".join(descriptive_naming_errors(repository.root))
    assert adversarial_leaf in "\n".join(data_boundary_errors(repository.root))
    assert "dependency waiver 0 must contain exactly" in "\n".join(
        dependency_waiver_errors(repository.root)
    )
    findings = audit_errors(repository.root)
    assert adversarial_leaf in "\n".join(findings)
    assert f"vendor identity is public in {adversarial_leaf}" in findings
    assert "vendor identity is public in tools/audit.py" in findings
    repository.symlink(f"broken-{adversarial_leaf}.py", "missing-target")

    guards = (
        ("tools.check_headers", "Header guard"),
        ("tools.check_action_pins", "Action pin guard"),
        ("tools.check_descriptive_production_naming", "Descriptive naming guard"),
        ("tools.check_metadata", "Metadata guard"),
        ("tools.check_secrets", "Secret guard"),
        ("tools.check_data_boundary", "Data-boundary guard"),
        ("tools.check_dependency_waivers", "Dependency-waiver guard"),
        ("tools.audit", "Repository audit"),
    )
    for module, label in guards:
        completed = subprocess.run(
            [sys.executable, "-m", module],
            cwd=repository.root,
            check=False,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert completed.returncode == 1, (module, completed.stdout, completed.stderr)
        assert completed.stdout == (
            f"{label} failed; finding details are redacted from process output.\n"
        )
        assert completed.stderr == ""
        assert value not in completed.stdout
        assert forged_line not in completed.stdout


def test_composed_repository_guard_cli_accepts_the_current_public_contract() -> None:
    """The real CI-facing process accepts the repository and prints only fixed status."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.audit"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 0, (completed.stdout, completed.stderr)
    assert completed.stdout == "Repository audit passed\n"
    assert completed.stderr == ""
