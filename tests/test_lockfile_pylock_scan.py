# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — pylock.toml through a real repository scan
"""Witness pylock.toml files through a real repository scan, its results and candidates.

The files are pip's VCS lock (with its recorded run-directory edit) and uv's export, both written by
the real tools (pylock-pip-26.3-vcs, pylock-uv-0.13.10-export). One recorded edit is refused.
"""

from __future__ import annotations

from pathlib import Path

from lockfile_repository_support import fixture_text
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.lockfile_integrity import FINDING_RULE_IDS, REFUSED_RULE_ID, assess_lockfiles
from rigor_foundry.scanner import scan_repository

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "lockfiles"


def _repository(root: Path) -> GitRepository:
    """Commit two real pylock files and one refused edit."""
    repository = GitRepository.create(root)
    repository.write_text(
        "py/pylock.toml", fixture_text(FIXTURES / "pylock-pip-26.3-vcs" / "pylock.toml.gz")
    )
    repository.write_text(
        "py/pylock.uv.toml", fixture_text(FIXTURES / "pylock-uv-0.13.10-export" / "pylock.toml.gz")
    )
    repository.write_text("bad/pylock.toml", 'lock-version = "2.0"\ncreated-by = "pip"\n')
    repository.write_text("Pylock.toml", 'lock-version = "1.0"\n')
    repository.commit()
    return repository


def test_pylock_files_are_the_ninth_kind_and_read_as_their_standard(tmp_path: Path) -> None:
    """Both standard names are classified at format 1.0; a near-miss name is not a lockfile."""
    results = {
        item.path: item
        for item in assess_lockfiles(load_git_inventory(_repository(tmp_path / "r").root))
    }
    assert sorted(results) == ["bad/pylock.toml", "py/pylock.toml", "py/pylock.uv.toml"]
    for path in ("py/pylock.toml", "py/pylock.uv.toml"):
        assert (results[path].kind, results[path].format_version, results[path].status) == (
            "pylock",
            "1.0",
            "classified",
        )
    assert (results["bad/pylock.toml"].kind, results["bad/pylock.toml"].refusal_reason) == (
        "pylock",
        "unsupported-version",
    )


def test_a_file_url_alone_reaches_sc010_at_its_package_and_a_refusal_sc003(tmp_path: Path) -> None:
    """Both file: archives of pip escape at their [[packages]] lines; the 2.0 file is refused."""
    report = scan_repository(_repository(tmp_path / "r").root)
    escapes = sorted(
        (item.anchor.path, item.anchor.line_start)
        for item in report.candidates
        if item.rule_id == FINDING_RULE_IDS["path-escape"]
    )
    assert escapes == [("py/pylock.toml", 13), ("py/pylock.toml", 22)]
    refused = [item for item in report.candidates if item.rule_id == REFUSED_RULE_ID]
    assert [item.anchor.path for item in refused] == ["bad/pylock.toml"]
    assert refused[0].evidence.endswith("kind=pylock; reason=unsupported-version")


def test_a_hostile_pylock_is_refused_and_the_honest_lockfile_beside_it_is_still_reported(
    tmp_path: Path,
) -> None:
    """An archive URL that urllib cannot split refuses its own file only; the scan goes on."""
    repository = GitRepository.create(tmp_path / "r")
    repository.write_text(
        "py/pylock.toml", fixture_text(FIXTURES / "pylock-uv-0.13.10-export" / "pylock.toml.gz")
    )
    repository.write_text(
        "hostile/pylock.toml",
        'lock-version = "1.0"\ncreated-by = "x"\n\n[[packages]]\nname = "a"\n'
        f'archive = {{ url = "http://[::1/a.whl", hashes = {{ sha256 = "{"a" * 64}" }} }}\n',
    )
    repository.commit()
    results = {item.path: item for item in assess_lockfiles(load_git_inventory(repository.root))}
    assert (
        results["hostile/pylock.toml"].status,
        results["hostile/pylock.toml"].refusal_reason,
    ) == (
        "refused",
        "unparseable",
    )
    assert results["py/pylock.toml"].status == "classified"
    report = scan_repository(repository.root)
    refused = [item.anchor.path for item in report.candidates if item.rule_id == REFUSED_RULE_ID]
    assert refused == ["hostile/pylock.toml"]
