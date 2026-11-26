# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — lockfiles with URLs urllib cannot split, through a real repository scan
"""Witness that a lockfile holding a URL urllib cannot split is refused while the scan goes on.

Each hostile file is a real writer's lockfile with one recorded edit: an unclosed IPv6 host, which
``urllib.parse.urlsplit`` rejects with ``ValueError``. Before these readers split URLs through
``lockfile_forms.url_parts``, that error ended the whole repository audit.
"""

from __future__ import annotations

import json
from pathlib import Path

from lockfile_repository_support import fixture_text
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.lockfile_integrity import REFUSED_RULE_ID, assess_lockfiles
from rigor_foundry.scanner import scan_repository

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "lockfiles"
HOSTILE = ("berry/yarn.lock", "cargo/Cargo.lock", "pipenv/Pipfile.lock")


def _edited(text: str, old: str, new: str) -> str:
    """Return a real lockfile with exactly one recorded edit."""
    assert text.count(old) == 1, old
    return text.replace(old, new)


def _repository(root: Path) -> GitRepository:
    """Commit three hostile lockfiles of three kinds beside one honest lockfile."""
    repository = GitRepository.create(root)
    berry = fixture_text(FIXTURES / "yarn-4.19.0-berry" / "yarn.lock.gz")
    repository.write_text(
        "berry/yarn.lock",
        _edited(berry, "https://github.com/jonschlinkert/is-number", "https://[github.com/x"),
    )
    cargo = fixture_text(FIXTURES / "cargo-1.83.0-v4" / "Cargo.lock.gz")
    repository.write_text(
        "cargo/Cargo.lock",
        _edited(
            cargo, "git+git://127.0.0.1:19420/vcs-lib.git", "git+git://[127.0.0.1/vcs-lib.git"
        ),
    )
    pipenv = json.loads(fixture_text(FIXTURES / "pipenv-2026.12.1" / "Pipfile.lock.gz"))
    pipenv["default"]["hostile"] = {"file": "https://[files.pythonhosted.org/h.whl", "hashes": []}
    repository.write_text("pipenv/Pipfile.lock", json.dumps(pipenv, indent=4) + "\n")
    repository.write_text(
        "py/pylock.toml", fixture_text(FIXTURES / "pylock-uv-0.13.10-export" / "pylock.toml.gz")
    )
    repository.commit()
    return repository


def test_each_hostile_lockfile_is_refused_and_the_honest_one_is_classified(tmp_path: Path) -> None:
    """Yarn Berry, Cargo and Pipenv each refuse their own file; the pylock beside them is read."""
    results = {
        item.path: item
        for item in assess_lockfiles(load_git_inventory(_repository(tmp_path / "r").root))
    }
    read = {path: (results[path].status, results[path].refusal_reason) for path in HOSTILE}
    assert read == dict.fromkeys(HOSTILE, ("refused", "unparseable"))
    assert results["py/pylock.toml"].status == "classified"


def test_the_scan_completes_and_raises_one_refusal_per_hostile_lockfile(tmp_path: Path) -> None:
    """The scan reports every hostile file as refused, rather than ending with urllib's error."""
    report = scan_repository(_repository(tmp_path / "r").root)
    refused = sorted(
        item.anchor.path for item in report.candidates if item.rule_id == REFUSED_RULE_ID
    )
    assert refused == list(HOSTILE)
