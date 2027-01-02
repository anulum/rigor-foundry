# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the audit commands and their input files on Windows
"""Run the audit of a repository on Windows, and read its input files as strictly as elsewhere.

The tests run on every system, which is how they show that Windows gives the same answers.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.cli import main
from rigor_foundry.cra_sbom import read_import_file
from rigor_foundry.operator_keys import load_ed25519_private_key, load_ml_dsa_65_private_key
from rigor_foundry.tier0_profile import STATUSES
from rigor_foundry.tier0_rules_c import C_ROWS
from rigor_foundry.tier0_rules_f import F_ROWS
from rigor_foundry.tier0_rules_p import P_ROWS, T_ROWS
from rigor_foundry.tier0_rules_r import R_ROWS


def test_an_input_file_is_read_whole_and_refused_when_it_is_no_single_file(
    tmp_path: Path,
) -> None:
    """A larger file, a second name, a folder, a missing file and a linked folder refuse."""
    regular = tmp_path / "input.json"
    content = b"{}\r\n\x1a\xff"
    regular.write_bytes(content)
    assert read_import_file(regular, maximum_bytes=len(content), label="input") == (
        content,
        hashlib.sha256(content).hexdigest(),
    )
    with pytest.raises(ValueError, match=r"^input exceeds the 5-byte import limit$"):
        read_import_file(regular, maximum_bytes=len(content) - 1, label="input")
    for other in (tmp_path, tmp_path / "absent.json"):
        with pytest.raises((RuntimeError, OSError)):
            read_import_file(other, maximum_bytes=99, label="input")
    (tmp_path / "folder").mkdir()
    (tmp_path / "folder/inner.json").write_bytes(content)
    (tmp_path / "linked").symlink_to(tmp_path / "folder", target_is_directory=True)
    assert (tmp_path / "linked/inner.json").read_bytes() == content
    with pytest.raises((RuntimeError, OSError)):
        read_import_file(tmp_path / "linked/inner.json", maximum_bytes=99, label="input")
    os.link(regular, tmp_path / "second.json")
    with pytest.raises(RuntimeError, match="multiple hard links"):
        read_import_file(regular, maximum_bytes=99, label="input")


def test_a_private_key_is_not_read_where_its_permissions_are_unknown(tmp_path: Path) -> None:
    """Windows refuses before it looks for the file, and the other systems look for it."""
    unknown = (RuntimeError, r"^key is read only where its permissions can be checked$")
    absent = (FileNotFoundError, r"absent\.pem")
    refusal, words = unknown if os.name == "nt" else absent
    for load in (load_ed25519_private_key, load_ml_dsa_65_private_key):
        with pytest.raises(refusal, match=words):
            load(tmp_path / "absent.pem", label="key")


def test_the_repository_audit_runs_and_names_the_same_rows_as_elsewhere(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command reads its profile, a decision and the commit, and writes its result."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("README.md", "# demo\n")
    repository.write_text("LICENSE", "Apache License 2.0\n")
    repository.write_text(
        ".github/workflows/ci.yml",
        "on: push\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: pytest\n",
    )
    head = repository.commit()
    families = (F_ROWS, P_ROWS, C_ROWS, R_ROWS, T_ROWS)
    rows = [
        {
            "id": row,
            "practice": f"practice {row}",
            "stage": row[0],
            "phase": "local_scaffold",
            "applicability": "all",
            "marker": "tracked files",
            "status": "decided",
        }
        for family in families
        for row, _rule in family
    ]
    profile = tmp_path / "profile.json"
    profile.write_text(
        json.dumps(
            {
                "revision": "test",
                "checker_statuses": list(STATUSES),
                "practice_row_count": len(rows),
                "practice_rows": rows,
            }
        ),
        encoding="utf-8",
    )
    decision = tmp_path / "decision.md"
    decision.write_bytes(b"# decision\r\n")
    arguments = ["tier0-audit", "--profile", str(profile), "--repository", str(repository.root)]
    arguments += ["--profile-sha256", hashlib.sha256(profile.read_bytes()).hexdigest()]
    arguments += ["--decision-record", str(decision)]
    if sys.platform == "darwin":
        # The Git of macOS has more than one name, and the runner refuses such a program.
        assert main(arguments) == 2
        assert "single-link executable" in capsys.readouterr().err
        return
    assert main(arguments) == 0, capsys.readouterr().err
    printed = json.loads(capsys.readouterr().out)
    assert printed["commit_sha"] == head
    assert set(printed["cells"]) == {row["id"] for row in rows}
    assert printed["evidence_digests"] == {
        "decision:decision.md": hashlib.sha256(b"# decision\r\n").hexdigest()
    }
    out = tmp_path / "result.json"
    assert main([*arguments, "--out", str(out)]) == 0
    assert json.loads(out.read_bytes()) == printed
