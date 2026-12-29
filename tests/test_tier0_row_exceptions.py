# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the tier0-audit rows that an owner decision takes out
"""Take rows out by a named record, its line and the repository's citation, never by one alone."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository
from standards_support import TIER0_PROFILE_BYTES, TIER0_PROFILE_SHA256

from rigor_foundry.cli import main
from rigor_foundry.tier0_row_exceptions import (
    DECISION_LINE,
    RowException,
    RowExceptionError,
    cited_row_exceptions,
    decision_row_exceptions,
)

HEADER = "---\nrecord_type: decision\ndecided_by: owner\nstatus: approved\n---\n"
RECORD = (
    f"{HEADER}\n# Decision\n\n"
    "- Tier 0 rows that do not apply to anulum/demo: F12, F15\n"
    "Tier 0 rows that do not apply to anulum/other: P07\n"
)
DIGEST = hashlib.sha256(RECORD.encode()).hexdigest()
CI_BADGE = (
    "[![CI](https://github.com/anulum/demo/actions/workflows/ci.yml/badge.svg)](https://x)\n"
)
PUBLIC = {
    "schema_version": "rigor.tier0.snapshot.v1",
    "remote": {"present": True, "visibility": "public"},
}


def _cite(digest: str = DIGEST, note: str = "") -> str:
    """Return a governance text that cites a decision record."""
    return f"# Governance\n\nNo documentation site.\n\nDecision record{note}: sha256:{digest}\n"


def test_a_record_takes_out_the_rows_of_each_repository_it_names() -> None:
    """Every line that starts so gives one entry; a record that only quotes one gives none."""
    records = [
        ("a.md", RECORD.encode()),
        ("b.md", f'The line "{DECISION_LINE} anulum/demo: C05" is an example.\n'.encode()),
    ]
    assert decision_row_exceptions(records) == (
        RowException(DIGEST, "anulum/demo", ("F12", "F15")),
        RowException(DIGEST, "anulum/other", ("P07",)),
    )


@pytest.mark.parametrize(
    "rest",
    [
        "",
        " demo: F12",
        " anulum/demo F12",
        " anulum/demo:",
        " anulum/demo: F12,F15",
        " anulum/demo: F12, F15.",
        " anulum/demo: F12 and F15",
        " anulum/demo: F1",
        " anulum/demo: T01",
        " anulum/demo: F12, F15 (documentation)",
        " `anulum/demo`: F12",
        " anulum/demo/docs: F12",
    ],
)
def test_a_line_in_another_form_is_refused(rest: str) -> None:
    """A slip in the record must not leave a row open without a word about it."""
    with pytest.raises(RowExceptionError, match=r"'a\.md': a line that takes rows out must read"):
        decision_row_exceptions([("a.md", f"{HEADER}{DECISION_LINE}{rest}\n".encode())])


@pytest.mark.parametrize(
    "header",
    [
        "---\nstatus: approved\ndecided_by: owner (A. Name), in a meeting\n"
        "record_type: decision\nproject: demo\n---\n",
        "---\nrecord_type: 'decision'\nstatus: \"approved\"\ndecided_by: 'owner'\n---\n",
        HEADER.replace("\n", "\r\n"),
    ],
)
def test_the_header_may_have_more_fields_a_name_and_quotes(header: str) -> None:
    """Real records say more than the three fields that count."""
    record = f"{header}{DECISION_LINE} anulum/demo: F12\n".encode()
    assert [entry.rows for entry in decision_row_exceptions([("a.md", record)])] == [("F12",)]


@pytest.mark.parametrize(
    "header",
    [
        "",
        "# Decision\n\n",
        f"\n{HEADER}",
        HEADER.removesuffix("---\n"),
        HEADER.replace("---\n", "Text.\n", 1),
        HEADER.replace("record_type: decision", "record_type: note"),
        HEADER.replace("record_type: decision\n", ""),
        HEADER.replace("status: approved", "status: proposed"),
        HEADER.replace("status: approved", "status: approved by nobody"),
        HEADER.replace("status: approved\n", ""),
        HEADER.replace("status: approved", "status: approved\nstatus: withdrawn"),
        HEADER.replace("status: approved", "status: approved\nstatus:"),
        HEADER.replace("decided_by: owner", "decided_by: some-project/some-seat"),
        HEADER.replace("decided_by: owner", "decided_by: owners"),
        HEADER.replace("decided_by: owner", "decided_by:"),
        HEADER.replace("decided_by: owner\n", "") + "decided_by: owner\n",
    ],
)
def test_only_an_approved_decision_of_the_owner_takes_rows_out(header: str) -> None:
    """A note, a proposal or somebody else's decision is refused, not passed over."""
    record = f"{header}{DECISION_LINE} anulum/demo: F12\n".encode()
    with pytest.raises(
        RowExceptionError, match=r"'a\.md': only an approved decision of the owner"
    ):
        decision_row_exceptions([("a.md", record)])


@pytest.mark.parametrize("text", ["", "# Decision\n", "record_type: note\n"])
def test_a_record_that_takes_nothing_out_needs_no_header(text: str) -> None:
    """Older records in a free form still give their digest to the licence row."""
    assert decision_row_exceptions([("a.md", text.encode())]) == ()


@pytest.mark.parametrize(
    ("repository", "governance", "rows"),
    [
        ("demo", _cite(), {"F12": DIGEST, "F15": DIGEST}),
        ("DEMO", _cite(note=" for the first two"), {"F12": DIGEST, "F15": DIGEST}),
        ("other", _cite(), {"P07": DIGEST}),
        ("anulum/demo", _cite(), {"F12": DIGEST, "F15": DIGEST}),
        ("Anulum/Demo", _cite(), {"F12": DIGEST, "F15": DIGEST}),
        ("somebody/demo", _cite(), {}),
        ("anulum", _cite(), {}),
        ("third", _cite(), {}),
        ("demo", "", {}),
        ("demo", "The rows F12 and F15 do not apply here.\n", {}),
        ("demo", _cite("0" * 64), {}),
        ("demo", f"sha256:{DIGEST}\n", {}),
        ("demo", _cite(note=" " + "x" * 90), {}),
        ("demo", _cite("0" * 64) + _cite(), {"F12": DIGEST, "F15": DIGEST}),
    ],
)
def test_only_a_cited_record_that_names_the_repository_takes_rows_out(
    repository: str, governance: str, rows: dict[str, str]
) -> None:
    """The citation, the repository and the record have to agree."""
    exceptions = decision_row_exceptions([("a.md", RECORD.encode())])
    assert cited_row_exceptions(exceptions, repository, governance) == rows


def test_a_governance_text_that_repeats_the_words_is_read_in_linear_time() -> None:
    """Ten times the text takes about ten times as long, not a hundred times."""
    spent = []
    for count in (2_000, 20_000):
        text = "Decision record " * count
        started = time.process_time()
        assert cited_row_exceptions((), "demo", text) == {}
        spent.append(time.process_time() - started)
    assert spent[1] < 40 * max(spent[0], 0.001)


def test_a_record_with_many_lines_is_read_in_linear_time() -> None:
    """Ten times the lines take about ten times as long, not a hundred times."""
    spent = []
    for count in (1_000, 10_000):
        record = (HEADER + f"{DECISION_LINE} anulum/demo: F12\n" * count).encode()
        started = time.process_time()
        assert len(decision_row_exceptions([("a.md", record)])) == count
        spent.append(time.process_time() - started)
    assert spent[1] < 40 * max(spent[0], 0.001)


def _audit(
    root: Path, files: dict[str, str], capsys: pytest.CaptureFixture[str], *records: Path
) -> tuple[int, str, str]:
    """Commit the files and run the command with these decision records."""
    repository = GitRepository.create(root / "demo")
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    profile, snapshot = root / "profile.json", root / "snapshot.json"
    profile.write_bytes(TIER0_PROFILE_BYTES)
    snapshot.write_text(json.dumps(PUBLIC), encoding="utf-8")
    status = main(
        [
            "tier0-audit",
            "--profile",
            str(profile),
            "--profile-sha256",
            TIER0_PROFILE_SHA256,
            "--repository",
            str(repository.root),
            "--snapshot",
            str(snapshot),
            *(argument for record in records for argument in ("--decision-record", str(record))),
        ]
    )
    streams = capsys.readouterr()
    return status, streams.out, streams.err


def _record(root: Path, text: str = RECORD) -> Path:
    """Write a decision record and return its path."""
    path = root / "OWNER_DECISION_demo.md"
    path.write_text(text, encoding="utf-8")
    return path


def test_the_command_takes_the_cited_rows_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The rows are ``n/a``, the result names the record, and P06 asks for the CI badge alone."""
    files = {"GOVERNANCE.md": _cite(), "README.md": f"# Demo\n\n{CI_BADGE}"}
    status, out, _err = _audit(tmp_path, files, capsys, _record(tmp_path))
    result = json.loads(out)
    assert status == 0
    assert (result["cells"]["F12"], result["cells"]["F15"]) == ("n/a", "n/a")
    assert result["cells"]["P06"] == "y"
    assert result["cells"]["P07"] == "gap"
    assert result["not_applicable_by_decision"] == {"F12": DIGEST, "F15": DIGEST}
    assert result["evidence_digests"]["decision:OWNER_DECISION_demo.md"] == DIGEST


def test_a_row_taken_out_names_no_unjudged_language(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The decision ends the question for every language, and only for the rows it lists."""
    record = f"{HEADER}{DECISION_LINE} anulum/demo: C18\n"
    files = {
        "GOVERNANCE.md": _cite(hashlib.sha256(record.encode()).hexdigest()),
        "pyproject.toml": '[project]\nname = "demo"\n',
        "src/lib.rs": "pub const RANK: u8 = 1;\n",
    }
    status, out, _err = _audit(tmp_path, files, capsys, _record(tmp_path, record))
    result = json.loads(out)
    assert status == 0
    assert (result["cells"]["C18"], result["cells"]["C19"]) == ("n/a", "gap")
    assert "C18" not in result["unjudged_languages"]
    assert result["unjudged_languages"]["C19"] == ["rust"]


def test_the_ci_badge_stays_required_without_a_documentation_site(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A decision on the documentation takes out no more than the badge of the documentation."""
    files = {"GOVERNANCE.md": _cite(), "README.md": "# Demo\n"}
    _status, out, _err = _audit(tmp_path, files, capsys, _record(tmp_path))
    result = json.loads(out)
    assert [result["cells"][row] for row in ("F12", "P06")] == ["n/a", "gap"]
    assert "P06" not in result["not_applicable_by_decision"]


@pytest.mark.parametrize("governance", [None, "# Governance\n"])
def test_the_command_leaves_the_rows_open_without_the_citation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], governance: str | None
) -> None:
    """A record alone changes nothing."""
    files = {"README.md": CI_BADGE} | ({"GOVERNANCE.md": governance} if governance else {})
    _status, out, _err = _audit(tmp_path, files, capsys, _record(tmp_path))
    result = json.loads(out)
    assert [result["cells"][row] for row in ("F12", "F15", "P06")] == ["gap", "gap", "gap"]
    assert result["not_applicable_by_decision"] == {}


def test_the_command_leaves_the_rows_open_without_the_record(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A repository cannot excuse itself by its own text."""
    files = {"GOVERNANCE.md": _cite(), "README.md": CI_BADGE}
    _status, out, _err = _audit(tmp_path, files, capsys)
    result = json.loads(out)
    assert [result["cells"][row] for row in ("F12", "F15", "P06")] == ["gap", "gap", "gap"]
    assert result["not_applicable_by_decision"] == {}


def test_a_row_that_a_decision_takes_out_keeps_no_note(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The note on a missing statement goes with the question that the owner has answered."""
    text = f"{HEADER}\n{DECISION_LINE} anulum/demo: P13\n"
    digest = hashlib.sha256(text.encode()).hexdigest()
    files = {"GOVERNANCE.md": _cite(digest), "README.md": "# Demo\n"}
    results = {}
    for name, records in (("open", []), ("decided", [_record(tmp_path, text)])):
        (tmp_path / name).mkdir()
        _status, out, _err = _audit(tmp_path / name, files, capsys, *records)
        results[name] = json.loads(out)
    assert results["open"]["cells"]["P13"] == "check"
    assert set(results["open"]["row_notes"]) == {"P13"}
    assert results["decided"]["cells"]["P13"] == "n/a"
    assert results["decided"]["not_applicable_by_decision"] == {"P13": digest}
    assert results["decided"]["row_notes"] == {}


def test_a_met_row_stays_met_and_a_documentation_site_asks_for_its_badge_again(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The exception ends where the practice is there."""
    files = {"GOVERNANCE.md": _cite(), "README.md": CI_BADGE, "mkdocs.yml": "site_name: demo\n"}
    _status, out, _err = _audit(tmp_path, files, capsys, _record(tmp_path))
    result = json.loads(out)
    assert [result["cells"][row] for row in ("F12", "F15", "P06")] == ["y", "n/a", "gap"]
    assert result["not_applicable_by_decision"] == {"F15": DIGEST}


def test_a_row_whose_stage_has_not_started_stays_pending(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The decision has nothing to take out before the row is measured."""
    text = f"{HEADER}{DECISION_LINE} anulum/demo: C05, R05\n"
    governance = _cite(hashlib.sha256(text.encode()).hexdigest())
    _status, out, _err = _audit(
        tmp_path, {"GOVERNANCE.md": governance}, capsys, _record(tmp_path, text)
    )
    result = json.loads(out)
    assert (result["cells"]["C05"], result["cells"]["R05"]) == ("pending", "pending")
    assert result["not_applicable_by_decision"] == {}


def test_a_row_that_the_profile_does_not_have_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A mistyped row would leave the meant one open without a word about it."""
    text = f"{HEADER}{DECISION_LINE} anulum/demo: F12, F99\n"
    governance = _cite(hashlib.sha256(text.encode()).hexdigest())
    status, out, err = _audit(
        tmp_path, {"GOVERNANCE.md": governance}, capsys, _record(tmp_path, text)
    )
    assert (status, out) == (2, "")
    assert "takes out rows the profile lacks: ['F99']" in err


def test_the_command_refuses_a_note_that_takes_rows_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The citation proves the text, not who decided."""
    text = RECORD.replace("record_type: decision", "record_type: note")
    governance = _cite(hashlib.sha256(text.encode()).hexdigest())
    status, out, err = _audit(
        tmp_path, {"GOVERNANCE.md": governance}, capsys, _record(tmp_path, text)
    )
    assert (status, out) == (2, "")
    assert "'OWNER_DECISION_demo.md': only an approved decision of the owner" in err
