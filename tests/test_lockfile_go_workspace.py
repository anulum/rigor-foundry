# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Go workspace (go.work.sum) classification witnesses
"""Witness go.work.sum classification on the workspace Go 1.22.2 and 1.27.4 wrote.

See go-1.27.4-work/GENERATED_BY.txt: both releases wrote the same go.work.sum and member go.sum
files. Every failing case is one recorded edit of a clean file, written out in the test using it.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from lockfile_repository_support import fixture_text

from rigor_foundry.lockfile_go import (
    EMPTY_GO_MOD_HASH,
    GoLockfile,
    MemberSums,
    classify_go_lockfile,
    classify_go_work_sum,
)
from rigor_foundry.lockfile_gomod import parse_go_mod
from rigor_foundry.lockfile_gowork import parse_go_work
from rigor_foundry.lockfile_model import LockedEntry, LockfileRefusal

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "lockfiles"
WORK = FIXTURES / "go-1.27.4-work"
WORK_GET = FIXTURES / "go-1.27.4-work-get"
REPLACE = "replace github.com/pkg/errors => github.com/pkg/errors v0.8.1\n"
ERRORS_081 = (
    "github.com/pkg/errors v0.8.1 h1:iURUrRGxPUNPdy5/HRSm+Yj6okJ6UtLINN0Q9M4+h3I=\n"
    "github.com/pkg/errors v0.8.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n"
)
ERRORS_081_MOD = (
    "github.com/pkg/errors v0.8.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdf1r5NINEl0=\n"
)
CHECK_MOD = (
    "gopkg.in/check.v1 v0.0.0-20161208181325-20d25e280405/go.mod "
    "h1:Co6ibVJAznAaIkqp8huTwlJQCZ016jof/cbN4VW5Yz0=\n"
)
TOOLS = "golang.org/x/tools v0.0.0-20180917221912-90fa682c2a6e"
# A well-formed hash that is not the module's, for the recorded conflict edits.
OTHER_H1 = "h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4="


def _text(fixture: Path, name: str) -> str:
    """Return one clean file of a workspace fixture."""
    return fixture_text(fixture / f"{name}.gz")


def _edit(text: str, old: str, new: str) -> str:
    """Return a clean file with exactly one recorded edit."""
    assert text.count(old) == 1, old
    return text.replace(old, new)


def _members(
    a: str | None = None, b: str | None = None, fixture: Path = WORK, prefix: str = ""
) -> tuple[MemberSums, ...]:
    """Return both members' go.sum files, clean unless an edited text is given."""
    return (
        MemberSums(f"{prefix}a/go.sum", _text(fixture, "a-go.sum") if a is None else a),
        MemberSums(f"{prefix}b/go.sum", _text(fixture, "b-go.sum") if b is None else b),
    )


def _classify(
    work_sum: str | None = None,
    go_work: str | None = None,
    members: tuple[MemberSums, ...] | None = None,
    lock_dir: str = "",
) -> GoLockfile:
    """Classify the workspace with the given edits, the clean files otherwise."""
    return classify_go_work_sum(
        _text(WORK, "go.work.sum") if work_sum is None else work_sum,
        parse_go_work(_text(WORK, "go.work") if go_work is None else go_work, lock_dir),
        _members() if members is None else members,
        lock_dir,
    )


def _summary(entry: LockedEntry) -> tuple[int, str, str, tuple[str, ...], dict[str, str]]:
    """Return the fields a witness compares."""
    return entry.line, entry.key, entry.entry_class, entry.findings, dict(entry.notes)


def _entry(result: GoLockfile, key: str) -> LockedEntry:
    """Return the one entry with a key."""
    [entry] = [item for item in result.entries if item.key == key]
    return entry


def test_the_real_workspace_is_classified_from_the_union_of_its_sum_files() -> None:
    """The replacement target is required at go.work line 8, and x/tools' lines are split."""
    result = _classify()
    assert result.dropped_lines == 0
    assert [_summary(entry) for entry in result.entries] == [
        (
            1,
            "github.com/pkg/errors v0.8.1",
            "artifact-pinned",
            (),
            {"required_at": "go.work:8"},
        ),
        (3, "github.com/stretchr/objx v0.4.0", "graph-only", (), {"go_mod_digest": "present"}),
        (4, "github.com/stretchr/objx v0.5.0", "artifact-pinned", (), {}),
        (6, "github.com/stretchr/testify v1.7.1", "graph-only", (), {"go_mod_digest": "present"}),
        (7, "github.com/stretchr/testify v1.8.0", "graph-only", (), {"go_mod_digest": "present"}),
        (8, TOOLS, "artifact-pinned", (), {"also_in": "b/go.sum:9"}),
    ]
    tools = _entry(result, TOOLS)
    assert (tools.digest_scope, tools.origin) == ("module-tree", "golang.org")


def test_go_get_in_workspace_mode_writes_the_member_go_sum_only() -> None:
    """The go-get case: go.work.sum reads the same, and member a's own go.sum pins the module."""
    get_members = _members(fixture=WORK_GET)
    assert _text(WORK_GET, "go.work.sum") == _text(WORK, "go.work.sum")
    assert _classify(members=get_members) == _classify()
    member = classify_go_lockfile(
        _text(WORK_GET, "a-go.sum"), parse_go_mod(_text(WORK_GET, "a-go.mod")), "a"
    )
    uuid = _entry(member, "github.com/google/uuid v1.6.0")
    assert (uuid.line, uuid.entry_class, uuid.findings) == (3, "artifact-pinned", ())
    for verdict in ("verdict-workspace.txt", "verdict-member-a.txt"):
        lines = (WORK_GET / verdict).read_text(encoding="utf-8").split()
        assert lines[-3:] == ["exit", "status:", "0"], verdict


@pytest.mark.parametrize(
    "replace",
    [REPLACE, "replace github.com/pkg/errors v0.9.1 => github.com/pkg/errors v0.8.1\n"],
)
def test_a_replacement_target_without_its_lines_is_missing_its_digest(replace: str) -> None:
    """Both forms require the target, and one listed nowhere stands at line 1 with go.work's line.

    Parameters
    ----------
    replace : str
        The version-less replacement Go wrote, or its versioned form.
    """
    go_work = _edit(_text(WORK, "go.work"), REPLACE, replace)
    pinned = _entry(_classify(go_work=go_work), "github.com/pkg/errors v0.8.1")
    assert (pinned.entry_class, pinned.findings) == ("artifact-pinned", ())
    missing = _classify(_edit(_text(WORK, "go.work.sum"), ERRORS_081, ""), go_work)
    assert _summary(_entry(missing, "github.com/pkg/errors v0.8.1")) == (
        1,
        "github.com/pkg/errors v0.8.1",
        "unpinned",
        ("missing-digest",),
        {"required_at": "go.work:8"},
    )


def test_a_target_go_work_sum_lists_by_its_go_mod_line_only_is_missing_its_h1() -> None:
    """Required, so the /go.mod line alone is not graph-only: the entry stands at that line."""
    h1 = ERRORS_081.removesuffix(ERRORS_081_MOD)
    result = _classify(_edit(_text(WORK, "go.work.sum"), h1, ""))
    assert _summary(_entry(result, "github.com/pkg/errors v0.8.1")) == (
        1,
        "github.com/pkg/errors v0.8.1",
        "unpinned",
        ("missing-digest",),
        {"required_at": "go.work:8"},
    )


def test_a_target_whose_lines_are_in_a_member_is_pinned_there() -> None:
    """Both lines in a member's go.sum pin the target, so go.work.sum needs no entry for it."""
    a_sum = _text(WORK, "a-go.sum") + ERRORS_081
    result = _classify(
        _edit(_text(WORK, "go.work.sum"), ERRORS_081, ""), members=_members(a=a_sum)
    )
    assert "github.com/pkg/errors v0.8.1" not in [entry.key for entry in result.entries]


def test_a_target_split_between_files_takes_the_union_and_names_where_the_rest_is() -> None:
    """Only /go.mod in a member is still missing h1:; h1: here and /go.mod there pins it."""
    work_sum = _edit(_text(WORK, "go.work.sum"), ERRORS_081, "")
    partial = _classify(work_sum, members=_members(a=_text(WORK, "a-go.sum") + ERRORS_081_MOD))
    assert _summary(_entry(partial, "github.com/pkg/errors v0.8.1")) == (
        1,
        "github.com/pkg/errors v0.8.1",
        "unpinned",
        ("missing-digest",),
        {"also_in": "a/go.sum:14", "required_at": "go.work:8"},
    )
    split = _classify(
        _edit(_text(WORK, "go.work.sum"), ERRORS_081_MOD, ""),
        members=_members(b=_text(WORK, "b-go.sum") + ERRORS_081_MOD),
    )
    assert _summary(_entry(split, "github.com/pkg/errors v0.8.1")) == (
        1,
        "github.com/pkg/errors v0.8.1",
        "artifact-pinned",
        (),
        {"also_in": "b/go.sum:14", "required_at": "go.work:8"},
    )


def test_an_identical_line_in_a_member_is_neither_a_conflict_nor_a_note() -> None:
    """Go accepts the same hash in two files; the entry keeps its own line and no note."""
    result = _classify(members=_members(a=_text(WORK, "a-go.sum") + ERRORS_081))
    assert dict(_entry(result, "github.com/pkg/errors v0.8.1").notes) == {
        "required_at": "go.work:8"
    }


def test_a_target_named_twice_is_required_at_the_first_replacement() -> None:
    """Two replacements to one target: the requirement is the first go.work line that names it."""
    second = "replace example.com/fork => github.com/pkg/errors v0.8.1\n"
    go_work = _edit(_text(WORK, "go.work"), REPLACE, REPLACE + second)
    missing = _classify(_edit(_text(WORK, "go.work.sum"), ERRORS_081, ""), go_work)
    assert dict(_entry(missing, "github.com/pkg/errors v0.8.1").notes) == {
        "required_at": "go.work:8"
    }
    present = _classify(go_work=go_work)
    assert dict(_entry(present, "github.com/pkg/errors v0.8.1").notes) == {
        "required_at": "go.work:8"
    }


@pytest.mark.parametrize(
    ("replace", "lock_dir", "key", "entry_class", "findings"),
    [
        (
            "replace github.com/pkg/errors => ./errors\n",
            "",
            "github.com/pkg/errors",
            "local",
            (),
        ),
        (
            "replace github.com/pkg/errors v0.9.1 => ../errors\n",
            "",
            "github.com/pkg/errors v0.9.1",
            "unpinned",
            ("path-escape",),
        ),
        (
            "replace github.com/pkg/errors v0.9.1 => ../errors\n",
            "ws",
            "github.com/pkg/errors v0.9.1",
            "local",
            (),
        ),
    ],
)
def test_a_local_replacement_is_local_or_escapes_the_repository(
    replace: str, lock_dir: str, key: str, entry_class: str, findings: tuple[str, ...]
) -> None:
    """The directory is read from go.work's directory, as Go reads it.

    Parameters
    ----------
    replace : str
        The recorded replacement.
    lock_dir : str
        The directory holding go.work.
    key : str
        The replaced module version, or the module for a version-less replacement.
    entry_class : str
        Its class.
    findings : tuple[str, ...]
        Its findings.
    """
    go_work = _edit(_text(WORK, "go.work"), REPLACE, replace)
    prefix = f"{lock_dir}/" if lock_dir else ""
    result = _classify(go_work=go_work, members=_members(prefix=prefix), lock_dir=lock_dir)
    entry = _entry(result, key)
    target = replace.split("=> ")[1].strip()
    assert (entry.line, entry.entry_class, entry.findings, entry.origin) == (
        1,
        entry_class,
        findings,
        "local",
    )
    assert dict(entry.notes) == {"replaced_by": target, "required_at": "go.work:8"}


@pytest.mark.parametrize(
    ("work_sum", "a_sum", "b_sum", "detail"),
    [
        # Two members disagree on one /go.mod line.
        (
            None,
            None,
            ("b-go.sum", CHECK_MOD, CHECK_MOD.replace(CHECK_MOD.split()[-1], OTHER_H1)),
            "conflict_between=a/go.sum,b/go.sum",
        ),
        # go.work.sum and a member disagree on one h1: line.
        (
            None,
            None,
            ("b-go.sum", "", f"{TOOLS} {OTHER_H1}\n"),
            "conflict_between=go.work.sum,b/go.sum",
        ),
    ],
)
def test_two_files_that_disagree_on_one_line_refuse_the_workspace_naming_both(
    work_sum: str | None,
    a_sum: str | None,
    b_sum: tuple[str, str, str],
    detail: str,
) -> None:
    """Go checks every sum file, so any two that disagree are fatal; the detail names them.

    Parameters
    ----------
    work_sum : str | None
        An edited go.work.sum, or ``None`` for the clean one.
    a_sum : str | None
        An edited a/go.sum, or ``None`` for the clean one.
    b_sum : tuple[str, str, str]
        The fixture, the old text and the new text of b/go.sum's recorded edit; an empty old text
        appends.
    detail : str
        The refusal detail.
    """
    name, old, new = b_sum
    clean = _text(WORK, name)
    edited = clean + new if not old else _edit(clean, old, new)
    with pytest.raises(LockfileRefusal) as refused:
        _classify(work_sum, members=_members(a=a_sum, b=edited))
    assert (refused.value.reason, refused.value.detail) == ("conflicting-entries", detail)


def test_the_detail_names_files_from_the_repository_root_and_encodes_separators() -> None:
    """A workspace under ws/ and a member directory with a space keep the detail's grammar."""
    members = (
        MemberSums("ws/a/go.sum", _text(WORK, "a-go.sum")),
        MemberSums("ws/my b/go.sum", _text(WORK, "b-go.sum") + f"{TOOLS} {OTHER_H1}\n"),
    )
    with pytest.raises(LockfileRefusal) as refused:
        _classify(members=members, lock_dir="ws")
    assert refused.value.detail == "conflict_between=ws/go.work.sum,ws/my%20b/go.sum"


def test_a_detail_past_its_bound_is_dropped_and_the_refusal_stands() -> None:
    """Two very long member paths: still conflicting-entries, with no detail."""
    long = "d" * 300
    members = (
        MemberSums(f"{long}/go.sum", _text(WORK, "b-go.sum")),
        MemberSums(
            f"{long}x/go.sum",
            _edit(
                _text(WORK, "b-go.sum"),
                CHECK_MOD,
                CHECK_MOD.replace(CHECK_MOD.split()[-1], OTHER_H1),
            ),
        ),
    )
    with pytest.raises(LockfileRefusal) as refused:
        _classify(members=members)
    assert (refused.value.reason, refused.value.detail) == ("conflicting-entries", None)


def test_a_malformed_member_line_refuses_the_workspace() -> None:
    """Go cannot read the workspace's sums, so the rule does not classify it."""
    with pytest.raises(LockfileRefusal) as refused:
        _classify(members=_members(a=_text(WORK, "a-go.sum") + "example.com/m v1.0.0\n"))
    assert (refused.value.reason, refused.value.detail) == ("unparseable", None)


def test_a_workspace_without_members_and_with_a_dropped_line() -> None:
    """No member: go.work.sum alone, and the empty-go.mod line is skipped and counted."""
    dropped = f"example.com/old v1.0.0/go.mod {EMPTY_GO_MOD_HASH}\n"
    result = _classify(_text(WORK, "go.work.sum") + dropped, "go 1.27.4\n\n" + REPLACE, members=())
    assert result.dropped_lines == 1
    assert dict(_entry(result, TOOLS).notes) == {}
