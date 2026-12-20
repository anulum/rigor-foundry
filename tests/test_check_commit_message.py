# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Commit attribution guard tests
"""Verify conventional subjects and vendor-neutral seat attribution."""

from pathlib import Path

import pytest

from tools.check_commit_message import (
    AUTHORSHIP,
    SUBJECT_GUIDELINE_LENGTH,
    commit_message_errors,
    commit_message_warnings,
    main,
)


def test_agent_commit_requires_canonical_authorship_and_vendor_neutral_seat() -> None:
    """Agent attribution survives rebases without exposing a provider identity."""
    for seat in ("4184931", "r715"):
        valid = f"feat(core): add evidence lock\n\nSeat: {seat}\n\n{AUTHORSHIP}\n"
        assert commit_message_errors(valid) == []

    invalid_seat = "co" + "dex-4184931"
    invalid = f"feat(core): add evidence lock\n\nSeat: {invalid_seat}\n\n{AUTHORSHIP}\n"
    errors = commit_message_errors(invalid)
    assert "public commit message contains a vendor or model identity" in errors
    assert "Seat trailer must contain only the alphanumeric seat suffix" in errors


def test_human_conventional_commit_needs_no_internal_trailers() -> None:
    """External human commits remain compatible with the public hook."""
    assert commit_message_errors("docs: clarify installation\n") == []


def test_legacy_coauthor_trailer_is_rejected() -> None:
    """The retired coauthor trailer cannot accompany canonical attribution."""
    message = (
        "feat: verify external source provenance\n\n"
        "Seat: 4184931\n\n"
        f"{AUTHORSHIP}\n\n"
        "Co-Authored-By: Arcane Sapience <protoscience@anulum.li>\n"
    )

    assert commit_message_errors(message) == ["legacy Co-Authored-By trailers are forbidden"]


def test_a_long_subject_is_a_note_not_a_refusal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The subject length is a guideline: a longer subject is reported and accepted."""
    subject = "test(editor): " + "x" * (SUBJECT_GUIDELINE_LENGTH - len("test(editor): ") + 5)
    message = f"{subject}\n\nSeat: c0225017\n\n{AUTHORSHIP}\n"
    assert len(subject) == SUBJECT_GUIDELINE_LENGTH + 5
    assert commit_message_errors(message) == []
    assert commit_message_warnings(message) == [
        f"subject has {SUBJECT_GUIDELINE_LENGTH + 5} characters; the guideline is {SUBJECT_GUIDELINE_LENGTH}"
    ]
    path = tmp_path / "COMMIT_EDITMSG"
    path.write_text(message, encoding="utf-8")
    assert main([str(path)]) == 0
    assert capsys.readouterr().out == (
        f"Commit message note: subject has {SUBJECT_GUIDELINE_LENGTH + 5} characters; "
        f"the guideline is {SUBJECT_GUIDELINE_LENGTH}\n"
    )


def test_a_subject_at_the_guideline_has_no_note() -> None:
    """A subject of exactly the guideline length, and an empty message, carry no note."""
    subject = "docs: " + "y" * (SUBJECT_GUIDELINE_LENGTH - len("docs: "))
    assert commit_message_warnings(f"{subject}\n") == []
    assert commit_message_warnings("") == []


def test_main_still_refuses_a_policy_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A real policy failure still refuses the commit, and a wrong call prints its usage."""
    path = tmp_path / "COMMIT_EDITMSG"
    path.write_text("update things\n", encoding="utf-8")
    assert main([str(path)]) == 1
    assert "subject must use a supported Conventional Commits prefix" in capsys.readouterr().out
    assert main([]) == 2


def _reference(namespace: str, number: int) -> str:
    """Build synthetic work references from the two fields under test."""
    return f"Work-Item: {namespace}-{number}"


def test_work_item_trailers_use_one_ordered_closing_paragraph() -> None:
    """Require item references before the optional stamp, seat and final attribution."""
    item = _reference("ABC", 42)
    shard = _reference("DEF", 1) + "/test-2"
    stamp = "Hooks-Verified: pre-commit sha256:0123456789abcdef"
    seat = "Seat: 01a268f6"

    def check(*trailers: str) -> list[str]:
        return commit_message_errors("fix(core): verify scope\n\n" + "\n".join(trailers) + "\n")

    assert not check(item, seat, AUTHORSHIP)
    assert not check(item, shard, stamp, seat, AUTHORSHIP)
    assert not check(stamp, seat, AUTHORSHIP)
    assert not check(item + "  ", seat, AUTHORSHIP, "")
    for wrong in (
        (seat, item, AUTHORSHIP),
        (item, AUTHORSHIP, seat),
        (item, seat, stamp, AUTHORSHIP),
        (item, "", seat, AUTHORSHIP),
        (item, stamp, stamp, seat, AUTHORSHIP),
        (item, seat, AUTHORSHIP, "trailing text"),
        (item,),
        (item, AUTHORSHIP),
        (stamp, item, seat, AUTHORSHIP),
        ("Hooks-Verified: invalid", seat, AUTHORSHIP),
        (item.replace("Work-Item", "work-item"), seat, AUTHORSHIP),
        (_reference("ABC", 0), seat, AUTHORSHIP),
        (_reference("ABC", 1) + "/path/nested", seat, AUTHORSHIP),
        (item, "Seat: invalid seat", seat, AUTHORSHIP),
    ):
        assert check(*wrong), wrong


def test_work_paragraph_requires_a_separator_from_subject_or_body() -> None:
    """Keep the reference block distinct from both summary and explanatory prose."""
    subject = "fix(core): verify scope"
    for first in (_reference("ABC", 42), "Hooks-Verified: pre-commit sha256:0123456789abcdef"):
        block = f"{first}\nSeat: 01a268f6\n{AUTHORSHIP}\n"
        for prefix in (subject, f"{subject}\n\nExplain the change."):
            assert commit_message_errors(f"{prefix}\n{block}")
            assert not commit_message_errors(f"{prefix}\n\n{block}")
            assert not commit_message_errors(f"{prefix}\n \t\n{block}")
    assert not commit_message_errors(f"{subject}\nSeat: 01a268f6\n{AUTHORSHIP}\n")


def test_seat_in_body_before_valid_work_block_is_refused() -> None:
    """A case variant in the body must not escape the trailer order check."""
    subject = "fix(core): verify scope"
    block = f"{_reference('ABC', 42)}\nSeat: 01a268f6\n{AUTHORSHIP}\n"
    assert not commit_message_errors(f"{subject}\n\nDetails.\n\n{block}")
    for line in ("seat: other", "  SeAt: other"):
        assert commit_message_errors(f"{subject}\n\n{line}\n\n{block}")
