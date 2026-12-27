# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — versions of the remediation execution records
"""Hold the execution records of schema 1.0 to their bytes and those of 1.1 to their notice.

The ledger in ``tests/fixtures/remediation-execution-1.0`` was written before schema 1.1; see its
``GENERATED_BY.txt``. A changed record gets a fresh digest wherever another check than the digest
must refuse it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

import pytest
from remediation_execution_support import (
    FINISHED_AT,
    STARTED_AT,
    authority,
    claim,
    lane_execution,
    outcome,
    rollback_base_plan,
)

from rigor_foundry.models import canonical_digest
from rigor_foundry.remediation_authority import (
    AUTHORITY_NOTICE,
    ExecutionAuthority,
    ExecutionBudget,
)
from rigor_foundry.remediation_executor import (
    EXECUTION_NOTICE,
    ExecutionLedger,
    LaneExecution,
    StepOutcome,
)

OLD_LEDGER = (
    Path(__file__).parent / "fixtures" / "remediation-execution-1.0" / "ledger.json"
).read_text(encoding="utf-8")
WRONG_NOTICES = (None, "", AUTHORITY_NOTICE + " ", 1, True, [AUTHORITY_NOTICE], [EXECUTION_NOTICE])


def _text(record: dict[str, object]) -> str:
    """Return the JSON text in the form of the stored record."""
    return json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _old_ledger() -> dict[str, object]:
    """Return a fresh copy of the stored ledger of schema 1.0."""
    return cast(dict[str, object], json.loads(OLD_LEDGER))


def _old_authority() -> dict[str, object]:
    """Return a fresh copy of the authority inside the stored ledger."""
    return cast(dict[str, object], _old_ledger()["authority"])


def _new_ledger(grant: ExecutionAuthority | None = None) -> ExecutionLedger:
    """Admit the execution that the stored ledger records, with the present writer."""
    plan = rollback_base_plan()
    base, dependent = plan.lanes
    first, second = base.steps
    return ExecutionLedger.admit(
        plan=plan,
        authority=grant or authority(plan),
        lane_executions=(
            LaneExecution.build(
                lane_id=base.lane_id,
                claim_id=f"claim-{base.lane_id}",
                status="rolled-back",
                step_outcomes=(
                    outcome(first, status="rolled-back", rollback_ran=True),
                    outcome(second, status="failed"),
                ),
            ),
            lane_execution(dependent, status="skipped"),
        ),
        claims=(claim(base), claim(dependent)),
        started_at=STARTED_AT,
        finished_at=FINISHED_AT,
    )


def _sealed(record: dict[str, object], digest_field: str) -> dict[str, object]:
    """Return a record whose digest matches its changed content."""
    body = {name: value for name, value in record.items() if name != digest_field}
    return {**body, digest_field: canonical_digest(body)}


def test_a_ledger_of_schema_1_0_is_read_and_written_back_unchanged() -> None:
    """The stored bytes and both digests survive, and no notice is put into the old record."""
    ledger = ExecutionLedger.from_dict(_old_ledger())
    assert ledger.execution_notice == ledger.authority.authority_notice == ""
    assert ledger.resolution == "rolled-back"
    assert _text(ledger.to_dict()) == OLD_LEDGER
    grant = ExecutionAuthority.from_dict(_old_authority())
    assert grant == ledger.authority
    assert grant.to_dict() == _old_authority()


def test_the_writer_adds_the_version_and_the_notice_and_nothing_else() -> None:
    """The same execution differs from the stored ledger in the version, notice and digests."""
    new, old = _new_ledger().to_dict(), _old_ledger()
    new_grant, old_grant = cast(dict[str, object], new.pop("authority")), _old_authority()
    del old["authority"]
    assert (new.pop("schema_version"), old.pop("schema_version")) == ("1.1", "1.0")
    assert (new_grant.pop("schema_version"), old_grant.pop("schema_version")) == ("1.1", "1.0")
    assert new.pop("execution_notice") == EXECUTION_NOTICE
    assert new_grant.pop("authority_notice") == AUTHORITY_NOTICE
    assert new.pop("ledger_digest") != old.pop("ledger_digest")
    assert new_grant.pop("authority_digest") != old_grant.pop("authority_digest")
    assert new == old
    assert new_grant == old_grant


def test_a_ledger_of_schema_1_1_survives_a_file(tmp_path: Path) -> None:
    """The reader accepts what the writer wrote, and gives back an equal ledger."""
    ledger = _new_ledger()
    path = tmp_path / "ledger.json"
    path.write_text(_text(ledger.to_dict()), encoding="utf-8")
    read = ExecutionLedger.from_dict(json.loads(path.read_text(encoding="utf-8")))
    assert read == ledger
    assert read.execution_notice == EXECUTION_NOTICE
    assert read.authority.authority_notice == AUTHORITY_NOTICE


@pytest.mark.parametrize("notice", WRONG_NOTICES)
def test_schema_1_1_refuses_every_other_notice(notice: object) -> None:
    """A fitting digest does not help a record whose notice is not the exact text."""
    ledger = _new_ledger()
    changed = _sealed({**ledger.to_dict(), "execution_notice": notice}, "ledger_digest")
    with pytest.raises(ValueError, match="ledger must carry the exact execution notice"):
        ExecutionLedger.from_dict(changed)
    grant = _sealed({**ledger.authority.to_dict(), "authority_notice": notice}, "authority_digest")
    with pytest.raises(ValueError, match="authority must carry the exact authority notice"):
        ExecutionAuthority.from_dict(grant)


def test_schema_1_1_refuses_a_missing_notice() -> None:
    """Neither a record of 1.1 without its notice nor one relabelled as 1.0 is read."""
    ledger = _new_ledger(ExecutionAuthority.from_dict(_old_authority()))
    record, grant = ledger.to_dict(), _new_ledger().authority.to_dict()
    del record["execution_notice"], grant["authority_notice"]
    with pytest.raises(ValueError, match="exact execution notice"):
        ExecutionLedger.from_dict(_sealed(record, "ledger_digest"))
    with pytest.raises(ValueError, match="exact authority notice"):
        ExecutionAuthority.from_dict(_sealed(grant, "authority_digest"))
    with pytest.raises(ValueError, match="ledger digest"):
        ExecutionLedger.from_dict({**record, "schema_version": "1.0"})
    with pytest.raises(ValueError, match="authority digest"):
        ExecutionAuthority.from_dict({**grant, "schema_version": "1.0"})


@pytest.mark.parametrize("notice", ["", None, "exact"])
def test_schema_1_0_refuses_the_field_of_the_notice(notice: str | None) -> None:
    """The field is unknown to schema 1.0, whatever it holds and whatever the digest says."""
    record = {**_old_ledger(), "execution_notice": EXECUTION_NOTICE if notice else notice}
    unknown = r"fields that its schema does not know: \['{}_notice'\]"
    with pytest.raises(ValueError, match="ledger has " + unknown.format("execution")):
        ExecutionLedger.from_dict(_sealed(record, "ledger_digest"))
    grant = {**_old_authority(), "authority_notice": AUTHORITY_NOTICE if notice else notice}
    with pytest.raises(ValueError, match="authority has " + unknown.format("authority")):
        ExecutionAuthority.from_dict(_sealed(grant, "authority_digest"))


def test_an_authority_of_schema_1_0_is_still_executed_under_a_new_ledger() -> None:
    """A grant from before the notice keeps its digest inside a ledger of schema 1.1."""
    grant = ExecutionAuthority.from_dict(_old_authority())
    ledger = _new_ledger(grant)
    record = ledger.to_dict()
    assert record["schema_version"] == "1.1"
    assert record["authority"] == _old_authority()
    assert ExecutionLedger.from_dict(record) == ledger


def test_a_ledger_of_schema_1_0_holds_no_authority_of_schema_1_1() -> None:
    """No writer of schema 1.0 could embed the later authority."""
    record = {**_old_ledger(), "authority": _new_ledger().authority.to_dict()}
    with pytest.raises(ValueError, match=r"holds an authority of version 1\.0 only"):
        ExecutionLedger.from_dict(_sealed(record, "ledger_digest"))


def test_the_parts_without_a_notice_have_no_schema_1_1() -> None:
    """A budget, a step outcome and a lane execution are read at schema 1.0 only."""
    ledger = _new_ledger()
    lane = ledger.lane_executions[0]
    budget = ledger.authority.budget
    assert ExecutionBudget.from_dict(budget.to_dict()) == budget
    assert LaneExecution.from_dict(lane.to_dict()) == lane
    with pytest.raises(ValueError, match="unsupported budget schema version"):
        ExecutionBudget.from_dict({**budget.to_dict(), "schema_version": "1.1"})
    with pytest.raises(ValueError, match="unsupported lane execution schema version"):
        LaneExecution.from_dict({**lane.to_dict(), "schema_version": "1.1"})
    with pytest.raises(ValueError, match="unsupported outcome schema version"):
        StepOutcome.from_dict({**lane.step_outcomes[0].to_dict(), "schema_version": "1.1"})
