# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — command that judges one attempt of an operation
"""Run the command on files, as an operator does, and read its page beside the code."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from hub_bundle_support import (
    ATTEMPT,
    OPERATION,
    HubSigner,
    Row,
    admission,
    bundle,
    journal,
    observed,
)
from test_conformance_signing import pem, verified

from rigor_foundry.attempt_statement import REFUSAL_REASONS, read_attempt_statement
from rigor_foundry.cli import main
from rigor_foundry.plan_admission import GateKey
from rigor_foundry.version import __version__

PAGE = Path(__file__).parents[1] / "docs/attempt-statements.md"


@dataclass(frozen=True)
class Operator:
    """The files of one operator and the hub whose key they trust."""

    folder: Path
    hub: HubSigner
    key: GateKey

    def bundle(self, rows: list[Row], name: str = "bundle.json") -> Path:
        """Write a bundle of a journal."""
        path = self.folder / name
        path.write_text(json.dumps(bundle(rows, self.hub)), encoding="utf-8")
        return path

    def run(self, rows: list[Row], out: str = "statement.json", **changes: str) -> int:
        """Run the command; ``changes`` replace or add options."""
        options = {
            "bundle": str(self.bundle(rows)),
            "hub-trust": str(self.folder / "trust.json"),
            "operation-id": OPERATION,
            "attempt-id": ATTEMPT,
            "ed25519-key": str(self.folder / "ed25519.pem"),
            "ml-dsa-65-key": str(self.folder / "ml-dsa-65.pem"),
            "key-epoch": "3",
            "out": str(self.folder / out),
            **{name.replace("_", "-"): value for name, value in changes.items()},
        }
        return main(["attempt-judge", *(f"--{name}={value}" for name, value in options.items())])


@pytest.fixture
def operator(tmp_path: Path) -> Operator:
    """Return an operator with fresh keys and the trust file of a hub."""
    key = GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), 3)
    hub = HubSigner()
    pem(key.ed25519, tmp_path / "ed25519.pem")
    pem(key.ml_dsa_65, tmp_path / "ml-dsa-65.pem")
    (tmp_path / "trust.json").write_bytes(hub.trust())
    return Operator(tmp_path, hub, key)


def test_an_admission_is_signed_and_printed(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """The printed values are the ones that the hub's admission names."""
    started = datetime.now(UTC).replace(microsecond=0)
    assert operator.run(journal()) == 0
    printed = json.loads(capsys.readouterr().out)
    out = operator.folder / "statement.json"
    envelope = out.read_bytes()
    _media, payload = verified(envelope, operator.key)
    stem = operator.key.stem()
    judgement = read_attempt_statement(envelope)
    assert printed == {
        "attempt_id": ATTEMPT,
        "attester_key_id": stem,
        "envelope": str(out),
        "evidence_bundle_sha256": judgement.evidence_bundle_sha256,
        "hub_key_id": operator.hub.key_id,
        "intent_sha256": judgement.intent_sha256,
        "key_bundle": operator.key.bundle(),
        "observation_seq": 5,
        "operation_id": OPERATION,
        "parent_generation": 0,
        "reason": "",
        "statement_sha256": hashlib.sha256(envelope).hexdigest(),
        "verdict": "admitted",
    }
    assert json.loads(payload)["predicate"]["attester_key_id"] == stem
    assert judgement.rigor_foundry_version == __version__
    assert judgement.corrects_statement_sha256 is None
    issued = datetime.strptime(judgement.issued_at_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    assert started <= issued <= datetime.now(UTC)


def test_a_refusal_is_signed_and_ends_with_one(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """A later contradiction corrects the admission, and the statement names both."""
    assert operator.run(journal(), "first.json") == 0
    capsys.readouterr()
    rows = [*journal(), admission("admitted"), observed("absent", "not_verified")]
    earlier = operator.folder / "first.json"
    assert operator.run(rows, "second.json", corrects=str(earlier)) == 1
    printed = json.loads(capsys.readouterr().out)
    assert (printed["verdict"], printed["reason"]) == ("refused", "observation_not_positive")
    envelope = (operator.folder / "second.json").read_bytes()
    verified(envelope, operator.key)
    judgement = read_attempt_statement(envelope)
    assert judgement.corrects_statement_sha256 == hashlib.sha256(earlier.read_bytes()).hexdigest()
    assert judgement.observation_seq == 7


def test_without_a_judgement_no_key_is_read_and_no_file_is_written(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """The keys do not exist here, and the message is still about the evidence."""
    (operator.folder / "ed25519.pem").unlink()
    (operator.folder / "ml-dsa-65.pem").unlink()
    for code, rows, changes, message in (
        (3, journal()[:4], {}, "no judgement: the bundle holds no end or no observation"),
        (3, [*journal()[:3], observed()], {}, "no judgement: the bundle holds no end or no"),
        (3, journal(), {"attempt-id": "f" * 32}, "was exported for another attempt"),
        (
            2,
            journal(),
            {"hub-trust": str(operator.folder / "bundle.json")},
            "the trust file is no object",
        ),
    ):
        assert operator.run(rows, **changes) == code
        printed = capsys.readouterr()
        assert printed.out == ""
        assert message in printed.err
    assert not (operator.folder / "statement.json").exists()


def test_a_correction_of_something_else_is_refused(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """The verdict has to change; the first statement stays as it is."""
    assert operator.run(journal(), "first.json") == 0
    before = (operator.folder / "first.json").read_bytes()
    corrects = str(operator.folder / "first.json")
    assert operator.run(journal(), "second.json", corrects=corrects) == 2
    assert "a correction must change the verdict" in capsys.readouterr().err
    assert not (operator.folder / "second.json").exists()
    assert operator.run(journal(), "first.json") == 2
    assert (operator.folder / "first.json").read_bytes() == before


def _table(heading: str) -> list[list[str]]:
    """Return the first cells and the rest of the table below a heading of the page."""
    section = PAGE.read_text(encoding="utf-8").split(f"\n## {heading}\n", 1)[1]
    lines = section.split("\n| --- ", 1)[1].split("\n\n", 1)[0].splitlines()[1:]
    return [re.findall(r"`([^`]+)`", line.split("|")[1]) for line in lines]


def test_the_page_lists_every_reason_in_the_order_of_the_judge() -> None:
    """A reader takes the first reason that applies from the page."""
    assert _table("When an attempt is refused") == [[name] for name in REFUSAL_REASONS]


def test_the_page_lists_every_member_of_the_predicate(operator: Operator) -> None:
    """The statement has these members and no others."""
    assert operator.run(journal()) == 0
    envelope: dict[str, Any] = json.loads((operator.folder / "statement.json").read_bytes())
    predicate = json.loads(base64.b64decode(envelope["payload"]))["predicate"]
    assert {name for (name,) in _table("The statement")} == set(predicate)
