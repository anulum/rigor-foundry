# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — judge of one attempt of an operation
"""Judge from the rows of a checked bundle whether the evidence of an attempt suffices.

The judge reads the rows alone. It takes the digest of the intent itself, looks for the
declaration, the approval, the opening, the end and the latest observation, and compares
the observed effect with the declared one. The first reason of ``REFUSAL_REASONS`` that
applies is the reason of the refusal.

It says nothing at all, with ``NoJudgementError``, when a row is missing, when rows
contradict each other in a way that no hub writes, or when the intent names compiled
rules that it cannot read. A refusal is a statement about evidence that was read; the
absence of evidence is none.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Final, NamedTuple, cast

from .attempt_statement import ADMITTED, REFUSAL_REASONS, REFUSED, AttemptJudgement
from .hub_evidence_bundle import EvidenceBundle, JournalRow
from .jcs import CanonicalJsonError, jcs_sha256

OBSERVATION_SCHEMA: Final = "synapse.result-verification.v2"
PROSE_RULES_GENERATION: Final = 0
_NOTE_WORD: Final = "approval"
_NOTE_REASON: Final = " :: "
_NOTE_STATES: Final = frozenset({"requested", "approved", "rejected"})
_SUBJECT_DIGEST: Final = re.compile(r"(?:sha256:)?([0-9a-f]{64})")
_OUTCOMES: Final = frozenset({"not_started", "confirmed_done", "confirmed_failed"})
_WITHOUT_EFFECT: Final = frozenset({"not_started", "confirmed_failed", "sealed"})
_EFFECTS: Final[Mapping[str, tuple[tuple[str, str], ...]]] = MappingProxyType(
    {
        "file": (("observed_sha256", "sha256"),),
        "git_publication": (("requested_commit", "revision"),),
        "migration": (("observed_schema_sha256", "schema_sha256"),),
        "component_state": (("observed_sha256", "expected_sha256"),),
    }
)
_DEPLOYMENT_OF_A_CHAIN: Final = (
    ("slot_artefact_sha256", "artefact_sha256"),
    ("observed_start_artefact_sha256", "artefact_sha256"),
)
_DEPLOYMENT_BY_REPORT: Final = (("observed_revision", "revision"),)


class NoJudgementError(ValueError):
    """The bundle does not hold what a judgement about the attempt needs."""


class _Row(NamedTuple):
    """One row of the journal whose content is a JSON object."""

    seq: int
    kind: str
    values: Mapping[str, object]

    def text(self, name: str) -> str:
        """Return a member that has to be a text."""
        value = self.values.get(name)
        if not isinstance(value, str):
            raise NoJudgementError(f"the row {self.seq} has no text {name}")
        return value

    def members(self, name: str) -> Mapping[str, object]:
        """Return a member that has to be an object."""
        value = self.values.get(name)
        if not isinstance(value, dict):
            raise NoJudgementError(f"the row {self.seq} has no object {name}")
        return cast(dict[str, object], value)


class _Decision(NamedTuple):
    """One decision note about an intent.

    ``subject`` is the digest that the note names, without its prefix, or the whole
    subject when it names none.
    """

    seq: int
    author: str
    subject: str
    state: str


class _Attempt(NamedTuple):
    """The rows that a judgement about one attempt rests on.

    ``actors`` are the declarer and the executors of every attempt of the operation.
    ``ends`` are the rows that end the attempt and ``contradicted`` says whether an
    observation contradicted the effect after an admission.
    """

    declaration: _Row
    intent: Mapping[str, object]
    intent_sha256: str
    opening: _Row
    approval: _Decision
    replaced: bool
    ends: tuple[_Row, ...]
    observation: _Row
    actors: frozenset[str]
    closed_by_the_hub: bool
    contradicted: bool


def _positive(row: _Row) -> bool:
    """Tell whether an observation says that the effect was seen and verified."""
    return (row.text("effect"), row.text("result")) == ("observed", "verified")


def _contradicts(row: _Row) -> bool:
    """Tell whether an observation says that the effect is absent or not the right one."""
    effect = row.text("effect")
    return effect == "absent" or (effect, row.text("result")) == ("observed", "not_verified")


def _end_state(row: _Row) -> str | None:
    """Return the state in which a row ends its attempt, or None when it ends none."""
    if row.kind == "operation_sealed":
        return "sealed"
    if row.kind == "operation_stop_readback":
        result = row.text("result")
        return result if result in ("sealed", "applied") else None
    if row.kind == "operation_outcome":
        state = row.text("state")
        return state if state in _OUTCOMES else None
    return None


def _effect_pairs(effect: str, target: Mapping[str, object]) -> tuple[tuple[str, str], ...]:
    """Return which observed digests have to equal which members of the declared target."""
    if effect == "deployment":
        return _DEPLOYMENT_OF_A_CHAIN if "chain" in target else _DEPLOYMENT_BY_REPORT
    if effect not in _EFFECTS:
        raise NoJudgementError("the intent declares an effect that this judge does not know")
    return _EFFECTS[effect]


def _seen(attempt: _Attempt) -> tuple[tuple[object, object], ...]:
    """Return each observed digest with the declared value that it has to equal."""
    target = attempt.intent.get("effect_target")
    if not isinstance(target, dict):
        raise NoJudgementError("the intent names no target of its effect")
    evidence = attempt.observation.members("evidence")
    pairs = _effect_pairs(str(attempt.intent.get("effect")), target)
    return tuple((evidence.get(seen), target.get(declared)) for seen, declared in pairs)


def _in_order(attempt: _Attempt) -> bool:
    """Tell whether the five rows stand in the journal in the order of the work."""
    places = [
        attempt.declaration.seq,
        attempt.approval.seq,
        attempt.opening.seq,
        attempt.ends[0].seq,
        attempt.observation.seq,
    ]
    return places == sorted(places)


_CONDITIONS: Final[Mapping[str, Callable[[_Attempt], bool]]] = MappingProxyType(
    {
        "rows_out_of_order": lambda seen: not _in_order(seen),
        "intent_not_the_declared_one": lambda seen: (
            seen.opening.text("intent_sha256") != seen.intent_sha256
        ),
        "approval_for_another_intent": lambda seen: seen.approval.subject != seen.intent_sha256,
        "approval_replaced_before_opening": lambda seen: seen.replaced,
        "approver_not_independent": lambda seen: seen.approval.author in seen.actors,
        "attempt_without_effect": lambda seen: any(
            _end_state(row) in _WITHOUT_EFFECT for row in seen.ends
        ),
        "observer_not_independent": lambda seen: seen.observation.text("sender") in seen.actors,
        "observation_not_positive": lambda seen: not _positive(seen.observation),
        "closed_by_the_hub": lambda seen: seen.closed_by_the_hub,
        "contradicted_after_admission": lambda seen: seen.contradicted,
        "observed_effect_not_named": lambda seen: any(value is None for value, _ in _seen(seen)),
        "observed_effect_differs": lambda seen: any(
            value != declared for value, declared in _seen(seen)
        ),
    }
)


def _one(rows: list[_Row], label: str) -> _Row:
    """Return the only row of its sort."""
    if len(rows) != 1:
        raise NoJudgementError(f"the bundle holds {len(rows)} rows for {label}, not one")
    return rows[0]


def _declared_intent(declaration: _Row) -> Mapping[str, object]:
    """Return the declared intent, which has to agree with its declaration."""
    intent = declaration.members("intent")
    for name, member in (
        ("actor", "sender"),
        ("operation_id", "operation_id"),
        ("task_id", "task_id"),
        ("effect", "effect"),
    ):
        if intent.get(name) != declaration.text(member):
            raise NoJudgementError(f"the declaration and its intent name another {name}")
    rules = intent.get("rule_generation")
    if not isinstance(rules, str) or not rules.startswith("prose-rules:"):
        raise NoJudgementError("the intent names compiled rules, which this judge cannot read")
    return intent


def _intent_digest(intent: Mapping[str, object]) -> str:
    """Return the digest of the declared intent, taken here and not from the hub."""
    try:
        return jcs_sha256(intent)
    except CanonicalJsonError as exc:
        raise NoJudgementError("the declared intent has no canonical form") from exc


def _noted(text: str) -> tuple[str, str] | None:
    """Return the subject and the state of a decision note, or None when it is none.

    The hub reads a note word by word: other fields may stand beside these two, the last
    of two equal names counts, and a digest may have its prefix or not. A note that only
    the hub understands would hide a rejection from the judge.
    """
    words = text.partition(_NOTE_REASON)[0].split()
    if words[:1] != [_NOTE_WORD]:
        return None
    fields = dict(word.split("=", 1) for word in words[1:] if "=" in word)
    subject, state = fields.get("subject", ""), fields.get("state")
    if not subject or state not in _NOTE_STATES:
        return None
    digest = _SUBJECT_DIGEST.fullmatch(subject)
    return subject if digest is None else digest[1], state


def _decisions(rows: tuple[JournalRow, ...]) -> dict[int, _Decision]:
    """Return every decision note of the bundle by its place in the journal."""
    found: dict[int, _Decision] = {}
    for row in rows:
        if row.kind != "ledger_progress" or not isinstance(row.payload, dict):
            continue
        author, text = row.payload.get("author"), row.payload.get("text")
        if row.payload.get("kind") != "approval" or not isinstance(author, str):
            continue
        note = _noted(text) if isinstance(text, str) else None
        if note is not None:
            found[row.seq] = _Decision(row.seq, author, *note)
    return found


def _approval(opening: _Row, decisions: Mapping[int, _Decision]) -> tuple[_Decision, bool]:
    """Return the approval that opened the attempt, and whether a later note replaced it."""
    place = opening.values.get("approval_seq")
    approval = decisions.get(place) if type(place) is int else None
    if approval is None or approval.state != "approved":
        raise NoJudgementError("the bundle does not hold the approval that opened the attempt")
    replaced = any(
        note.subject == approval.subject and note.seq in range(approval.seq + 1, opening.seq)
        for note in decisions.values()
    )
    return approval, replaced


def _contradicted_after_admission(rows: list[_Row], observations: list[_Row]) -> bool:
    """Tell whether an observation contradicted the effect after the attempt was admitted."""
    admissions = (
        place
        for place, row in enumerate(rows)
        if row.kind == "operation_admission" and row.text("verdict") == ADMITTED
    )
    later = rows[next(admissions, len(rows)) :]
    return any(_contradicts(row) for row in later if row in observations)


def _collect(bundle: EvidenceBundle, operation_id: str, attempt_id: str) -> _Attempt:
    """Return the rows about one attempt, all of them of one task."""
    operation = [
        _Row(row.seq, row.kind, cast(dict[str, object], row.payload))
        for row in bundle.rows
        if row.kind.startswith("operation_")
        and isinstance(row.payload, dict)
        and row.payload.get("operation_id") == operation_id
    ]
    declaration = _one(
        [row for row in operation if row.kind == "operation_declared"], "the declaration"
    )
    openings = [
        row
        for row in operation
        if row.kind == "operation_attempt_answered" and row.text("answer") == "approved_fresh"
    ]
    named = [row for row in operation if row.values.get("attempt_id") == attempt_id]
    opening = _one([row for row in named if row in openings], "the opening of the attempt")
    ends = tuple(row for row in named if _end_state(row) is not None)
    observations = [
        row
        for row in named
        if row.kind == "operation_verified" and row.values.get("schema") == OBSERVATION_SCHEMA
    ]
    if not ends or not observations:
        raise NoJudgementError("the bundle holds no end or no observation of the attempt")
    task = declaration.text("task_id")
    if any(row.values.get("task_id", task) != task for row in named):
        raise NoJudgementError("a row about the attempt names another task")
    intent = _declared_intent(declaration)
    approval, replaced = _approval(opening, _decisions(bundle.rows))
    return _Attempt(
        declaration=declaration,
        intent=intent,
        intent_sha256=_intent_digest(intent),
        opening=opening,
        approval=approval,
        replaced=replaced,
        ends=ends,
        observation=observations[-1],
        actors=frozenset(row.text("sender") for row in (declaration, *openings)),
        closed_by_the_hub=any(row.kind == "operation_fail_closed" for row in named),
        contradicted=_contradicted_after_admission(named, observations),
    )


def judge_attempt(
    bundle: EvidenceBundle,
    *,
    operation_id: str,
    attempt_id: str,
    issued_at_utc: str,
    rigor_foundry_version: str,
) -> AttemptJudgement:
    """Judge the evidence of one attempt.

    Parameters
    ----------
    bundle : EvidenceBundle
        A bundle that ``read_evidence_bundle`` has checked, exported for this attempt.
    operation_id : str
        The operation to judge.
    attempt_id : str
        The attempt to judge.
    issued_at_utc : str
        The time of the judgement, UTC to the second.
    rigor_foundry_version : str
        The version of RIGOR-FOUNDRY that judges.

    Returns
    -------
    AttemptJudgement
        The admission, or the refusal with the first reason that applies.

    Raises
    ------
    NoJudgementError
        If the bundle was exported for another attempt. A bundle that lacks a row, that
        contradicts itself, or whose intent names compiled rules raises it as well.
    """
    if bundle.scope != f"attempt:{operation_id}:{attempt_id}":
        raise NoJudgementError("the bundle was exported for another attempt")
    attempt = _collect(bundle, operation_id, attempt_id)
    reason = next((name for name in REFUSAL_REASONS if _CONDITIONS[name](attempt)), "")
    return AttemptJudgement(
        operation_id=operation_id,
        attempt_id=attempt_id,
        intent_sha256=attempt.intent_sha256,
        observation_seq=attempt.observation.seq,
        parent_generation=PROSE_RULES_GENERATION,
        verdict=REFUSED if reason else ADMITTED,
        reason=reason,
        evidence_bundle_sha256=bundle.digest,
        issued_at_utc=issued_at_utc,
        rigor_foundry_version=rigor_foundry_version,
    )
