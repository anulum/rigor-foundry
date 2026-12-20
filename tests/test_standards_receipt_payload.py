# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt payload

"""Hold real receipt payloads to the frozen shape of PLAN_2026-12-20T133620Z."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from rigor_foundry.jcs import MAX_SAFE_INTEGER, jcs_sha256
from rigor_foundry.standards_receipt_model import (
    MALFORMED,
    PAYLOAD_SCHEMA,
    SELECTOR,
    ReceiptPayloadError,
)
from rigor_foundry.standards_receipt_payload import (
    ENTRY_POINTS,
    LOCALES,
    parse_receipt_envelope,
    parse_receipt_payload,
)

LOCK = {"effective_profile_lock_sha256": "1" * 64, "ecosystem_aggregate_sha256": None}
P12 = {
    "locale": "sk",
    "profile_inputs": [
        {"repository": "alpha", "effective_profile_lock_sha256": "2" * 64},
        {"repository": "beta.core", "effective_profile_lock_sha256": "3" * 64},
    ],
    "public_inventory_sha256": "4" * 64,
    "total_public_repositories": 12,
    "standards_url": "https://www.anulum.li/standards/",
    "decision_digests": ["5" * 64, "6" * 64],
}
INPUTS: dict[str, dict[str, Any]] = {
    "generate_compliance_md": {
        **LOCK,
        "existing_text": {"path": "COMPLIANCE.md", "blob_id": "7" * 40},
        "reuse_toml_blob_id": "8" * 40,
        "decision_digests": ["9" * 64],
    },
    "generate_practices_md": dict(LOCK),
    "render_readme_standards_section": {
        **LOCK,
        "readme": {"path": "README.md", "blob_id": "a" * 40},
    },
    "generate_public_agents_md": dict(LOCK),
    "generate_p12_profile_aggregate": {"selected_output": "p12-aggregate", **P12},
    "render_p12_profile_readme_section": {
        "selected_output": "p12-readme-section",
        **P12,
        "readme_path": "profile/README.md",
        "readme_blob_id": "b" * 40,
        "readme_text_sha256": "c" * 64,
    },
}
OUTPUTS = {
    "generate_compliance_md": "COMPLIANCE.md",
    "generate_practices_md": "PRACTICES.md",
    "render_readme_standards_section": "README.md",
    "generate_public_agents_md": "AGENTS.md",
    "generate_p12_profile_aggregate": "docs/p12/aggregate.sk.md",
    "render_p12_profile_readme_section": "profile/README.md",
}
CLOSURE = [
    {"module": "ordinantia", "sha256": "d" * 64},
    {"module": "ordinantia.generators", "sha256": "e" * 64},
]
ASSETS = [{"path": "schemas/standards.json", "sha256": "f" * 64}]


def _payload() -> dict[str, Any]:
    """Return a valid payload that calls all six entry points.

    Returns
    -------
    dict[str, Any]
        A fresh payload, safe to change.
    """
    invocations = [
        {
            "entry_point": entry_point,
            "mode": "public",
            "output": {
                "path": OUTPUTS[entry_point],
                "kind": "ordinantia-export",
                "sha256": "0" * 64,
            },
            "inputs": copy.deepcopy(INPUTS[entry_point]),
        }
        for entry_point in ENTRY_POINTS
    ]
    return {
        "schema_version": PAYLOAD_SCHEMA,
        "subject": {
            "repository": "anulum/demo",
            "audited_commit": "a" * 40,
            "source_revision": "b" * 40,
            "inventory_sha256": "c" * 64,
        },
        "generator": {
            "name": "ordinantia",
            "version": "0.9.0",
            "revision": "d" * 40,
            "closure": copy.deepcopy(CLOSURE),
            "assets": copy.deepcopy(ASSETS),
            "closure_sha256": jcs_sha256({"assets": ASSETS, "closure": CLOSURE}),
        },
        "invocations": sorted(invocations, key=lambda item: str(item["output"]["path"])),
        "captured_at": "2026-12-20T12:00:00Z",
    }


def _index(payload: dict[str, Any], entry_point: str) -> int:
    """Return the position of an entry point's invocation.

    Parameters
    ----------
    payload : dict[str, Any]
        The payload.
    entry_point : str
        The entry point.

    Returns
    -------
    int
        Its index in ``invocations``.
    """
    names = [item["entry_point"] for item in payload["invocations"]]
    return names.index(entry_point)


def _resolve(payload: dict[str, Any], path: tuple[Any, ...]) -> Any:
    """Return the value at a path of keys, indices and ``@entry_point`` steps.

    Parameters
    ----------
    payload : dict[str, Any]
        The payload.
    path : tuple[Any, ...]
        The steps; ``"@name"`` selects that entry point's invocation.

    Returns
    -------
    Any
        The value.
    """
    node: Any = payload
    for step in path:
        if isinstance(step, str) and step.startswith("@"):
            node = node[_index(payload, step[1:])]
        else:
            node = node[step]
    return node


def _changed(path: tuple[Any, ...], value: Any) -> dict[str, Any]:
    """Return a valid payload with one member replaced.

    Parameters
    ----------
    path : tuple[Any, ...]
        The member's path; its last step is the member's key or index.
    value : Any
        The replacement.

    Returns
    -------
    dict[str, Any]
        The changed payload; a change inside the closure or the assets is rehashed, so
        only the changed member can be the reason for a refusal.
    """
    payload = _payload()
    _resolve(payload, path[:-1])[path[-1]] = value
    if path[:2] in {("generator", "closure"), ("generator", "assets")}:
        generator = payload["generator"]
        assets_and_closure = {"assets": generator["assets"], "closure": generator["closure"]}
        generator["closure_sha256"] = jcs_sha256(assets_and_closure)
    return payload


def _refused(payload: object, code: str = MALFORMED) -> str:
    """Parse a payload that must be refused and return the message.

    Parameters
    ----------
    payload : object
        The payload.
    code : str
        The expected refusal code.

    Returns
    -------
    str
        The refusal message.
    """
    with pytest.raises(ReceiptPayloadError) as caught:
        parse_receipt_payload(payload)
    assert caught.value.code == code
    return str(caught.value)


def test_a_payload_calling_all_six_entry_points_is_parsed() -> None:
    """Every member arrives in the parsed payload, with the closure digest recomputed."""
    payload = _payload()
    parsed = parse_receipt_payload(payload)
    assert parsed.subject.repository == "anulum/demo"
    assert parsed.subject.audited_commit == "a" * 40
    assert parsed.subject.source_revision == "b" * 40
    assert parsed.subject.inventory_sha256 == "c" * 64
    assert parsed.generator.version == "0.9.0"
    assert parsed.generator.revision == "d" * 40
    assert parsed.generator.closure_sha256 == jcs_sha256({"assets": ASSETS, "closure": CLOSURE})
    assert parsed.captured_at == datetime(2026, 12, 20, 12, tzinfo=UTC)
    assert [call.path for call in parsed.invocations] == sorted(OUTPUTS.values())
    assert {call.entry_point for call in parsed.invocations} == set(ENTRY_POINTS)
    for call in parsed.invocations:
        assert call.sha256 == "0" * 64
        assert call.inputs == INPUTS[call.entry_point]
    assert set(ENTRY_POINTS) == set(OUTPUTS)


@pytest.mark.parametrize("locale", LOCALES)
def test_each_of_the_five_locales_is_accepted(locale: str) -> None:
    """A P12 export may be in any of the five locales."""
    payload = _changed(
        ("invocations", "@generate_p12_profile_aggregate", "inputs", "locale"), locale
    )
    assert parse_receipt_payload(payload).invocations


@pytest.mark.parametrize(
    "path",
    [
        ("invocations", "@generate_compliance_md", "inputs", "existing_text"),
        ("invocations", "@generate_compliance_md", "inputs", "reuse_toml_blob_id"),
        ("invocations", "@generate_compliance_md", "inputs", "ecosystem_aggregate_sha256"),
    ],
)
def test_a_nullable_member_takes_an_explicit_null(path: tuple[Any, ...]) -> None:
    """A nullable member is present with null when the producer has no value."""
    assert parse_receipt_payload(_changed(path, None)).invocations


def test_a_present_aggregate_and_empty_lists_are_accepted() -> None:
    """A digest in the aggregate slot, no decisions and no profiles are all valid."""
    payload = _payload()
    _resolve(payload, ("invocations", "@generate_practices_md", "inputs"))[
        "ecosystem_aggregate_sha256"
    ] = "9" * 64
    _resolve(payload, ("invocations", "@generate_compliance_md", "inputs"))[
        "decision_digests"
    ] = []
    _resolve(payload, ("invocations", "@generate_p12_profile_aggregate", "inputs"))[
        "profile_inputs"
    ] = []
    _resolve(payload, ("invocations", "@generate_p12_profile_aggregate", "inputs"))[
        "total_public_repositories"
    ] = MAX_SAFE_INTEGER
    _resolve(payload, ("invocations", "@generate_p12_profile_aggregate", "inputs"))[
        "standards_url"
    ] = "https://example.org:8443/standards/index.html"
    _resolve(payload, ("invocations", "@render_p12_profile_readme_section", "inputs"))[
        "total_public_repositories"
    ] = 0
    assert parse_receipt_payload(payload).invocations


def test_repository_names_at_their_length_limits_are_accepted() -> None:
    """A 100-character owner and name, and a 100-character profile name, are accepted."""
    payload = _changed(("subject", "repository"), "o" * 100 + "/" + "n" * 100)
    _resolve(payload, (*AGGREGATE, "profile_inputs", 0))["repository"] = "a" * 100
    assert parse_receipt_payload(payload).subject.repository == "o" * 100 + "/" + "n" * 100


def test_paths_and_urls_at_their_length_limits_are_accepted() -> None:
    """A 4096-character path and a 2048-character URL are the longest accepted."""
    payload = _changed((*EXISTING, "path"), "d" * 4096)
    url = "https://www.anulum.li/" + "s" * (2048 - len("https://www.anulum.li/"))
    _resolve(payload, AGGREGATE)["standards_url"] = url
    assert len(url) == 2048
    assert parse_receipt_payload(payload).invocations


NULLABLE = {"existing_text", "reuse_toml_blob_id", "ecosystem_aggregate_sha256"}


@pytest.mark.parametrize("entry_point", list(ENTRY_POINTS))
def test_every_other_input_member_refuses_null(entry_point: str) -> None:
    """Only the three nullable members take null; any other null input is refused."""
    names = [name for name in ENTRY_POINTS[entry_point] if name not in NULLABLE]
    assert names
    for name in names:
        payload = _changed(("invocations", f"@{entry_point}", "inputs", name), None)
        code = SELECTOR if name in {"selected_output", "locale"} else MALFORMED
        _refused(payload, code)


OBJECTS: list[tuple[Any, ...]] = [
    (),
    ("subject",),
    ("generator",),
    ("generator", "closure", 0),
    ("generator", "assets", 0),
    ("invocations", 0),
    ("invocations", 0, "output"),
    ("invocations", "@generate_compliance_md", "inputs", "existing_text"),
    ("invocations", "@render_readme_standards_section", "inputs", "readme"),
    ("invocations", "@generate_p12_profile_aggregate", "inputs", "profile_inputs", 0),
    *[("invocations", f"@{entry_point}", "inputs") for entry_point in ENTRY_POINTS],
]


@pytest.mark.parametrize("path", OBJECTS)
def test_every_object_is_closed_against_an_extra_member(path: tuple[Any, ...]) -> None:
    """A member the frozen shape does not name is refused at every depth."""
    payload = _payload()
    _resolve(payload, path)["extra"] = None
    assert "must hold exactly" in _refused(payload)


@pytest.mark.parametrize("path", OBJECTS)
def test_every_member_of_every_object_is_required(path: tuple[Any, ...]) -> None:
    """Dropping any one member, nullable ones included, is refused."""
    names = list(_resolve(_payload(), path))
    for name in names:
        payload = _payload()
        del _resolve(payload, path)[name]
        assert "must hold exactly" in _refused(payload)


@pytest.mark.parametrize("path", OBJECTS)
def test_an_object_given_as_another_type_is_refused(path: tuple[Any, ...]) -> None:
    """A list where an object belongs is refused."""
    if not path:
        _refused([])
        return
    _refused(_changed(path, []))


LOCK_PATH = ("invocations", "@generate_practices_md", "inputs")
COMPLIANCE = ("invocations", "@generate_compliance_md", "inputs")
AGGREGATE = ("invocations", "@generate_p12_profile_aggregate", "inputs")
EXISTING = (*COMPLIANCE, "existing_text")
SECTION = ("invocations", "@render_p12_profile_readme_section", "inputs")
MALFORMED_VALUES: list[tuple[tuple[Any, ...], Any]] = [
    (("schema_version",), "rigor.standards.ordinantia-regeneration.v2"),
    (("subject", "repository"), "demo"),
    (("subject", "repository"), "anulum/demo/extra"),
    (("subject", "repository"), "anulum/de mo"),
    (("subject", "repository"), "an ulum/demo"),
    (("subject", "repository"), "anu.lum/demo"),
    (("subject", "repository"), "anulum/.demo"),
    (("subject", "repository"), "o" * 101 + "/demo"),
    (("subject", "repository"), "anulum/" + "d" * 101),
    (("subject", "repository"), 7),
    (("subject", "audited_commit"), "A" * 40),
    (("subject", "audited_commit"), "a" * 39),
    (("subject", "source_revision"), None),
    (("subject", "inventory_sha256"), "c" * 63),
    (("generator", "name"), "other"),
    (("generator", "version"), ""),
    (("generator", "version"), "v" * 129),
    (("generator", "version"), 1),
    (("generator", "revision"), "d" * 41),
    (("generator", "closure"), {}),
    (("generator", "assets"), None),
    (("generator", "closure", 0, "module"), "other.module"),
    (("generator", "closure", 0, "module"), "ordinantia."),
    (("generator", "closure", 0, "module"), "ordinantia.Generators"),
    (("generator", "closure", 0, "sha256"), "x" * 64),
    (("generator", "assets", 0, "path"), "/schemas/standards.json"),
    (("generator", "assets", 0, "sha256"), None),
    (("invocations",), []),
    (("invocations",), {}),
    (("invocations",), 5),
    (("invocations", 0, "entry_point"), "build_inhouse_ai_statement"),
    (("invocations", 0, "entry_point"), 3),
    (("invocations", 0, "mode"), "preview"),
    (("invocations", 0, "output", "kind"), "tracked-generated"),
    (("invocations", 0, "output", "sha256"), "0" * 65),
    (("invocations", 0, "output", "path"), ""),
    (("invocations", 0, "output", "path"), "./AGENTS.md"),
    (("invocations", 0, "output", "path"), ["AGENTS.md"]),
    ((*EXISTING, "path"), ""),
    ((*EXISTING, "path"), "docs/../COMPLIANCE.md"),
    ((*EXISTING, "path"), "docs//COMPLIANCE.md"),
    ((*EXISTING, "path"), "./COMPLIANCE.md"),
    ((*EXISTING, "path"), "docs/"),
    ((*EXISTING, "path"), "docs\\COMPLIANCE.md"),
    ((*EXISTING, "path"), "d" * 4097),
    ((*EXISTING, "path"), 7),
    ((*LOCK_PATH, "effective_profile_lock_sha256"), None),
    ((*LOCK_PATH, "ecosystem_aggregate_sha256"), "9" * 63),
    ((*COMPLIANCE, "existing_text", "blob_id"), "7" * 39),
    ((*COMPLIANCE, "existing_text", "path"), "../COMPLIANCE.md"),
    ((*COMPLIANCE, "reuse_toml_blob_id"), "8"),
    ((*COMPLIANCE, "decision_digests"), "9" * 64),
    ((*COMPLIANCE, "decision_digests"), ["9" * 64, "9" * 64]),
    ((*COMPLIANCE, "decision_digests"), ["9" * 64, "8" * 64]),
    ((*COMPLIANCE, "decision_digests"), ["z" * 64]),
    (("invocations", "@render_readme_standards_section", "inputs", "readme"), None),
    ((*AGGREGATE, "profile_inputs"), {}),
    ((*AGGREGATE, "profile_inputs", 0, "repository"), "anulum/alpha"),
    ((*AGGREGATE, "profile_inputs", 0, "repository"), ".alpha"),
    ((*AGGREGATE, "profile_inputs", 0, "repository"), "al pha"),
    ((*AGGREGATE, "profile_inputs", 0, "repository"), "a" * 101),
    ((*AGGREGATE, "profile_inputs", 0, "repository"), 1),
    ((*AGGREGATE, "profile_inputs", 0, "effective_profile_lock_sha256"), "2"),
    ((*AGGREGATE, "public_inventory_sha256"), None),
    ((*AGGREGATE, "total_public_repositories"), -1),
    ((*AGGREGATE, "total_public_repositories"), True),
    ((*AGGREGATE, "total_public_repositories"), 12.0),
    ((*AGGREGATE, "total_public_repositories"), "12"),
    ((*AGGREGATE, "total_public_repositories"), MAX_SAFE_INTEGER + 1),
    ((*AGGREGATE, "decision_digests"), None),
    ((*SECTION, "readme_path"), "/profile/README.md"),
    ((*SECTION, "readme_blob_id"), "b" * 63),
    ((*SECTION, "readme_text_sha256"), "c" * 40),
    (("captured_at",), "2026-12-20T12:00:00.5Z"),
    (("captured_at",), "2026-12-20T12:00:00+00:00"),
    (("captured_at",), "2026-12-20 12:00:00Z"),
    (("captured_at",), "2026-13-20T12:00:00Z"),
    (("captured_at",), 1797768000),
]


@pytest.mark.parametrize(("path", "value"), MALFORMED_VALUES)
def test_each_malformed_member_is_refused(path: tuple[Any, ...], value: Any) -> None:
    """A malformed value at any depth is ``receipt-payload-malformed``."""
    _refused(_changed(path, value))


URLS = [
    "http://www.anulum.li/standards/",
    "https://",
    "https:///standards/",
    "https://user@www.anulum.li/",
    "https://www.anulum.li/standards/?lang=sk",
    "https://www.anulum.li/standards/#p12",
    "https://www.anulum.li/stand ards/",
    "https://www.anulum.li/standards/\u0085",
    "https://www.anulum.li/standards/\x7f",
    "https://www.anulum.li:0/",
    "https://www.anulum.li:/",
    "HTTPS://www.anulum.li/standards/",
    "https://www.anulum.li:70000/",
    "https://www.anulum.li:port/",
    "www.anulum.li/standards/",
    "https://www.anulum.li/" + "s" * (2049 - len("https://www.anulum.li/")),
    None,
]


@pytest.mark.parametrize("url", URLS)
def test_the_standards_url_must_be_a_plain_absolute_https_url(url: Any) -> None:
    """User information, a query, a fragment, controls and bad ports are refused (f636)."""
    _refused(_changed((*AGGREGATE, "standards_url"), url))


@pytest.mark.parametrize(
    "path",
    [
        ("generator", "closure"),
        ("generator", "assets"),
        (*AGGREGATE, "profile_inputs"),
        ("invocations",),
    ],
)
def test_keyed_lists_must_be_sorted_and_unique(path: tuple[Any, ...]) -> None:
    """Reversed or repeated entries give a second canonical form and are refused."""
    payload = _payload()
    entries = _resolve(payload, path)
    if len(entries) == 1:
        entries.append(copy.deepcopy(entries[0]))
    else:
        entries.reverse()
    assert "sorted and unique" in _refused(payload)
    payload = _payload()
    entries = _resolve(payload, path)
    entries[1:] = [copy.deepcopy(entries[0])] if len(entries) > 1 else []
    entries.append(copy.deepcopy(entries[0]))
    assert "sorted and unique" in _refused(payload)


def test_profile_inputs_are_unique_by_repository_whatever_their_locks() -> None:
    """Two locks for one repository are refused, not merged."""
    payload = _payload()
    profiles = _resolve(payload, (*AGGREGATE, "profile_inputs"))
    profiles[1]["repository"] = profiles[0]["repository"]
    assert "by repository" in _refused(payload)


def test_a_stated_closure_digest_must_be_the_recomputed_one() -> None:
    """``closure_sha256`` is recomputed over the assets and the closure, never trusted."""
    payload = _changed(("generator", "closure_sha256"), "e" * 64)
    assert "closure's digest" in _refused(payload)
    payload = _payload()
    payload["generator"]["assets"] = []
    assert "closure's digest" in _refused(payload)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ((*AGGREGATE, "selected_output"), "p12-readme-section"),
        ((*SECTION, "selected_output"), "p12-aggregate"),
        ((*AGGREGATE, "selected_output"), "p12-other"),
        ((*SECTION, "selected_output"), None),
        ((*AGGREGATE, "locale"), "fr"),
        ((*SECTION, "locale"), "SK"),
        ((*SECTION, "locale"), None),
    ],
)
def test_a_crossed_selection_or_unknown_locale_is_unsupported(
    path: tuple[Any, ...], value: Any
) -> None:
    """A selected output that is not its entry point's, or a sixth locale, is unsupported."""
    _refused(_changed(path, value), SELECTOR)


def test_the_statement_helper_is_never_an_entry_point() -> None:
    """``build_inhouse_ai_statement`` is nested only (P12 inputs amendment)."""
    assert "build_inhouse_ai_statement" not in ENTRY_POINTS
    payload = _changed(("invocations", 0, "entry_point"), "build_inhouse_ai_statement")
    assert "entry_point is not one of" in _refused(payload)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("generator", "version"), "0.9.0-\ud800"),
        (("subject", "repository"), "\udc00"),
        ((*AGGREGATE, "total_public_repositories"), 2**63),
    ],
)
def test_a_payload_outside_i_json_is_refused_before_its_shape(
    path: tuple[Any, ...], value: Any
) -> None:
    """Lone surrogates and integers beyond the safe range leave RFC 8785 undefined (f636)."""
    assert "not I-JSON" in _refused(_changed(path, value))


def test_an_unpaired_surrogate_in_a_member_name_is_refused() -> None:
    """The I-JSON check reaches member names as well as values."""
    payload = _payload()
    payload["generator"]["\ud800"] = None
    assert "not I-JSON" in _refused(payload)


def _envelope(document: Any) -> bytes:
    """Return a receipt file's bytes.

    Parameters
    ----------
    document : Any
        The envelope document.

    Returns
    -------
    bytes
        Its JSON encoding.
    """
    return json.dumps(document, ensure_ascii=False).encode()


def test_an_envelope_splits_into_its_payload_and_signature() -> None:
    """The payload comes back unparsed with the signature beside it."""
    signature = {"key_id": "k", "public_key_hex": "0" * 64, "signature_hex": "1" * 128}
    payload, found = parse_receipt_envelope(
        _envelope({"payload": _payload(), "signature": signature})
    )
    assert payload == _payload()
    assert found == signature
    assert parse_receipt_payload(payload).generator.version == "0.9.0"


@pytest.mark.parametrize(
    "data",
    [
        b"\xff",
        b"{",
        b'{"payload": {}, "payload": {}, "signature": {}}',
        b'{"payload": {"a": NaN}, "signature": {}}',
        b"[]",
        b'{"payload": {}}',
        b'{"payload": {}, "signature": {}, "extra": 1}',
        b'{"payload": [], "signature": {}}',
        b"[" * 100000,
    ],
)
def test_a_malformed_envelope_is_refused(data: bytes) -> None:
    """Bad UTF-8, bad JSON, repeated names, NaN, depth and extra members are all refused."""
    with pytest.raises(ReceiptPayloadError) as caught:
        parse_receipt_envelope(data)
    assert caught.value.code == MALFORMED


def test_an_envelope_payload_that_is_not_i_json_is_refused_when_parsed() -> None:
    """A lone surrogate escaped in the file reaches the payload parser and is refused."""
    payload = _payload()
    text = json.dumps({"payload": payload, "signature": {}}).replace("0.9.0", "0.9.0-\\ud800")
    found, _ = parse_receipt_envelope(text.encode())
    assert "not I-JSON" in _refused(found)


def test_the_default_refusal_code_is_malformed() -> None:
    """An error made without a code reports the malformed payload."""
    assert ReceiptPayloadError("x").code == MALFORMED
    assert ReceiptPayloadError("x", SELECTOR).code == SELECTOR


def test_the_codes_and_the_schema_are_the_published_strings() -> None:
    """Refusal codes and the schema version are a contract with ORDINANTIA and readers."""
    assert MALFORMED == "receipt-payload-malformed"
    assert SELECTOR == "receipt-selector-unsupported"
    assert PAYLOAD_SCHEMA == "rigor.standards.ordinantia-regeneration.v1"
