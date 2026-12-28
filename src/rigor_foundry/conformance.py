# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — evidence-bound release documents
"""Render reviewed claims into one consistent set of release surfaces.

The generator reads nothing but one typed object, :class:`ConformanceInputs`,
whose fields are the declaration of its inputs: the 15 metadata values the
addendum generator passes, the README it rewrites, and the standards and
practices rows. It opens no file and reads no clock, environment or network, so a
recorded set of inputs regenerates the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date as calendar_date
from typing import Final

PREDICATE = "https://anulum.li/attestations/conformance/v1"
TESTED = {"certified", "conformance-tested"}
STANDARD = TESTED | {"implements", "aligned", "planned"}
PRACTICE = {"enforced in CI", "measured", "planned"}
STATEMENT = "conformance.intoto.json"
OUTPUTS: Final = (
    "COMPLIANCE.md",
    "PRACTICES.md",
    "README.md",
    STATEMENT,
    "discoverability.json",
    "software.jsonld",
)
METADATA_KEYS: Final = (
    "annotations",
    "date",
    "files",
    "input_sha256",
    "license",
    "lock_digest",
    "project",
    "receipts",
    "regulatory",
    "rehearsal",
    "repository",
    "revision",
    "targets",
    "version",
    "visibility",
)
TARGET_STATES: Final = ("open", "not applicable yet")
"""What a document may say of a target; a target that was reached is a claim with its proof."""
REHEARSAL_NOTICE: Final = (
    "Rehearsal. The standard packs behind this file carry no production signature, "
    "so it proves nothing and must not be published."
)
"""What every readable output of a rehearsal says first."""
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_COMMIT: Final = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_LINE: Final = re.compile(r"[1-9][0-9]*")


@dataclass(frozen=True)
class Claim:
    """A checked control mapping containing only public-facing fields.

    ``evidence`` is empty for a planned claim and for no other.
    """

    name: str
    status: str
    evidence: str
    topic: str
    mapping: str = ""
    detail: str = ""


def _text(value: object, name: str, pattern: re.Pattern[str] | None = None) -> str:
    """Return a non-empty string metadata value, or refuse it."""
    if not isinstance(value, str) or not value or (pattern and not pattern.fullmatch(value)):
        raise ValueError(f"conformance metadata {name} is malformed")
    return value


def _strings(value: object, name: str) -> dict[str, str]:
    """Return a mapping of strings to strings, or refuse it."""
    if not isinstance(value, Mapping) or not all(
        isinstance(key, str) and isinstance(item, str) for key, item in value.items()
    ):
        raise ValueError(f"conformance metadata {name} must map strings to strings")
    return dict(value)


@dataclass(frozen=True)
class ConformanceMetadata:
    """The 15 metadata values ``render`` reads, typed, with no default and no extra.

    ``rehearsal`` says that the lock rests on packs without a production signature.
    ``annotations`` holds ``(source line, licence expression)`` pairs in ascending
    line order, so a round trip through sorted JSON keys cannot reorder them.
    ``targets`` holds the name of each external standard that is only a target, with one
    of :data:`TARGET_STATES`.
    """

    annotations: tuple[tuple[int, str], ...]
    date: str
    files: tuple[tuple[str, str], ...]
    input_sha256: str
    license: str
    lock_digest: str
    project: str
    receipts: tuple[str, ...]
    regulatory: str
    rehearsal: bool
    repository: str
    revision: str
    targets: tuple[tuple[str, str], ...]
    version: str
    visibility: str

    @classmethod
    def from_mapping(cls, metadata: Mapping[str, object]) -> ConformanceMetadata:
        """Return the typed metadata of a mapping that holds exactly the 15 declared keys.

        Parameters
        ----------
        metadata : Mapping[str, object]
            The metadata, as the addendum generator builds it or a record holds it.

        Returns
        -------
        ConformanceMetadata
            The values, annotation lines in ascending numeric order.

        Raises
        ------
        ValueError
            When a key is missing or extra, an annotation line is not a canonical
            positive decimal, or a value is malformed.
        """
        keys = set(metadata)
        if keys != set(METADATA_KEYS):
            missing, extra = sorted(set(METADATA_KEYS) - keys), sorted(keys - set(METADATA_KEYS))
            raise ValueError(f"conformance metadata keys: missing {missing}, extra {extra}")
        annotations = _strings(metadata["annotations"], "annotations")
        if not all(_LINE.fullmatch(line) for line in annotations):
            raise ValueError("conformance metadata annotation lines must be canonical decimals")
        files = _strings(metadata["files"], "files")
        if not all(_HEX64.fullmatch(value) for value in files.values()):
            raise ValueError("conformance metadata files must map names to SHA-256 digests")
        receipts = metadata["receipts"]
        if isinstance(receipts, str) or not isinstance(receipts, Sequence):
            raise ValueError("conformance metadata receipts must be a list")
        rehearsal = metadata["rehearsal"]
        if not isinstance(rehearsal, bool):
            raise ValueError("conformance metadata rehearsal must be true or false")
        targets = _strings(metadata["targets"], "targets")
        if not all(targets) or not set(targets.values()) <= set(TARGET_STATES):
            raise ValueError("conformance metadata targets must be open or not applicable yet")
        dated = _text(metadata["date"], "date")
        if calendar_date.fromisoformat(dated).isoformat() != dated:
            raise ValueError("conformance metadata date must be a calendar date")
        return cls(
            annotations=tuple(sorted((int(line), text) for line, text in annotations.items())),
            date=dated,
            files=tuple(sorted(files.items())),
            input_sha256=_text(metadata["input_sha256"], "input_sha256", _HEX64),
            license=_text(metadata["license"], "license"),
            lock_digest=_text(metadata["lock_digest"], "lock_digest", _HEX64),
            project=_text(metadata["project"], "project"),
            receipts=tuple(_text(item, "receipts", _HEX64) for item in receipts),
            regulatory=_text(metadata["regulatory"], "regulatory"),
            rehearsal=rehearsal,
            repository=_text(metadata["repository"], "repository"),
            revision=_text(metadata["revision"], "revision", _COMMIT),
            targets=tuple(sorted(targets.items())),
            version=_text(metadata["version"], "version"),
            visibility=_text(metadata["visibility"], "visibility", re.compile("public|private")),
        )

    def to_mapping(self) -> dict[str, object]:
        """Return the metadata as ``render`` and its attestation read it, lines in numeric order."""
        return {
            "annotations": {str(line): text for line, text in self.annotations},
            "date": self.date,
            "files": dict(self.files),
            "input_sha256": self.input_sha256,
            "license": self.license,
            "lock_digest": self.lock_digest,
            "project": self.project,
            "receipts": list(self.receipts),
            "regulatory": self.regulatory,
            "rehearsal": self.rehearsal,
            "repository": self.repository,
            "revision": self.revision,
            "targets": dict(self.targets),
            "version": self.version,
            "visibility": self.visibility,
        }


@dataclass(frozen=True)
class ConformanceInputs:
    """Everything the generator reads: its complete, typed input declaration."""

    metadata: ConformanceMetadata
    readme: bytes
    standards: tuple[Claim, ...]
    practices: tuple[Claim, ...]


def own_licences(expression: str) -> tuple[str, ...]:
    """Return the licences of a project that SPDX does not list.

    Parameters
    ----------
    expression : str
        The project's licence, such as ``Apache-2.0 AND LicenseRef-Example``.

    Returns
    -------
    tuple[str, ...]
        The ``LicenseRef-`` identifiers, in their order.
    """
    return tuple(part for part in expression.split(" AND ") if part.startswith("LicenseRef-"))


def licence_text(identifier: str) -> str:
    """Return the path of a licence's text, where the REUSE specification puts it.

    Parameters
    ----------
    identifier : str
        The licence identifier.

    Returns
    -------
    str
        The path from the root of the tree.
    """
    return f"LICENSES/{identifier}.txt"


def digest(data: bytes) -> str:
    """Hash the exact bytes a consumer will read."""
    return hashlib.sha256(data).hexdigest()


def encode(value: object) -> bytes:
    """Use deterministic UTF-8 JSON without a trailing newline."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


_LEGACY = ("<!-- begin generated standards -->", "<!-- end generated standards -->")
STANDARDS_MARKERS = ("<!-- standards:start -->", "<!-- standards:end -->")
"""Opening and closing comments for the generated Standards section of a marked README."""
_LOGO = ("<!-- logo-block:start -->", "<!-- logo-block:end -->")


def brand_position(text: str) -> tuple[int, tuple[str, str]]:
    """Locate the logo block and select the matching Standards comments.

    Parameters
    ----------
    text : str
        The complete decoded README, including any existing Standards section.

    Returns
    -------
    tuple[int, tuple[str, str]]
        The character offset of the opening logo comment and the pair of Standards
        comments. In an older unmarked README the offset points to the centred
        HTML block and the pair uses the older generated section comments.

    Raises
    ------
    ValueError
        If the logo block is missing, empty or ambiguous, or the comments mix
        formats or appear out of order.
    """
    matches = list(
        re.finditer(r'(?m)^<p align="center">\r?\n[^\n]*\n[^\n]*protoscience_logo\.', text)
    )
    markers = re.findall(r"<!--\s*(?:logo-block|standards):[^>]*-->", text)
    if markers:
        if markers not in (list(_LOGO), [*STANDARDS_MARKERS, *_LOGO]) or any(
            m in text for m in _LEGACY
        ):
            raise ValueError("ambiguous README markers")
        start, stop = (text.index(marker) for marker in _LOGO)
        if any(not start < hit.start() < stop for hit in matches):
            raise ValueError("brand outside the declared logo block")
        if not text[start + len(_LOGO[0]) : stop].strip():
            raise ValueError("empty logo block")
        return start, STANDARDS_MARKERS
    if len(matches) != 1:
        raise ValueError("expected a single brand block")
    return matches[0].start(), _LEGACY


def readme_prefix(text: str, start: int, begin: str, end: str) -> str:
    """Return the README text preceding the Standards section or the logo block.

    Parameters
    ----------
    text : str
        The complete decoded README passed to :func:`brand_position`.
    start : int
        The character offset of the logo block returned by :func:`brand_position`.
    begin : str
        The opening Standards comment selected for this README.
    end : str
        The corresponding closing Standards comment.

    Returns
    -------
    str
        The original prefix, including its whitespace. With no generated section
        this includes everything before the logo block.

    Raises
    ------
    ValueError
        If the heading and comments do not delimit a single generated section
        immediately before the logo block, or removing it would discard prose.
    """
    before = text[:start]
    headings = list(re.finditer(r"(?im)^##[ \t]+Standards[ \t]*\r?$", text))
    if text.count(begin) != len(headings) or text.count(end) != len(headings):
        raise ValueError("ambiguous standards markers")
    if headings:
        heading = headings[0]
        if (
            len(headings) != 1
            or heading.start() >= start
            or not before[: heading.start()].rstrip().endswith(begin)
        ):
            raise ValueError("ambiguous existing standards section")
        replacement = before[heading.start() :]
        if not replacement.rstrip().endswith(end):
            raise ValueError("non-generated material before logo")
        before = before[: before.index(begin)]
    return before


def _readme(original: bytes, standards: Sequence[Claim], notices: Sequence[str]) -> bytes:
    text = original.decode("utf-8")
    start, (begin, end) = brand_position(text)
    before = readme_prefix(text, start, begin, end)
    after = text[start:]
    lines = [begin, "## Standards", "", *(line for text in notices for line in (text, ""))]
    for label, statuses in (
        ("Conforms (tested)", TESTED),
        ("Implements", {"implements"}),
        ("Aligned", {"aligned"}),
    ):
        links = [
            f"[{c.name}](COMPLIANCE.md#standard-{i})"
            for i, c in enumerate(standards, 1)
            if c.status in statuses
        ]
        if links:
            lines.append(f"**{label}** — " + " · ".join(links))
    lines.extend(
        [
            "",
            "[Evidence](COMPLIANCE.md) · [Engineering practices](PRACTICES.md)",
            "",
            end,
            "",
            "",
        ]
    )
    newline = "\r\n" if "\r\n" in text else "\n"
    return (before + newline.join(lines) + after).encode()


def _targets(targets: Sequence[tuple[str, str]]) -> str:
    """Return the section of the external standards that are only targets, if there are any."""
    if not targets:
        return ""
    listed = "\n".join(f"- {name}: {state}" for name, state in targets)
    return (
        "\n## Targets\n\nThe project works towards these external standards. "
        f"None of them is stated as reached.\n\n{listed}\n"
    )


def _table(rows: Sequence[Claim], *, standards: bool) -> str:
    lines = [
        "| Name | Status | Evidence | "
        + ("Detail" if standards else "OpenSSF / NIST SSDF")
        + " |",
        "| --- | --- | --- | --- |",
    ]
    for i, c in enumerate(rows, 1):
        anchor = f'<a id="standard-{i}"></a>' if standards else ""
        proof = f"[Proof]({c.evidence})" if c.evidence else "—"
        lines.append(
            f"| {anchor}{c.name} | {c.status} {c.detail} | {proof} | {c.mapping or '—'} |"
        )
    return "\n".join(lines) + "\n"


def render(
    metadata: Mapping[str, object],
    readme: bytes,
    standards: Sequence[Claim],
    practices: Sequence[Claim],
) -> dict[str, bytes]:
    """Derive unsigned signing inputs and all documents from the same checked rows.

    Parameters
    ----------
    metadata : Mapping[str, object]
        Exactly the 15 declared metadata values.
    readme : bytes
        The README the generator rewrites.
    standards : Sequence[Claim]
        The standards rows.
    practices : Sequence[Claim]
        The engineering-practice rows.

    Returns
    -------
    dict[str, bytes]
        The six outputs, by path.

    Raises
    ------
    ValueError
        When the metadata are not exactly the declared values, or the README or
        the rows cannot be rendered.
    """
    inputs = ConformanceInputs(
        ConformanceMetadata.from_mapping(metadata), readme, tuple(standards), tuple(practices)
    )
    return render_inputs(inputs)


def render_inputs(inputs: ConformanceInputs) -> dict[str, bytes]:
    """Return the six outputs of one complete, typed input declaration.

    Parameters
    ----------
    inputs : ConformanceInputs
        The metadata, the README and the rows.

    Returns
    -------
    dict[str, bytes]
        The six outputs, by path.

    Raises
    ------
    ValueError
        When the README or the rows cannot be rendered, a planned row names evidence,
        or another row names none.
    """
    metadata = inputs.metadata.to_mapping()
    readme, standards, practices = inputs.readme, inputs.standards, inputs.practices
    if any(bool(c.evidence) is (c.status == "planned") for c in (*standards, *practices)):
        raise ValueError("every claim needs evidence, except a planned one, which has none")
    annotations = dict(inputs.metadata.annotations)
    receipts = list(inputs.metadata.receipts)
    identity = f"{metadata['repository']} {metadata['version']} · {metadata['date']}"
    header = f"{identity}\n\nGenerated by RIGOR-FOUNDRY from commit `{metadata['revision']}` and EffectiveProfileLock `{metadata['lock_digest']}`.\n\n"
    notice = f"> **{REHEARSAL_NOTICE}**" if inputs.metadata.rehearsal else ""
    header += f"{notice}\n\n" if notice else ""
    own = own_licences(inputs.metadata.license) if inputs.metadata.visibility == "public" else ()
    terms = " · ".join(f"[{name}]({licence_text(name)})" for name in own)
    terms = f"Licence: {terms}" if own else ""
    header += f"{terms}\n\n" if own else ""
    license_text = inputs.metadata.license
    if license_text == "AGPL-3.0-or-later":
        license_text += " (baseline). Hybrid and bespoke licensing reserved by the rights holder; commercial licences available."
    compliance = (
        "# Compliance\n\n"
        + header
        + "Receipt digests — "
        + ", ".join(receipts)
        + "\n\n## Standards\n\n"
        + _table(standards, standards=True)
        + _targets(inputs.metadata.targets)
    )
    paths = "\n".join(
        f"- [Path rules](REUSE.toml#L{line}) — `{expression}`"
        for line, expression in annotations.items()
    )
    compliance += f"""
## Licensing and security

{license_text}

Per-path REUSE declarations (audit status pending verification)

{paths}

See [licence](LICENSE), [contributions](CONTRIBUTING.md) and [security policy and reporting](SECURITY.md).

## Data, accessibility and regulation

{metadata["regulatory"]}

Developed with the in-house agentic system AGENTIC-COORDINATION-ASSURANCE-AND-CONTINUITY-SYSTEMS under the owner's accountability. Required controls include independent cross-vendor review, executable gates, signed completion receipts and reproducible releases.
"""
    practices_md = "# Engineering practices\n\n" + header + _table(practices, standards=False)
    tested = [c for c in standards if c.status in TESTED]
    topics = sorted(
        {c.topic for c in tested + [p for p in practices if p.status == "enforced in CI"]}
    )
    if len(topics) > 20:
        raise ValueError("too many eligible topics")
    base = f"https://github.com/{metadata['repository']}/blob/v{metadata['version']}/"
    discovery = {
        "topics": topics,
        "keywords": topics,
        "links": {"Compliance": base + "COMPLIANCE.md", "Practices": base + "PRACTICES.md"},
    }
    linked = {
        "@context": {"@vocab": "https://schema.org/", "dct": "http://purl.org/dc/terms/"},
        "@type": "SoftwareSourceCode",
        "name": metadata["repository"],
        "keywords": topics,
        "dct:conformsTo": [c.name for c in tested],
    }
    if own:
        discovery["license"] = inputs.metadata.license
        linked["license"] = [base + licence_text(name) for name in own]
    if notice:
        discovery["rehearsal"] = REHEARSAL_NOTICE
        linked["creativeWorkStatus"] = REHEARSAL_NOTICE
    outputs = {
        "README.md": _readme(readme, standards, [text for text in (notice, terms) if text]),
        "COMPLIANCE.md": compliance.encode(),
        "PRACTICES.md": practices_md.encode(),
        "discoverability.json": encode(discovery),
        "software.jsonld": encode(linked),
    }
    predicate = dict(
        metadata, standards=[vars(c) for c in standards], practices=[vars(c) for c in practices]
    )
    subjects = [
        {"name": name, "digest": {"sha256": digest(data)}}
        for name, data in sorted(outputs.items())
    ]
    outputs[STATEMENT] = encode(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": PREDICATE,
            "subject": subjects,
            "predicate": predicate,
        }
    )
    return outputs


def verify_release(
    expected: Mapping[str, bytes],
    staged: Mapping[str, bytes],
    envelope: bytes,
    *,
    verify_hybrid: Callable[[bytes], tuple[str, bytes]],
) -> None:
    """Check the host-verified DSSE payload and every byte against fresh generator output.

    Parameters
    ----------
    expected : Mapping[str, bytes]
        The six outputs, generated anew by the host.
    staged : Mapping[str, bytes]
        The six outputs that are to be released.
    envelope : bytes
        The DSSE envelope over the statement.
    verify_hybrid : Callable[[bytes], tuple[str, bytes]]
        The host's verifier, which returns the media type and the payload.

    Raises
    ------
    ValueError
        When a file is missing or differs, or the outputs are those of a rehearsal.
    """
    if (
        not envelope
        or set(expected)
        != {
            "README.md",
            "COMPLIANCE.md",
            "PRACTICES.md",
            "discoverability.json",
            "software.jsonld",
            STATEMENT,
        }
        or dict(staged) != dict(expected)
    ):
        raise ValueError("a release file is missing or differs, or the statement is unsigned")
    if json.loads(expected[STATEMENT])["predicate"]["rehearsal"] is not False:
        raise ValueError("a rehearsal cannot be released")
    check_statement(expected[STATEMENT], *verify_hybrid(envelope))


def check_statement(expected: bytes, media: str, payload: bytes) -> None:
    """Compare the verified bytes returned by the independent trust service."""
    if media != "application/vnd.in-toto+json" or payload != expected:
        raise ValueError("the signed statement differs from the generated one")
