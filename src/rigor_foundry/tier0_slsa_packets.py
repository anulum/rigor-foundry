# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 SLSA verification packets
"""Read sealed SLSA verification packets and decide whether one verifies a release (R02).

Ported from the ecosystem's reviewed Tier 0 v2 checker (its R02 verification
rules; sha256 ``78c962c9…``). A packet is a directory whose ``SHA256SUMS`` names
and hashes every file. Its JSON files are attestation bundles; its other files
are verification transcripts. A packet verifies a release when one
transcript segment runs ``gh attestation verify`` against a bundle of that
repository's signer workflow, or ``slsa-verifier verify-artifact`` against a
generator provenance of its source, with a matching subject digest and no
failure in that segment.

Three changes from the checker. Each file is read once and the same bytes are hashed and
parsed, so no file can change between the two. Packets are found both directly under a
group folder and one level deeper, under a project folder, which is where evidence is
filed today. And the command has to bind the release, not only the repository: a packet
of an earlier release proves nothing about the newest one. For ``gh`` that means the
release's commit as signer and source digest, its tag as source reference and no
self-hosted runner; for ``slsa-verifier`` its source tag. The module stays
AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules, by the rights
holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .tier0_slsa_workflows import EXPECTED_OWNER, Release

SLSA_EVIDENCE_NAME_RE = re.compile(
    r"(?:attest|slsa|provenance|(?<![a-z0-9])r02(?![a-z0-9]))", re.IGNORECASE
)
SHA256SUM_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?(.+)$")
MAX_EVIDENCE_BYTES = 1_048_576
MAX_BUNDLE_BYTES = 16 * 1024 * 1024
ARTIFACT_DIGEST_HEX_RE = re.compile(
    r"(?:sha256:([0-9a-f]{64})|^([0-9a-f]{64})\s+\*?\S+\.(?:whl|tar\.gz|tgz|zip|conda)\b)",
    re.IGNORECASE | re.MULTILINE,
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
GH_VERSION_RE = re.compile(r"\bgh\s+version\s+\d+\.\d+", re.IGNORECASE)
SLSA_VERIFIER_VERSION_RE = re.compile(
    r"\bslsa-verifier(?:\s+version)?[:\s]+v?\d+\.\d+", re.IGNORECASE
)
GH_ATTEST_VERIFY_RE = re.compile(r"\bgh\s+attestation\s+verify\b", re.IGNORECASE)
GH_BUNDLE_FLAG_RE = re.compile(r"(?:--bundle|-b)(?:=|\s+)[\"']?([^\"'\s]+)", re.IGNORECASE)
SLSA_VERIFY_ARTIFACT_RE = re.compile(r"\bslsa-verifier\s+verify-artifact\b", re.IGNORECASE)
SLSA_PROV_FLAG_RE = re.compile(r"--provenance-path(?:=|\s+)[\"']?([^\"'\s]+)", re.IGNORECASE)
VERIFY_CMD_START_RE = re.compile(
    r"^\s*(?:[$>+]\s+)?(gh\s+attestation\s+verify|slsa-verifier\s+verify-artifact)\b",
    re.IGNORECASE,
)
SHELL_PROMPT_LINE_RE = re.compile(r"^\s*\$\s+\S")
SEG_SHA256_RE = re.compile(r"sha256:([0-9a-f]{64})", re.IGNORECASE)


@dataclass(frozen=True)
class BundleInfo:
    """What an attestation bundle states: its subject digests and its predicates."""

    subject_digests: frozenset[str]
    predicates: tuple[str, ...]


@dataclass(frozen=True)
class VerifiedPacket:
    """A sealed verification packet whose every file matched its ``SHA256SUMS`` line."""

    transcripts: tuple[str, ...]
    gh_bundles: Mapping[str, BundleInfo]
    slsa_bundles: Mapping[str, BundleInfo]
    artifact_digests: frozenset[str]


def decode_b64_json(text: str) -> dict[str, object] | None:
    """Return the JSON object a standard or URL-safe base64 text encodes, or ``None``.

    Parameters
    ----------
    text : str
        The base64 text; whitespace is ignored and missing padding is restored. Any other
        character outside the alphabets is refused, so no two payloads are read as one.

    Returns
    -------
    dict[str, object] | None
        The decoded object, or ``None`` for empty, malformed or non-object input.
    """
    cleaned = "".join(text.split())
    if not cleaned:
        return None
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def parse_bundle_info(body: str) -> BundleInfo | None:
    """Return the subject digests and predicates of a bundle, or ``None``.

    A bundle is one JSON object or JSON lines; each object is a DSSE envelope
    (optionally under ``dsseEnvelope``) whose base64 payload is an in-toto
    statement.

    Parameters
    ----------
    body : str
        The bundle's text.

    Returns
    -------
    BundleInfo | None
        Its SHA-256 subject digests and predicates; ``None`` when it is not JSON or
        names no SHA-256 subject.
    """
    objects: list[dict[str, object]] = []
    try:
        whole = json.loads(body)
        if isinstance(whole, dict):
            objects.append(whole)
    except json.JSONDecodeError:
        for line in body.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError:
                return None
            if isinstance(item, dict):
                objects.append(item)
    digests: set[str] = set()
    predicates: list[str] = []
    for item in objects:
        envelope = item.get("dsseEnvelope")
        env = envelope if isinstance(envelope, dict) else item
        payload = env.get("payload")
        if not isinstance(payload, str):
            continue
        statement = decode_b64_json(payload)
        if statement is None:
            continue
        subjects = statement.get("subject")
        if isinstance(subjects, list):
            for subject in subjects:
                if not isinstance(subject, dict):
                    continue
                digest_map = subject.get("digest")
                if isinstance(digest_map, dict):
                    sha = digest_map.get("sha256")
                    if isinstance(sha, str) and HEX64_RE.fullmatch(sha):
                        digests.add(sha.lower())
        predicate = statement.get("predicate")
        predicates.append(json.dumps(predicate).lower() if predicate is not None else "")
    if not digests:
        return None
    return BundleInfo(subject_digests=frozenset(digests), predicates=tuple(predicates))


def _sealed_files(packet_dir: Path) -> list[tuple[str, bytes]] | None:
    """Return every file ``SHA256SUMS`` names, read once, or ``None`` on any mismatch."""
    sums = packet_dir / "SHA256SUMS"
    if not sums.is_file():
        return None
    try:
        lines = [line.strip() for line in sums.read_text(encoding="utf-8").splitlines()]
    except OSError:
        return None
    lines = [line for line in lines if line]
    if not lines:
        return None
    root = packet_dir.resolve()
    files: list[tuple[str, bytes]] = []
    for line in lines:
        match = SHA256SUM_LINE_RE.match(line)
        if not match:
            return None
        expected, relative = match.groups()
        target = (packet_dir / relative).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            return None
        try:
            data = target.read_bytes()
        except OSError:
            return None
        if hashlib.sha256(data).hexdigest() != expected:
            return None
        if target.name != "SHA256SUMS":
            files.append((target.name, data))
    return files


def read_verified_packet(packet_dir: Path) -> VerifiedPacket | None:
    """Return a packet whose files all match ``SHA256SUMS``, or ``None``.

    Parameters
    ----------
    packet_dir : Path
        The packet's directory.

    Returns
    -------
    VerifiedPacket | None
        Its transcripts, bundles and artefact digests; ``None`` when a sum fails, a
        named file is missing or outside the packet, or no transcript remains.
    """
    files = _sealed_files(packet_dir)
    if files is None:
        return None
    transcripts: list[str] = []
    gh_bundles: dict[str, BundleInfo] = {}
    slsa_bundles: dict[str, BundleInfo] = {}
    artifact_digests: set[str] = set()
    for name, data in files:
        if Path(name).suffix.lower() in {".json", ".jsonl"} and len(data) <= MAX_BUNDLE_BYTES:
            body = data.decode("utf-8", errors="ignore")
            info = parse_bundle_info(body)
            if info is None:
                continue
            if any(
                token in body
                for token in ('"dsseEnvelope"', '"verificationMaterial"', '"mediaType"')
            ):
                gh_bundles[name] = info
            if any(token in body for token in ('"dsseEnvelope"', '"predicateType"', '"payload"')):
                slsa_bundles[name] = info
            continue
        if len(data) <= MAX_EVIDENCE_BYTES:
            text = data.decode("utf-8", errors="ignore")
            transcripts.append(text)
            for found in ARTIFACT_DIGEST_HEX_RE.finditer(text):
                artifact_digests.add((found.group(1) or found.group(2)).lower())
    if not transcripts:
        return None
    return VerifiedPacket(
        transcripts=tuple(transcripts),
        gh_bundles=gh_bundles,
        slsa_bundles=slsa_bundles,
        artifact_digests=frozenset(artifact_digests),
    )


def _directories(path: Path) -> list[Path]:
    """Return the sub-directories of ``path`` by name, or none when it cannot be listed."""
    try:
        return sorted(
            (entry for entry in path.iterdir() if entry.is_dir()), key=lambda entry: entry.name
        )
    except OSError:
        return []


def find_slsa_verification_packets(evidence_root: Path) -> tuple[VerifiedPacket, ...]:
    """Return every sealed verification packet under an evidence folder.

    Parameters
    ----------
    evidence_root : Path
        The evidence folder: ``<group>/<packet>`` or ``<group>/<project>/<packet>``
        below it. A packet folder's name mentions attestation, SLSA, provenance or
        R02; a group-level folder named like that is read as a packet itself.

    Returns
    -------
    tuple[VerifiedPacket, ...]
        The packets that verify against their sums, in name order.
    """
    packets: list[VerifiedPacket] = []
    for group in _directories(evidence_root):
        for entry in _directories(group):
            # A folder named like a packet is read as one, as the checker did; any
            # other folder is a project folder, whose packets lie one level deeper.
            if SLSA_EVIDENCE_NAME_RE.search(entry.name):
                candidates = [entry]
            else:
                candidates = [
                    sub for sub in _directories(entry) if SLSA_EVIDENCE_NAME_RE.search(sub.name)
                ]
            for candidate in candidates:
                packet = read_verified_packet(candidate)
                if packet is not None:
                    packets.append(packet)
    return tuple(packets)


def iter_command_segments(text: str) -> list[tuple[str, str]]:
    """Return ``(command, output)`` for each verify command, up to the next command.

    Parameters
    ----------
    text : str
        A transcript with line continuations already joined.

    Returns
    -------
    list[tuple[str, str]]
        Each ``gh attestation verify`` or ``slsa-verifier verify-artifact`` command
        line and the output lines that follow it.
    """
    lines = text.splitlines()
    segments: list[tuple[str, str]] = []
    index = 0
    while index < len(lines):
        if not VERIFY_CMD_START_RE.match(lines[index]):
            index += 1
            continue
        command = lines[index]
        output: list[str] = []
        following = index + 1
        while following < len(lines):
            line = lines[following]
            if (
                VERIFY_CMD_START_RE.match(line)
                or GH_ATTEST_VERIFY_RE.search(line)
                or SLSA_VERIFY_ARTIFACT_RE.search(line)
                or SHELL_PROMPT_LINE_RE.match(line)
            ):
                break
            output.append(line)
            following += 1
        segments.append((command, "\n".join(output)))
        index = following
    return segments


def bundle_matches_signer_predicate(info: BundleInfo, kind: str, slug: str, workflow: str) -> bool:
    """Return whether a bundle's predicate names the expected signer.

    Parameters
    ----------
    info : BundleInfo
        The bundle.
    kind : str
        ``same-repository`` or ``generator``.
    slug : str
        The repository's lower-case name.
    workflow : str
        The signer workflow, ``owner/repository/.github/workflows/file``.

    Returns
    -------
    bool
        For the repository's own workflow, whether a predicate names the repository and
        the workflow file; for the generator, whether one names the SLSA generator.
    """
    if kind == "same-repository":
        relative = ".github/workflows/" + workflow.split("/.github/workflows/", 1)[1].lower()
        reference = f"{EXPECTED_OWNER}/{slug}"
        return any(
            reference in predicate and relative in predicate for predicate in info.predicates
        )
    return any(
        "slsa-framework/slsa-github-generator" in predicate for predicate in info.predicates
    )


def _given(command: str, option: str) -> list[str]:
    """Return every value that a command gives an option."""
    return re.findall(rf"(?:^|\s){option}(?:=|\s+)[\"']?([^\"'\s]+)", command)


def _gh_binds(command: str, release: Release) -> bool:
    """Return whether ``gh`` was told to accept only the release's commit, tag and runner."""
    runners = re.findall(r"(?:^|\s)--deny-self-hosted-runners(\S*)", command)
    return (
        _given(command, "--signer-digest") == [release.commit]
        and _given(command, "--source-digest") == [release.commit]
        and _given(command, "--source-ref") == [f"refs/tags/{release.tag}"]
        and runners in ([""], ["=true"])
    )


def packet_verifies_repo(
    packet: VerifiedPacket, slug: str, matches: list[tuple[str, str]], release: Release
) -> bool:
    """Return whether a packet verifies a release against one of its signer workflows.

    Parameters
    ----------
    packet : VerifiedPacket
        The packet.
    slug : str
        The repository's lower-case name.
    matches : list[tuple[str, str]]
        The signer workflows that the release calls, each with its kind. One of the kind
        ``by-commit`` needs a reviewed policy entry, so no packet verifies it.
    release : Release
        The release's tag and commit, which the command has to name.

    Returns
    -------
    bool
        Whether a segment without failure verifies a bundle of the release's own
        signer, or a generator provenance of its source, with a matching subject.
    """
    if not packet.artifact_digests:
        return False
    gh_repo_re = re.compile(
        rf"(?:--repo|-R)(?:=|\s+)[\"']?{EXPECTED_OWNER}/{re.escape(slug)}(?=[\"'\s]|$)",
        re.IGNORECASE,
    )
    slsa_src_re = re.compile(
        rf"--source-uri(?:=|\s+)[\"']?(?:https?://)?github\.com/{EXPECTED_OWNER}/"
        rf"{re.escape(slug)}(?:\.git)?(?=[\"'\s]|$)",
        re.IGNORECASE,
    )
    has_gh_version = any(GH_VERSION_RE.search(text) for text in packet.transcripts)
    has_slsa_version = any(SLSA_VERIFIER_VERSION_RE.search(text) for text in packet.transcripts)
    has_generator = any(kind == "generator" for kind, _workflow in matches)
    signers = [
        (
            kind,
            workflow,
            re.compile(
                rf"--signer-workflow(?:=|\s+)[\"']?(?:(?:https?://)?github\.com/)?"
                rf"{re.escape(workflow)}(?:@[0-9a-f]{{40}})?(?=[\"'\s]|$)",
                re.IGNORECASE,
            ),
        )
        for kind, workflow in matches
        if kind == "same-repository"
    ]
    for text in packet.transcripts:
        joined = re.sub(r"\\\r?\n\s*", " ", text)
        for command, output in iter_command_segments(joined):
            lowered = output.lower()
            if "verification failed" in lowered or "error:" in lowered:
                continue
            digests = {found.group(1).lower() for found in SEG_SHA256_RE.finditer(output)} or set(
                packet.artifact_digests
            )
            gh_ok = any(
                token in lowered
                for token in (
                    "verification succeeded",
                    "verificationresult",
                    "verified build provenance",
                )
            )
            slsa_ok = (
                "passed: verified slsa provenance" in lowered
                or "passed: slsa verification passed" in lowered
            )
            if (
                has_gh_version
                and gh_ok
                and packet.gh_bundles
                and GH_ATTEST_VERIFY_RE.search(command)
            ):
                bundle_flag = GH_BUNDLE_FLAG_RE.search(command)
                info = (
                    packet.gh_bundles.get(Path(bundle_flag.group(1)).name) if bundle_flag else None
                )
                if (
                    info is not None
                    and info.subject_digests & digests
                    and gh_repo_re.search(command)
                    and _gh_binds(command, release)
                ):
                    for kind, workflow, signer_re in signers:
                        if signer_re.search(command) and bundle_matches_signer_predicate(
                            info, kind, slug, workflow
                        ):
                            return True
            if (
                has_generator
                and has_slsa_version
                and slsa_ok
                and packet.slsa_bundles
                and SLSA_VERIFY_ARTIFACT_RE.search(command)
            ):
                provenance_flag = SLSA_PROV_FLAG_RE.search(command)
                info = (
                    packet.slsa_bundles.get(Path(provenance_flag.group(1)).name)
                    if provenance_flag
                    else None
                )
                if (
                    info is not None
                    and info.subject_digests & digests
                    and slsa_src_re.search(command)
                    and _given(command, "--source-tag") == [release.tag]
                    and bundle_matches_signer_predicate(info, "generator", slug, "")
                ):
                    return True
    return False
