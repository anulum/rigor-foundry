# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 SLSA verification packets on real files
"""Read sealed verification packets from real directories and judge what they verify.

The tamper, failure, isolation and digest cases are ported from the test suite of
the ecosystem's reviewed Tier 0 v2 checker. Every packet is written to a real
directory with a real ``SHA256SUMS``; unreadable files and folders are made with
real permissions, which needs an unprivileged Linux user. The file stays
AGPL-3.0-or-later with the rules it tests.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import pytest
from tier0_release_support import (
    OTHER_DIGEST,
    RELEASE_COMMIT,
    RELEASE_TAG,
    SAMPLE_GH_BUNDLE,
    SAMPLE_SLSA_PROVENANCE,
    STUB_EMPTY_BUNDLE,
    WHEEL_DIGEST,
    make_gh_bundle,
    make_slsa_provenance,
    seal_packet,
    valid_gh_transcript,
    valid_slsa_transcript,
)

from rigor_foundry.tier0_slsa_packets import (
    MAX_BUNDLE_BYTES,
    MAX_EVIDENCE_BYTES,
    BundleInfo,
    decode_b64_json,
    find_slsa_verification_packets,
    iter_command_segments,
    packet_verifies_repo,
    parse_bundle_info,
    read_verified_packet,
)
from rigor_foundry.tier0_slsa_workflows import Release

RELEASE = Release(RELEASE_TAG, RELEASE_COMMIT)
REUSABLE = [("same-repository", "anulum/demo/.github/workflows/reusable-build.yml")]
BOUND = (
    f"--signer-digest {RELEASE_COMMIT} --source-digest {RELEASE_COMMIT} "
    f"--source-ref refs/tags/{RELEASE_TAG} --deny-self-hosted-runners"
)
"""The options that bind a command of ``gh`` to the release."""
GENERATOR = [
    (
        "generator",
        "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml",
    )
]
unprivileged = pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() == 0, reason="requires unprivileged Linux"
)


def _verifies(
    packet_dir: Path, files: dict[str, str], matches: list[tuple[str, str]], slug: str = "demo"
) -> bool:
    """Seal ``files`` and return whether the packet verifies the repository."""
    packet = read_verified_packet(seal_packet(packet_dir, files))
    assert packet is not None
    return packet_verifies_repo(packet, slug, matches, RELEASE)


def test_a_full_gh_packet_verifies_and_each_tamper_does_not(tmp_path: Path) -> None:
    """Ported: a complete packet verifies; every named defect leaves the repository unverified."""
    good = valid_gh_transcript()
    bundle = {"attestation-bundle.jsonl": SAMPLE_GH_BUNDLE}
    assert _verifies(tmp_path / "ok", {**bundle, "verify.txt": good}, REUSABLE)
    assert _verifies(
        tmp_path / "multiline",
        {**bundle, "verify.txt": valid_gh_transcript(multiline=True)},
        REUSABLE,
    )
    hosted = good.replace("--deny-self-hosted-runners", "--deny-self-hosted-runners=true")
    assert _verifies(tmp_path / "hosted", {**bundle, "verify.txt": hosted}, REUSABLE)
    by_commit = [("by-commit", REUSABLE[0][1])]
    assert not _verifies(tmp_path / "by-commit", {**bundle, "verify.txt": good}, by_commit)
    host = good.replace("--signer-workflow anulum/", "--signer-workflow github.com/anulum/")
    assert _verifies(tmp_path / "host", {**bundle, "verify.txt": host}, REUSABLE)
    defects = {
        "no-digest": good.replace(WHEEL_DIGEST, "abcdef..."),
        "no-version": good.replace("gh version 2.63.2 (2026-12-01)\n", ""),
        "owner-only": good.replace("--repo anulum/demo", "--owner anulum"),
        "prefix-repo": good.replace("--repo anulum/demo", "--repo anulum/demo-extra"),
        "failed": good.replace(
            "Verification succeeded!", "Error: verification failed: signer workflow mismatch"
        ),
        "mixed": good + "Error: post-verify tlog check failed (verification failed)\n",
        "no-success": good.replace("Verification succeeded!", "Done."),
        "other-signer": good.replace("reusable-build.yml", "other.yml"),
        "no-bundle-flag": good.replace("--bundle attestation-bundle.jsonl ", ""),
        "earlier-signer": good.replace(
            f"--signer-digest {RELEASE_COMMIT}", f"--signer-digest {'d' * 40}"
        ),
        "earlier-source": good.replace(
            f"--source-digest {RELEASE_COMMIT}", f"--source-digest {'d' * 40}"
        ),
        "no-signer-digest": good.replace(f"--signer-digest {RELEASE_COMMIT} ", ""),
        "no-source-digest": good.replace(f"--source-digest {RELEASE_COMMIT} ", ""),
        "two-signer-digests": good.replace(
            "--signer-digest", f"--signer-digest {'d' * 40} --signer-digest"
        ),
        "other-tag": good.replace("refs/tags/v0.1.0", "refs/tags/v0.1.01"),
        "a-branch": good.replace("refs/tags/v0.1.0", "refs/heads/v0.1.0"),
        "any-runner": good.replace(" --deny-self-hosted-runners", ""),
        "own-runner": good.replace(
            "--deny-self-hosted-runners", "--deny-self-hosted-runners=false"
        ),
        "other-bundle": good.replace(
            "--bundle attestation-bundle.jsonl", "--bundle missing.jsonl"
        ),
    }
    for name, transcript in defects.items():
        assert not _verifies(tmp_path / name, {**bundle, "verify.txt": transcript}, REUSABLE), name
    splice = (
        "gh version 2.63.2 (2026-12-01)\n"
        "$ gh attestation verify dist/other-0.1.0.whl --bundle attestation-bundle.jsonl "
        "--repo anulum/other --signer-workflow anulum/demo/.github/workflows/reusable-build.yml "
        f"{BOUND}\n"
        "Note: next command will run --repo anulum/demo\n"
        f"Loaded digest sha256:{WHEEL_DIGEST}\n"
        "Verification succeeded!\n"
    )
    assert not _verifies(tmp_path / "splice", {**bundle, "verify.txt": splice}, REUSABLE)


def test_bundle_subjects_and_predicates_must_match(tmp_path: Path) -> None:
    """Ported: a stub payload, another subject or another signer in the predicate stays unverified."""
    transcript = {"verify.txt": valid_gh_transcript()}
    cases = {
        "stub": STUB_EMPTY_BUNDLE,
        "digest": make_gh_bundle(digest=OTHER_DIGEST),
        "predicate": make_gh_bundle(workflow=".github/workflows/release.yml"),
    }
    for name, bundle in cases.items():
        packet = read_verified_packet(
            seal_packet(tmp_path / name, {"attestation-bundle.jsonl": bundle, **transcript})
        )
        assert packet is None or not packet_verifies_repo(packet, "demo", REUSABLE, RELEASE), name


def test_the_generator_path_verifies_with_slsa_verifier(tmp_path: Path) -> None:
    """Ported: ``slsa-verifier verify-artifact`` with a matching provenance verifies a generator repository."""
    provenance = {"multiple.intoto.jsonl": SAMPLE_SLSA_PROVENANCE}
    assert _verifies(
        tmp_path / "ok", {**provenance, "verify.txt": valid_slsa_transcript()}, GENERATOR
    )
    assert not _verifies(
        tmp_path / "reusable-only", {**provenance, "verify.txt": valid_slsa_transcript()}, REUSABLE
    )
    mixed = valid_slsa_transcript() + "Error: verification failed on secondary signature check\n"
    assert not _verifies(tmp_path / "mixed", {**provenance, "verify.txt": mixed}, GENERATOR)
    other_source = valid_slsa_transcript().replace(
        "github.com/anulum/demo", "github.com/anulum/other"
    )
    assert not _verifies(
        tmp_path / "source", {**provenance, "verify.txt": other_source}, GENERATOR
    )
    for name, option in (("earlier", "--source-tag v0.0.9"), ("untagged", "")):
        other = valid_slsa_transcript().replace("--source-tag v0.1.0", option)
        assert not _verifies(tmp_path / name, {**provenance, "verify.txt": other}, GENERATOR)
    no_flag = valid_slsa_transcript().replace("--provenance-path multiple.intoto.jsonl ", "")
    assert not _verifies(tmp_path / "flag", {**provenance, "verify.txt": no_flag}, GENERATOR)
    no_version = valid_slsa_transcript().replace("slsa-verifier version v2.6.0\n", "")
    assert not _verifies(tmp_path / "version", {**provenance, "verify.txt": no_version}, GENERATOR)
    for name, body in {
        "mismatch": make_slsa_provenance(digest=OTHER_DIGEST),
        "stub": '{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}\n',
        "not-generator": make_gh_bundle(),
    }.items():
        packet = read_verified_packet(
            seal_packet(
                tmp_path / name,
                {"multiple.intoto.jsonl": body, "verify.txt": valid_slsa_transcript()},
            )
        )
        assert packet is None or not packet_verifies_repo(packet, "demo", GENERATOR, RELEASE), name


def test_gh_verifies_only_the_own_signer(tmp_path: Path) -> None:
    """A generator that ``gh`` names as the signer leaves the release unverified."""
    transcript = valid_gh_transcript().replace(REUSABLE[0][1], GENERATOR[0][1])
    bundle = make_gh_bundle(workflow=GENERATOR[0][1])
    packet = {"attestation-bundle.jsonl": bundle, "verify.txt": transcript}
    assert GENERATOR[0][1] in transcript
    assert not _verifies(tmp_path / "generator", packet, GENERATOR)


def test_a_failure_in_one_segment_does_not_taint_another(tmp_path: Path) -> None:
    """Ported: segments are isolated; another command's failure leaves a clean segment verified."""
    gh = (
        "$ gh --version\n"
        "gh version 2.63.2 (2026-12-01)\n"
        "$ gh attestation verify dist/other-0.1.0.whl --bundle other.jsonl --repo anulum/other "
        "--signer-workflow anulum/other/.github/workflows/reusable-build.yml\n"
        "Error: verification failed for other\n"
        "$ gh attestation verify dist/demo-0.1.0-py3-none-any.whl --bundle attestation-bundle.jsonl "
        "--repo anulum/demo --signer-workflow anulum/demo/.github/workflows/reusable-build.yml "
        f"{BOUND}\n"
        f"Loaded digest sha256:{WHEEL_DIGEST} for file://dist/demo-0.1.0-py3-none-any.whl\n"
        "Verification succeeded!\n"
    )
    assert _verifies(
        tmp_path / "gh", {"attestation-bundle.jsonl": SAMPLE_GH_BUNDLE, "verify.txt": gh}, REUSABLE
    )
    slsa = (
        "slsa-verifier version v2.6.0\n"
        f"{WHEEL_DIGEST}  demo-0.1.0-py3-none-any.whl\n"
        "$ slsa-verifier verify-artifact dist/other-0.1.0.whl --provenance-path other.intoto.jsonl "
        "--source-uri github.com/anulum/other\n"
        "Error: verification failed for other\n"
        "$ slsa-verifier verify-artifact dist/demo-0.1.0-py3-none-any.whl "
        "--provenance-path multiple.intoto.jsonl --source-uri github.com/anulum/demo "
        "--source-tag v0.1.0\n"
        "PASSED: Verified SLSA provenance\n"
    )
    assert _verifies(
        tmp_path / "slsa",
        {"multiple.intoto.jsonl": SAMPLE_SLSA_PROVENANCE, "verify.txt": slsa},
        GENERATOR,
    )


def test_prose_and_aborted_commands_do_not_verify(tmp_path: Path) -> None:
    """Ported: an unexecuted command line, or a command cut short by the next prompt, verifies nothing."""
    rigor = make_gh_bundle(
        repo_slug="rigor-foundry", workflow=".github/workflows/build-attest.yml"
    )
    scpn = make_gh_bundle(repo_slug="scpn-mif-core", workflow=".github/workflows/build-attest.yml")
    matches = [("same-repository", "anulum/rigor-foundry/.github/workflows/build-attest.yml")]
    rigor_command = (
        "gh attestation verify dist/r.tar.gz --bundle rigor-bundle.jsonl --repo anulum/rigor-foundry "
        f"--signer-workflow anulum/rigor-foundry/.github/workflows/build-attest.yml {BOUND}\n"
    )
    scpn_run = (
        "$ gh attestation verify dist/s.tar.gz --bundle scpn-bundle.jsonl --repo anulum/scpn-mif-core "
        f"--signer-workflow anulum/scpn-mif-core/.github/workflows/build-attest.yml {BOUND}\n"
        f"Loaded digest sha256:{WHEEL_DIGEST} for file://dist/s.tar.gz\n"
        "Verification succeeded!\n"
    )
    bundles = {"rigor-bundle.jsonl": rigor, "scpn-bundle.jsonl": scpn}
    prose = "gh version 2.83.1\nPlanned next: " + rigor_command + scpn_run
    aborted = "gh version 2.83.1\n$ " + rigor_command + scpn_run
    assert not _verifies(
        tmp_path / "prose", {**bundles, "verify.txt": prose}, matches, "rigor-foundry"
    )
    assert not _verifies(
        tmp_path / "aborted", {**bundles, "verify.txt": aborted}, matches, "rigor-foundry"
    )
    transcript_only = read_verified_packet(
        seal_packet(
            tmp_path / "transcript-only",
            {"verify.txt": "$ " + rigor_command + "Verification succeeded!\n"},
        )
    )
    assert transcript_only is not None and not packet_verifies_repo(
        transcript_only, "rigor-foundry", matches, RELEASE
    )


def test_unsealed_tampered_and_escaping_packets_are_not_read(tmp_path: Path) -> None:
    """Ported and extended: only a packet whose every file matches its sum is read."""
    files = {"attestation-bundle.jsonl": SAMPLE_GH_BUNDLE, "verify.txt": valid_gh_transcript()}
    unsealed = tmp_path / "unsealed"
    unsealed.mkdir()
    (unsealed / "verify.txt").write_text(valid_gh_transcript(), encoding="utf-8")
    assert read_verified_packet(unsealed) is None
    assert (
        read_verified_packet(seal_packet(tmp_path / "tampered", files, tamper_file="verify.txt"))
        is None
    )
    empty = seal_packet(tmp_path / "empty", {})
    (empty / "SHA256SUMS").write_text("\n\n", encoding="utf-8")
    assert read_verified_packet(empty) is None
    malformed = seal_packet(tmp_path / "malformed", files)
    (malformed / "SHA256SUMS").write_text("not a sum line\n", encoding="utf-8")
    assert read_verified_packet(malformed) is None
    outside = tmp_path / "outside.txt"
    outside.write_text("x\n", encoding="utf-8")
    escaping = seal_packet(tmp_path / "escaping", files)
    with (escaping / "SHA256SUMS").open("a", encoding="utf-8") as sums:
        sums.write(f"{'0' * 64}  ../outside.txt\n")
    assert read_verified_packet(escaping) is None
    missing = seal_packet(tmp_path / "missing", files)
    (missing / "verify.txt").unlink()
    assert read_verified_packet(missing) is None
    self_listed = seal_packet(tmp_path / "self-listed", files)
    assert read_verified_packet(self_listed) is not None
    bundles_only = seal_packet(
        tmp_path / "bundles-only", {"attestation-bundle.jsonl": SAMPLE_GH_BUNDLE}
    )
    assert read_verified_packet(bundles_only) is None


def test_packet_files_are_sorted_by_role_and_size(tmp_path: Path) -> None:
    """JSON bundles, non-bundle JSON, transcripts and oversized files each go their own way."""
    packet = read_verified_packet(
        seal_packet(
            tmp_path / "roles",
            {
                "attestation-bundle.jsonl": SAMPLE_GH_BUNDLE,
                "provenance.json": SAMPLE_SLSA_PROVENANCE,
                "notes.json": '{"note": "no statement"}\n',
                "verify.txt": f"sha256:{WHEEL_DIGEST}\n{OTHER_DIGEST}  demo-1.0.tar.gz\n",
                "large.txt": "x" * (MAX_EVIDENCE_BYTES + 1),
                # The key is spelled with a JSON escape, so the text never says "payload".
                "escaped.json": '{"\\u0070ayload": "'
                + _b64({"subject": [{"digest": {"sha256": OTHER_DIGEST}}]})
                + '"}\n',
                "nested/SHA256SUMS": "a nested sums file is hashed but never read\n",
            },
        )
    )
    assert packet is not None
    assert set(packet.gh_bundles) == {"attestation-bundle.jsonl"}
    assert set(packet.slsa_bundles) == {"attestation-bundle.jsonl", "provenance.json"}
    assert "escaped.json" not in packet.gh_bundles and "escaped.json" not in packet.slsa_bundles
    assert packet.artifact_digests == {WHEEL_DIGEST, OTHER_DIGEST}
    assert len(packet.transcripts) == 1
    huge = read_verified_packet(
        seal_packet(
            tmp_path / "huge",
            {
                "verify.txt": "transcript\n",
                "huge.json": SAMPLE_GH_BUNDLE + " " * (MAX_BUNDLE_BYTES + 1),
            },
        )
    )
    assert huge is not None and huge.gh_bundles == {} and huge.transcripts == ("transcript\n",)


@unprivileged
def test_unreadable_sums_and_files_are_not_read(tmp_path: Path) -> None:
    """A ``SHA256SUMS`` or a listed file that cannot be read rejects the packet."""
    files = {"verify.txt": valid_gh_transcript()}
    sums = seal_packet(tmp_path / "sums", files) / "SHA256SUMS"
    sums.chmod(0)
    listed = seal_packet(tmp_path / "listed", files) / "verify.txt"
    listed.chmod(0)
    try:
        assert read_verified_packet(sums.parent) is None
        assert read_verified_packet(listed.parent) is None
    finally:
        sums.chmod(0o600)
        listed.chmod(0o600)


def test_packets_are_found_under_groups_and_projects(tmp_path: Path) -> None:
    """Packets lie under ``<group>`` or ``<group>/<project>``; other folders and names are passed over."""
    evidence = tmp_path / "evidence"
    files = {"attestation-bundle.jsonl": SAMPLE_GH_BUNDLE, "verify.txt": valid_gh_transcript()}
    seal_packet(evidence / "GROUP-A" / "slsa_attest_group", files)
    seal_packet(evidence / "GROUP-A" / "DEMO" / "attestation_verify_project", files)
    seal_packet(evidence / "GROUP-A" / "DEMO" / "unrelated_review", files)
    seal_packet(evidence / "GROUP-B" / "provenance_unsealed", files, tamper_file="verify.txt")
    (evidence / "README.md").write_text("# evidence\n", encoding="utf-8")
    (evidence / "GROUP-A" / "notes.md").write_text("# notes\n", encoding="utf-8")
    found = find_slsa_verification_packets(evidence)
    assert len(found) == 2
    assert all(packet_verifies_repo(packet, "demo", REUSABLE, RELEASE) for packet in found)
    assert find_slsa_verification_packets(tmp_path / "absent") == ()


@unprivileged
def test_an_unreadable_group_folder_is_passed_over(tmp_path: Path) -> None:
    """A group folder that cannot be listed is skipped; the others are still read."""
    evidence = tmp_path / "evidence"
    files = {"attestation-bundle.jsonl": SAMPLE_GH_BUNDLE, "verify.txt": valid_gh_transcript()}
    seal_packet(evidence / "GROUP-A" / "slsa_attest", files)
    closed = evidence / "GROUP-B"
    seal_packet(closed / "slsa_attest", files)
    closed.chmod(0)
    try:
        assert len(find_slsa_verification_packets(evidence)) == 1
    finally:
        closed.chmod(0o700)


def _b64(value: object) -> str:
    """Return standard base64 of a JSON value."""
    return base64.b64encode(json.dumps(value).encode("utf-8")).decode("ascii")


def test_base64_json_is_decoded_or_refused() -> None:
    """Standard, URL-safe and unpadded base64 decode; empty, malformed and non-object input does not."""
    assert decode_b64_json(_b64({"a": 1})) == {"a": 1}
    url_safe = base64.urlsafe_b64encode(json.dumps({"k": "~~~>>>???"}).encode("utf-8")).decode(
        "ascii"
    )
    assert "-" in url_safe or "_" in url_safe
    assert decode_b64_json(url_safe.rstrip("=")) == {"k": "~~~>>>???"}
    assert decode_b64_json(url_safe.replace("-", "+", 1)) == {"k": "~~~>>>???"}
    assert decode_b64_json("  \n ") is None
    assert decode_b64_json("!!!") is None
    assert decode_b64_json("!" + _b64({"a": 1})) is None
    assert decode_b64_json(base64.b64encode(b"\xff\xfe").decode("ascii")) is None
    assert decode_b64_json(_b64([1, 2])) is None


def test_bundles_are_read_as_json_or_json_lines() -> None:
    """One object or JSON lines; subjects without a SHA-256 digest and odd entries are passed over."""
    statement = {
        "subject": [
            {"digest": {"sha256": WHEEL_DIGEST.upper()}},
            "odd",
            {"digest": "none"},
            {"digest": {"sha256": "short"}},
        ],
        "predicate": {"builder": "X"},
    }
    lines = "\n".join(
        [
            json.dumps({"payload": _b64(statement)}),
            "",
            json.dumps(["not", "an", "object"]),
            json.dumps({"dsseEnvelope": {"payload": _b64({"subject": "none"})}}),
            json.dumps({"payload": 7}),
            json.dumps({"payload": "!!!"}),
        ]
    )
    info = parse_bundle_info(lines)
    assert info == BundleInfo(
        subject_digests=frozenset({WHEEL_DIGEST}), predicates=('{"builder": "x"}', "")
    )
    assert parse_bundle_info("{not json\n") is None
    assert parse_bundle_info("[]") is None
    assert parse_bundle_info(json.dumps({"payload": _b64({"subject": []})})) is None


def test_command_segments_end_at_the_next_command_or_prompt() -> None:
    """A segment runs to the next verify command, a bare command mention or a shell prompt."""
    text = (
        "preamble\n"
        "$ gh attestation verify a\nout a\n"
        "> slsa-verifier verify-artifact b\nout b\n"
        "+ gh attestation verify c\nlater gh attestation verify mention\n"
        "slsa-verifier verify-artifact d\nout d\n$ ls\nout ls\n"
    )
    assert iter_command_segments(text) == [
        ("$ gh attestation verify a", "out a"),
        ("> slsa-verifier verify-artifact b", "out b"),
        ("+ gh attestation verify c", ""),
        ("slsa-verifier verify-artifact d", "out d"),
    ]


def test_a_packet_without_artefact_digests_verifies_nothing(tmp_path: Path) -> None:
    """Without a 64-hex artefact digest a packet verifies no repository."""
    packet = read_verified_packet(seal_packet(tmp_path / "p", {"verify.txt": "gh version 2.1\n"}))
    assert packet is not None and not packet_verifies_repo(packet, "demo", REUSABLE, RELEASE)
