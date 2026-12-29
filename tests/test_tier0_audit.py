# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 repository audit tests
"""Audit real committed repositories against a profile of all 133 rows, in process and through the CLI."""

from __future__ import annotations

import hashlib
import json
import time
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from standards_support import profile as repository_profile
from tier0_release_support import (
    OWN_BUILD,
    make_gh_bundle,
    seal_packet,
    valid_gh_transcript,
)

from rigor_foundry.cli import main
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.settings_snapshot import (
    TIER0_SNAPSHOT_SCHEMA,
    TIER0_SNAPSHOT_V2_SCHEMA,
    TIER0_SNAPSHOT_V3_SCHEMA,
    SnapshotSource,
    Tier0AuditError,
    parse_snapshot_source,
)
from rigor_foundry.tier0_audit import (
    audit_repository,
    decision_digests,
    evaluate_tier0_rows,
    parse_snapshot_facts,
)
from rigor_foundry.tier0_profile import PINNED_PROFILE_SHA256, STATUSES, parse_tier0_profile
from rigor_foundry.tier0_repository import (
    RemoteFacts,
    RepoKind,
    Tier0Snapshot,
    read_committed_tree,
)
from rigor_foundry.tier0_rules_c import C_ROWS
from rigor_foundry.tier0_rules_digest import audit_rules_sha256
from rigor_foundry.tier0_rules_f import F_ROWS
from rigor_foundry.tier0_rules_p import (
    P_ROWS,
    RELEASED_AND_NOT_FOR_SALE,
    SALE_NOT_STATED,
    T_ROWS,
)
from rigor_foundry.tier0_rules_r import R_ROWS
from rigor_foundry.tier0_view import build_view
from rigor_foundry.workflow_yaml import MAX_WORKFLOW_BYTES

ROW_IDS = [row_id for rows in (F_ROWS, P_ROWS, C_ROWS, R_ROWS, T_ROWS) for row_id, _rule in rows]
PUBLIC = {"present": True, "visibility": "public", "topics": ["assurance"], "branches": ["main"]}


def _profile_bytes() -> bytes:
    """Return a well-formed profile of all 133 rows, in the checker's family order."""
    rows = [
        {
            "id": row_id,
            "practice": f"practice {row_id}",
            "stage": row_id[0],
            "phase": "local_scaffold",
            "applicability": "all",
            "marker": "tracked files",
            "status": "decided",
        }
        for row_id in ROW_IDS
    ]
    document = {
        "revision": "test-133",
        "checker_statuses": list(STATUSES),
        "practice_row_count": len(rows),
        "practice_rows": rows,
    }
    return json.dumps(document).encode("utf-8")


PROFILE = _profile_bytes()
PROFILE_SHA256 = hashlib.sha256(PROFILE).hexdigest()


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _repository(root: Path, files: dict[str, str], *, tag: str | None = None) -> GitRepository:
    """Commit ``files`` into a new repository, optionally tagging the commit."""
    repository = GitRepository.create(root)
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    if tag is not None:
        repository.git_command("tag", tag)
    return repository


def test_every_row_of_every_family_is_evaluated_once(tmp_path: Path) -> None:
    """The five families together give exactly the 133 profile rows."""
    root = tmp_path / "demo"
    _repository(root, {"README.md": "# x\n"})
    view = build_view(
        read_committed_tree(_runner(), "demo", root, RepoKind.FLAGSHIP), Tier0Snapshot()
    )
    statuses = evaluate_tier0_rows(view)
    assert len(ROW_IDS) == len(set(ROW_IDS)) == 133
    assert set(statuses) == set(ROW_IDS)


def test_an_audit_reads_tags_decisions_and_packets(tmp_path: Path) -> None:
    """A tagged repository is released; decisions and packets reach F32 and R02; digests are recorded."""
    root = tmp_path / "demo"
    repository = _repository(root, OWN_BUILD, tag="v0.1.0")
    transcript = valid_gh_transcript(
        reusable="build-release.yml",
        commit=repository.git_command("rev-parse", "HEAD").stdout.strip(),
    )
    bundle = make_gh_bundle(workflow=".github/workflows/build-release.yml")
    evidence = tmp_path / "evidence"
    seal_packet(
        evidence / "GROUP" / "DEMO" / "slsa_attest_demo",
        {"attestation-bundle.jsonl": bundle, "verify.txt": transcript},
    )
    profile = parse_tier0_profile(PROFILE, expected_sha256=PROFILE_SHA256)
    committed = read_committed_tree(_runner(), "demo", root, RepoKind.FLAGSHIP)
    assert tuple(committed.release_tags()) == ("v0.1.0",)
    result = audit_repository(
        profile,
        committed,
        remote=RemoteFacts(**PUBLIC_FACTS),
        decisions={"OWNER_DECISION_x.md": "a" * 64},
        evidence_root=evidence,
        input_digests={"snapshot": "b" * 64},
    )
    assert result.profile_sha256 == PROFILE_SHA256
    assert [row_id for row_id, _status in result.cells] == ROW_IDS
    assert result.status("R02") == "y"
    assert result.status("R01") == "gap"
    assert result.status("P08") == "gap"
    assert dict(result.evidence_digests) == {
        "decision:OWNER_DECISION_x.md": "a" * 64,
        "snapshot": "b" * 64,
    }
    bare = audit_repository(profile, committed)
    assert bare.status("R02") == "check" and bare.status("P08") == "pending"
    assert bare.evidence_digests == ()


def test_an_audit_names_the_languages_that_its_rows_leave_out(tmp_path: Path) -> None:
    """The Rust source of a Python project is judged by no marker that knows only Python."""
    root = tmp_path / "demo"
    _repository(
        root,
        {
            "pyproject.toml": '[project]\nname = "demo"\n',
            "src/demo/rank.py": "RANK = 1\n",
            "native/src/lib.rs": "pub const RANK: u8 = 1;\n",
            "Makefile": "check:\n\txdoctest src\n",
        },
    )
    profile = parse_tier0_profile(PROFILE, expected_sha256=PROFILE_SHA256)
    committed = read_committed_tree(_runner(), "demo", root, RepoKind.FLAGSHIP)
    result = audit_repository(profile, committed)
    named = dict(result.unjudged_languages)
    assert result.core_stage.languages == ("python", "rust")
    assert set(named.values()) == {("rust",)}
    assert result.status("C07") == "y" and "C07" in named
    assert "C01" not in named and "C08" not in named
    assert result.met_with_unjudged_language == 1


PUBLIC_FACTS: dict[str, Any] = {
    "present": True,
    "visibility": "public",
    "topics": ("assurance",),
    "branches": frozenset({"main"}),
}


def test_a_snapshot_reads_every_mirror_fact_and_no_other() -> None:
    """Every field of the snapshot is read in its type; absent fields count as not read."""
    full = {
        "present": True,
        "visibility": "public",
        "has_pages": True,
        "homepage": "https://example.invalid",
        "discussions": True,
        "secret_scanning": True,
        "push_protection": True,
        "branches": ["main", "gh-pages"],
        "checks": ["gate"],
        "linear": True,
        "signatures": True,
        "pypi_reviewer": True,
        "pvr": True,
        "codeql_default": True,
        "tag_verified": "true",
        "topics": ["sarif"],
        "release_files": ["x.whl"],
    }
    facts, published = parse_snapshot_facts(
        _v2(schema_version=TIER0_SNAPSHOT_V3_SCHEMA, remote=full, pypi_published=True)
    )
    assert published
    assert facts == RemoteFacts(
        present=True,
        visibility="public",
        has_pages=True,
        homepage="https://example.invalid",
        discussions=True,
        secret_scanning=True,
        push_protection=True,
        branches=frozenset({"main", "gh-pages"}),
        checks=("gate",),
        linear=True,
        signatures=True,
        pypi_reviewer=True,
        pvr=True,
        codeql_default=True,
        tag_verified="true",
        topics=("sarif",),
        release_files=("x.whl",),
    )
    empty, unread = parse_snapshot_facts({"schema_version": TIER0_SNAPSHOT_SCHEMA})
    assert empty == RemoteFacts() and unread is None


def _v2(**fields: object) -> dict[str, object]:
    """Return a snapshot of the second schema with ``fields`` put in place of its own."""
    return {
        "schema_version": TIER0_SNAPSHOT_V2_SCHEMA,
        "repository": "anulum/rigor-foundry",
        "revision": "a" * 40,
        **fields,
    }


@pytest.mark.parametrize("schema", [TIER0_SNAPSHOT_V2_SCHEMA, TIER0_SNAPSHOT_V3_SCHEMA])
@pytest.mark.parametrize("revision", ["a" * 40, "0" * 64])
@pytest.mark.parametrize("repository", ["anulum/rigor-foundry", "an_org/.github", "a/b.c_d"])
def test_a_later_snapshot_names_its_repository_and_commit(
    repository: str, revision: str, schema: str
) -> None:
    """The later schemas give the same facts and say what they were captured for."""
    names = {"repository": repository, "revision": revision}
    document = _v2(schema_version=schema, **names, remote=PUBLIC, pypi_published=True)
    assert parse_snapshot_source(document) == SnapshotSource(repository, revision)
    first = {"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": PUBLIC, "pypi_published": True}
    assert parse_snapshot_facts(document) == parse_snapshot_facts(first)
    assert parse_snapshot_source(first) is None


@pytest.mark.parametrize("schema", [TIER0_SNAPSHOT_V2_SCHEMA, TIER0_SNAPSHOT_V3_SCHEMA])
@pytest.mark.parametrize("field", ["repository", "revision"])
def test_a_later_snapshot_needs_both_names_and_the_first_takes_none(
    field: str, schema: str
) -> None:
    """Neither name may be left out of a later schema; the first schema knows neither."""
    document = _v2(schema_version=schema)
    value = document.pop(field)
    with pytest.raises(Tier0AuditError, match=f"snapshot {field}"):
        parse_snapshot_source(document)
    with pytest.raises(Tier0AuditError, match="unknown fields"):
        parse_snapshot_facts({"schema_version": TIER0_SNAPSHOT_SCHEMA, field: value})


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must be a JSON object"),
        ({"schema_version": "other"}, "schema must be"),
        ({"schema_version": TIER0_SNAPSHOT_SCHEMA, "extra": 1}, "unknown fields"),
        (
            {"schema_version": TIER0_SNAPSHOT_SCHEMA, "pypi_published": "yes"},
            "snapshot pypi_published must be true or false",
        ),
        (_v2(pypi_published=None), "snapshot pypi_published must be true or false"),
        (_v2(remote={"linear": None}), "snapshot remote.linear must be true or false"),
        (_v2(remote={"homepage": None}), "snapshot remote.homepage must be a string"),
        (_v2(remote={"branches": None}), "snapshot remote.branches must be a list"),
        ({"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": []}, "remote must be an object"),
        ({"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": {"stars": 3}}, "unknown fields"),
        (
            {"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": {"present": "yes"}},
            "remote.present",
        ),
        (
            {"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": {"visibility": 1}},
            "remote.visibility",
        ),
        ({"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": {"topics": "x"}}, "remote.topics"),
        ({"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": {"checks": [1]}}, "remote.checks"),
        (
            _v2(schema_version=TIER0_SNAPSHOT_V3_SCHEMA, remote={"release_files": "x"}),
            "remote.release_files must be a list",
        ),
        (_v2(remote={"release_files": []}), r"unknown fields: \['release_files'\]"),
        (
            {"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": {"release_files": []}},
            r"unknown fields: \['release_files'\]",
        ),
        (_v2(extra=1), "unknown fields"),
        (_v2(remote=[]), "remote must be an object"),
        (_v2(repository=7), "snapshot repository"),
        (_v2(repository="rigor-foundry"), "snapshot repository"),
        (_v2(repository="anulum/rigor-foundry/docs"), "snapshot repository"),
        (_v2(repository="anulum/.."), "snapshot repository"),
        (_v2(repository="anulum/."), "snapshot repository"),
        (_v2(repository=".anulum/rigor-foundry"), "snapshot repository"),
        (_v2(repository="anulum/rigor-foundry\n"), "snapshot repository"),
        (_v2(repository="anulum/fóliá"), "snapshot repository"),
        (_v2(revision=None), "snapshot revision"),
        (_v2(revision="a" * 12), "snapshot revision"),
        (_v2(revision="A" * 40), "snapshot revision"),
    ],
)
def test_a_malformed_snapshot_is_refused(document: object, message: str) -> None:
    """A snapshot of another schema, with unknown fields or wrongly typed facts, is refused."""
    with pytest.raises(Tier0AuditError, match=message):
        parse_snapshot_facts(document)


def test_decision_records_are_hashed_and_names_must_be_unique() -> None:
    """Each record is hashed by name; a repeated name is refused."""
    assert decision_digests([("a.md", b"x")]) == {"a.md": hashlib.sha256(b"x").hexdigest()}
    with pytest.raises(Tier0AuditError, match="named twice"):
        decision_digests([("a.md", b"x"), ("a.md", b"y")])


def _write(path: Path, data: bytes) -> Path:
    """Write ``data`` to ``path`` and return the path."""
    path.write_bytes(data)
    return path


def test_the_command_audits_a_repository_and_prints_its_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``rigor tier0-audit`` prints the ``rigor.tier0.v3`` result, or writes it to a new file."""
    root = tmp_path / "Demo-Repo"
    _repository(root, {"README.md": "# x\n"}, tag="v0.1.0")
    profile = _write(tmp_path / "profile.json", PROFILE)
    snapshot = _write(
        tmp_path / "snapshot.json",
        json.dumps(
            {"schema_version": TIER0_SNAPSHOT_SCHEMA, "remote": PUBLIC, "pypi_published": True}
        ).encode(),
    )
    decision = _write(tmp_path / "OWNER_DECISION_demo.md", b"# decision\n")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    arguments = [
        "tier0-audit",
        "--profile",
        str(profile),
        "--profile-sha256",
        PROFILE_SHA256,
        "--repository",
        str(root),
        "--kind",
        "member",
        "--snapshot",
        str(snapshot),
        "--decision-record",
        str(decision),
        "--evidence-root",
        str(evidence),
    ]
    assert main(arguments) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["schema_version"] == "rigor.tier0.v3"
    assert printed["rules_sha256"] == audit_rules_sha256()
    assert printed["core_stage"] == {"started_by": None, "languages": []}
    assert printed["repository"] == "Demo-Repo"
    assert (printed["kind"], printed["kind_stated"]) == ("member", True)
    assert printed["profile_sha256"] == PROFILE_SHA256
    assert len(printed["cells"]) == 133
    assert printed["cells"]["R01"] == "gap" and printed["cells"]["P04"] == "gap"
    assert printed["evidence_digests"] == {
        "decision:OWNER_DECISION_demo.md": hashlib.sha256(b"# decision\n").hexdigest(),
        "snapshot": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
    }
    out = tmp_path / "result.json"
    assert (
        main(
            [*arguments, "--name", "demo", "--revision", printed["commit_sha"], "--out", str(out)]
        )
        == 0
    )
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["repository"] == "demo" and written["commit_sha"] == printed["commit_sha"]
    assert capsys.readouterr().out == ""


def test_the_command_takes_a_named_snapshot_only_for_the_audited_commit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A snapshot that names its commit is read for that commit and refused for another."""
    root = tmp_path / "demo"
    _repository(root, {"README.md": "# x\n"})
    profile = _write(tmp_path / "profile.json", PROFILE)
    arguments = [
        "tier0-audit",
        "--profile",
        str(profile),
        "--profile-sha256",
        PROFILE_SHA256,
        "--repository",
        str(root),
    ]
    assert main(arguments) == 0
    unnamed = json.loads(capsys.readouterr().out)
    head = unnamed["commit_sha"]
    assert unnamed["cells"]["P04"] == "pending"
    assert (unnamed["kind"], unnamed["kind_stated"]) == ("flagship", False)
    own = _write(tmp_path / "own.json", json.dumps(_v2(revision=head, remote=PUBLIC)).encode())
    assert main([*arguments, "--snapshot", str(own)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["cells"]["P04"] == "gap"
    assert result["evidence_digests"] == {"snapshot": hashlib.sha256(own.read_bytes()).hexdigest()}
    other = _write(tmp_path / "other.json", json.dumps(_v2(remote=PUBLIC)).encode())
    assert main([*arguments, "--snapshot", str(other)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"captured for commit {'a' * 40}, the audited commit is {head}" in captured.err


def test_the_command_refuses_a_profile_of_other_bytes_and_bad_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The pinned digest guards the profile; malformed snapshots and missing evidence folders are refused."""
    root = tmp_path / "demo"
    repository = _repository(root, {"README.md": "# x\n"})
    profile = _write(tmp_path / "profile.json", PROFILE)
    base = ["tier0-audit", "--profile", str(profile), "--repository", str(root)]
    assert main(base) == 2
    assert "profile" in capsys.readouterr().err
    assert PINNED_PROFILE_SHA256 != PROFILE_SHA256
    pinned = [*base, "--profile-sha256", PROFILE_SHA256]
    bad_snapshot = _write(tmp_path / "snapshot.json", b'{"schema_version": "other"}')
    assert main([*pinned, "--snapshot", str(bad_snapshot)]) == 2
    assert "snapshot schema" in capsys.readouterr().err
    assert main([*pinned, "--evidence-root", str(tmp_path / "absent")]) == 2
    assert "is not a directory" in capsys.readouterr().err
    (root / "action.yml").write_text("runs: {using: composite}\n" + "#" * MAX_WORKFLOW_BYTES)
    repository.commit("add an action that nobody can read")
    assert main(pinned) == 2
    assert "cannot assess 'action.yml': yaml-byte-limit" in capsys.readouterr().err


def _pretty_profile() -> bytes:
    """Return the 133-row profile pretty-printed, so each row names its id on its own line."""
    return json.dumps(json.loads(PROFILE), indent=2).encode("utf-8") + b"\n"


def test_the_command_writes_sarif_anchored_on_a_committed_profile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A profile the repository commits anchors findings; elsewhere they stay in the artefact only."""
    pretty = _pretty_profile()
    digest = hashlib.sha256(pretty).hexdigest()
    root = tmp_path / "demo"
    repository = _repository(root, {"README.md": "# x\n"})
    repository.write_bytes("configs/tier0.json", pretty)
    repository.commit("commit the profile")
    base = ["tier0-audit", "--profile-sha256", digest, "--repository", str(root)]
    full, scanning = tmp_path / "full.sarif", tmp_path / "scanning.sarif"
    inside = [*base, "--profile", str(root / "configs" / "tier0.json")]
    assert (
        main([*inside, "--sarif-out", str(full), "--code-scanning-sarif-out", str(scanning)]) == 0
    )
    capsys.readouterr()
    scanned = json.loads(scanning.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert scanned and all(
        finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "configs/tier0.json"
        for finding in scanned
    )
    assert len(json.loads(full.read_text(encoding="utf-8"))["runs"][0]["results"]) == len(scanned)
    outside_profile = _write(tmp_path / "profile.json", pretty)
    # REUSE-IgnoreStart
    _write(tmp_path / "profile.json.license", b"# SPDX-License-Identifier: LicenseRef-Profile\n")
    # REUSE-IgnoreEnd
    full_out, scanning_out = tmp_path / "full-out.sarif", tmp_path / "scanning-out.sarif"
    outside = [*base, "--profile", str(outside_profile), "--sarif-profile-text"]
    assert (
        main(
            [
                *outside,
                "--sarif-out",
                str(full_out),
                "--code-scanning-sarif-out",
                str(scanning_out),
            ]
        )
        == 0
    )
    capsys.readouterr()
    artefact = json.loads(full_out.read_text(encoding="utf-8"))["runs"][0]
    assert artefact["results"] and all(
        "locations" not in finding for finding in artefact["results"]
    )
    assert artefact["tool"]["driver"]["rules"][0]["fullDescription"] == {"text": "practice F01"}
    assert (
        artefact["tool"]["driver"]["rules"][0]["properties"]["profile_text_licence"]
        == "LicenseRef-Profile"
    )
    assert json.loads(scanning_out.read_text(encoding="utf-8"))["runs"][0]["results"] == []


def test_a_profile_in_the_tree_but_not_committed_as_is_is_no_anchor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A profile file under the repository whose committed bytes differ gives no anchor."""
    pretty = _pretty_profile()
    root = tmp_path / "demo"
    _repository(root, {"configs/tier0.json": "{}\n"})
    (root / "configs" / "tier0.json").write_bytes(pretty)
    scanning = tmp_path / "scanning.sarif"
    arguments = [
        "tier0-audit",
        "--profile",
        str(root / "configs" / "tier0.json"),
        "--profile-sha256",
        hashlib.sha256(pretty).hexdigest(),
        "--repository",
        str(root),
        "--code-scanning-sarif-out",
        str(scanning),
    ]
    assert main(arguments) == 0
    capsys.readouterr()
    assert json.loads(scanning.read_text(encoding="utf-8"))["runs"][0]["results"] == []


def test_profile_text_needs_the_profiles_licence_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--sarif-profile-text`` is refused without a licence file, or with one naming no licence."""
    root = tmp_path / "demo"
    _repository(root, {"README.md": "# x\n"})
    profile = _write(tmp_path / "profile.json", PROFILE)
    arguments = [
        "tier0-audit",
        "--profile",
        str(profile),
        "--profile-sha256",
        PROFILE_SHA256,
        "--repository",
        str(root),
        "--sarif-profile-text",
    ]
    assert main([*arguments, "--sarif-out", str(tmp_path / "a.sarif")]) == 2
    refused = capsys.readouterr()
    assert "needs the profile's licence file" in refused.err and refused.out == ""
    _write(tmp_path / "profile.json.license", b"Copyright only\n")
    assert main([*arguments, "--sarif-out", str(tmp_path / "b.sarif")]) == 2
    # REUSE-IgnoreStart
    assert "names no SPDX-License-Identifier" in capsys.readouterr().err
    # REUSE-IgnoreEnd


@pytest.mark.parametrize("filler", ["\n", " x"], ids=["empty-lines", "spaced-name"])
def test_a_hostile_licence_file_cannot_stop_the_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], filler: str
) -> None:
    """The licence line is found behind a long text, which is read once.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository, the profile and its licence file.
    capsys : pytest.CaptureFixture[str]
        Takes the command's output.
    filler : str
        What the licence file repeats before the licence line.
    """
    root = tmp_path / "demo"
    _repository(root, {"README.md": "# x\n"})
    profile = _write(tmp_path / "profile.json", PROFILE)
    spent: list[float] = []
    # REUSE-IgnoreStart
    tag = "SPDX-License-Identifier:"
    for part in ("plain words in a row\n", filler):
        text = part * (400_000 // len(part)) + f"\n{tag} LicenseRef-Profile" + " " * 400_000 + "\n"
        # REUSE-IgnoreEnd
        _write(tmp_path / "profile.json.license", text.encode())
        out = tmp_path / f"{len(spent)}.sarif"
        arguments = ["tier0-audit", "--profile", str(profile), "--profile-sha256", PROFILE_SHA256]
        arguments += ["--repository", str(root), "--sarif-profile-text", "--sarif-out", str(out)]
        started = time.process_time()
        assert main(arguments) == 0
        spent.append(time.process_time() - started)
        capsys.readouterr()
        assert "LicenseRef-Profile" in out.read_text(encoding="utf-8")
    assert spent[1] < 5 * spent[0]


def test_the_command_records_the_allowed_signers_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--allowed-signers`` reaches F20 and its digest is recorded with the other inputs."""
    root = tmp_path / "demo"
    _repository(root, {"README.md": "# x\n"})
    allowed = _write(tmp_path / "allowed_signers", b"fixture@example.invalid ssh-ed25519 AAAA\n")
    profile = _write(tmp_path / "profile.json", PROFILE)
    arguments = [
        "tier0-audit",
        "--profile",
        str(profile),
        "--profile-sha256",
        PROFILE_SHA256,
        "--repository",
        str(root),
        "--allowed-signers",
        str(allowed),
    ]
    assert main(arguments) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["evidence_digests"] == {
        "allowed-signers": hashlib.sha256(allowed.read_bytes()).hexdigest()
    }
    assert printed["cells"]["F20"] == "gap"


def test_the_command_reads_the_sale_from_the_repository_profile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--repository-profile`` decides P13 of a released repository, and its digest is recorded."""
    root = tmp_path / "demo"
    repository = _repository(root, {"README.md": "# x\n"}, tag="v0.1.0")
    head = repository.git_command("rev-parse", "HEAD").stdout.strip()
    snapshot = _write(
        tmp_path / "own.json", json.dumps(_v2(revision=head, remote=PUBLIC)).encode()
    )
    arguments = [
        "tier0-audit",
        "--profile",
        str(_write(tmp_path / "profile.json", PROFILE)),
        "--profile-sha256",
        PROFILE_SHA256,
        "--repository",
        str(root),
        "--snapshot",
        str(snapshot),
    ]
    assert main(arguments) == 0
    unstated = json.loads(capsys.readouterr().out)
    assert unstated["cells"]["P13"] == "check"
    assert unstated["row_notes"] == {"P13": SALE_NOT_STATED}
    assert set(unstated["evidence_digests"]) == {"snapshot"}
    for name, sellable, status, notes in (
        ("sold", True, "gap", {}),
        ("free", False, "n/a", {"P13": RELEASED_AND_NOT_FOR_SALE}),
    ):
        document = repository_profile(deployable_and_sellable=sellable)
        stated = _write(tmp_path / f"{name}.json", json.dumps(document).encode())
        assert main([*arguments, "--repository-profile", str(stated)]) == 0
        printed = json.loads(capsys.readouterr().out)
        assert printed["cells"] == unstated["cells"] | {"P13": status}
        assert printed["row_notes"] == notes
        digest = hashlib.sha256(stated.read_bytes()).hexdigest()
        assert printed["evidence_digests"]["repository-profile"] == digest
    foreign = _write(
        tmp_path / "foreign.json", json.dumps(repository_profile(repository="other")).encode()
    )
    assert main([*arguments, "--repository-profile", str(foreign)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "the repository profile is for other, not demo" in captured.err
