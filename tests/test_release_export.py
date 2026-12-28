# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the release export
"""Export real releases, and refuse every one whose files do not belong together."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest
from release_export_support import (
    CLAIMS,
    CONTROLS,
    JOB_URL,
    ON_JOB,
    REPOSITORY,
    SOURCES,
    STANDARD_ROWS,
    TYPING,
    WORKFLOW,
    Parts,
    Release,
    build_release,
    claim,
    scanner,
    sha256,
    standard_row,
)

from rigor_foundry.addendum_g import generate
from rigor_foundry.cli import main
from rigor_foundry.effective_profile import AdapterLock
from rigor_foundry.jcs import jcs_sha256
from rigor_foundry.release_claims import parse_release_claims
from rigor_foundry.release_export import (
    ReleaseExport,
    ReleaseFiles,
    export_release,
    read_release_commit,
)


def _claims(**changes: Mapping[str, str] | None) -> dict[str, Mapping[str, str]]:
    """Return the claims with the controls named by their last part changed or left out."""
    claims: dict[str, Mapping[str, str]] = {}
    for name, more in CONTROLS.items():
        change = changes.get(name.split("/", 1)[1].replace("-", "_"), more)
        if change is not None:
            claims[name] = claim(name, **change)
    return claims


def _dated(section: str) -> Parts:
    """Return a release whose changelog holds one section."""
    return Parts(sources={"CHANGELOG.md": f"# Changelog\n\n{section}"})


def _export(release: Release, files: ReleaseFiles | None = None) -> ReleaseExport:
    """Export a release, from other files when they are given."""
    return export_release(release.tree, files or release.files, claims_path=CLAIMS)


def _statuses(export: ReleaseExport) -> dict[str, tuple[object, str]]:
    """Return the status and the reason of every derived claim."""
    return {str(item.row["control"]): (item.row["status"], item.reason) for item in export.claims}


@pytest.fixture(scope="module")
def release(tmp_path_factory: pytest.TempPathFactory) -> Release:
    """Return one complete release, which no test changes on disk."""
    return build_release(tmp_path_factory.mktemp("release") / "demo")


def test_every_status_follows_from_the_facts(release: Release) -> None:
    """The claims file states none of these statuses."""
    profile = "the status of the committed standards profile"
    nothing = "the standards profile claims nothing for the standard"
    assert _statuses(_export(release)) == {
        "core/demo-licensing": ("planned", nothing),
        "core/market-law": ("aligned", profile),
        "core/sbom-core": ("conformance-tested", profile),
        "core/signed-releases": ("implements", profile),
        "domain/demo-badged": ("planned", nothing),
        "domain/future-crypto": ("planned", nothing),
        "practices/automated-tests": ("planned", "no checker row proves the practice"),
        "practices/static-typing": (
            "enforced in CI",
            "checker rows ['F04'] are y and the job succeeded",
        ),
        "practices/test-coverage": (
            "measured",
            "checker rows ['C10'] are y and the report holds the value",
        ),
    }


def test_the_reason_names_the_languages_that_the_rows_leave_out(tmp_path: Path) -> None:
    """A met row is no proof for a language that it does not judge, and the reason says so."""
    parts = Parts(unjudged={"F04": ("rust",), "C10": ("python",), "F20": ("rust",)})
    release = build_release(tmp_path / "demo", parts)
    export = _export(release)
    statuses = _statuses(export)
    assert statuses["practices/static-typing"] == (
        "enforced in CI",
        "checker rows ['F04'] are y and the job succeeded; not every row judges ['rust']",
    )
    assert statuses["practices/test-coverage"] == (
        "measured",
        "checker rows ['C10'] are y and the report holds the value; "
        "not every row judges ['python']",
    )
    scan: Any = export.document["scan"]
    named = {row["control"]: row["languages"] for row in scan["claims"] if "languages" in row}
    assert named == {
        "practices/static-typing": ["python"],
        "practices/test-coverage": ["rust"],
    }
    document = json.loads(json.dumps(export.document))
    page = generate(release.tree.path, document, revision=release.tree.revision)["PRACTICES.md"]
    assert "| enforced in CI for Python |" in page.decode()
    assert "| measured 99% for Rust |" in page.decode()


@pytest.mark.parametrize(
    "parts",
    [
        pytest.param(Parts(unjudged={"F04": ("python", "rust")}), id="every language"),
        pytest.param(
            Parts(languages=("python", "shell"), unjudged={"F04": ("python",)}),
            id="all but a helper script",
        ),
    ],
)
def test_a_practice_that_no_language_has_whole_stays_planned(tmp_path: Path, parts: Parts) -> None:
    """A practice needs one language that every row judges, and a shell helper is not one."""
    export = _export(build_release(tmp_path / "demo", parts))
    assert _statuses(export)["practices/static-typing"] == (
        "planned",
        "no language of the source is judged by every checker row",
    )
    assert "practices/static-typing" not in cast(dict[str, object], export.document["ci"])


def test_the_document_holds_only_what_the_files_say(release: Release) -> None:
    """Each field comes from its own file, and the adapter stages the result."""
    document = _export(release).document
    revision = release.tree.revision
    lock = json.loads(release.files.lock)
    assert document["repository"] == REPOSITORY
    assert "package" not in document
    assert document["visibility"] == "public"
    assert document["date"] == "2026-12-31"
    assert document["deployable_and_sellable"] is True
    assert document["rehearsal"] is True
    assert document["targets"] == {}
    assert document["receipts"] == [jcs_sha256({"a": 2, "b": 1})]
    assert document["lock"] == lock
    job = {
        "repository": REPOSITORY,
        "revision": revision,
        "workflow": WORKFLOW,
        "workflow_sha256": sha256(SOURCES[WORKFLOW]),
        "job": "quality",
        "conclusion": "success",
        "url": JOB_URL,
    }
    assert document["ci"] == {"core/sbom-core": job, "practices/static-typing": job}
    scan: Any = document["scan"]
    assert (scan["repository"], scan["revision"]) == (REPOSITORY, revision)
    assert scan["lock_digest"] == lock["lock_digest"]
    rows = {row["control"]: row for row in scan["claims"]}
    assert rows["practices/static-typing"] == {
        "control": "practices/static-typing",
        "category": "practice",
        "name": "The static-typing",
        "topic": "static-typing",
        "status": "enforced in CI",
        "path": "pyproject.toml",
        "sha256": sha256(SOURCES["pyproject.toml"]),
        **TYPING,
    }
    assert rows["practices/test-coverage"]["value"] == "99%"
    assert rows["core/demo-licensing"]["category"] == "standard"
    assert rows["core/demo-licensing"]["stage"] == "release"
    planned = [row for row in scan["claims"] if row["status"] == "planned"]
    assert planned and not any({"path", "sha256"} & set(row) for row in planned)
    staged = generate(release.tree.path, json.loads(json.dumps(document)), revision=revision)
    assert len(staged) == 6
    assert JOB_URL in staged["PRACTICES.md"].decode()


@pytest.mark.parametrize(
    ("parts", "control", "expected"),
    [
        (
            Parts(cells={"F04": "check"}),
            "practices/static-typing",
            ("planned", "checker rows that are not y: ['F04']"),
        ),
        (
            Parts(claims=_claims(static_typing={"path": "pyproject.toml"})),
            "practices/static-typing",
            ("planned", "the claim names no job that enforces the practice"),
        ),
        (
            Parts(claims=_claims(static_typing=ON_JOB)),
            "practices/static-typing",
            ("planned", "the claim names no proof"),
        ),
        (
            Parts(missing_adapters=frozenset({"practices/static-typing"})),
            "practices/static-typing",
            ("planned", "the lock misses the adapters ['rigor-scan']"),
        ),
        (
            Parts(waived=frozenset({"core/sbom-core"})),
            "core/sbom-core",
            ("planned", "the lock has a waiver for the control"),
        ),
        (
            Parts(accepted=frozenset({"core/market-law"})),
            "core/market-law",
            ("planned", "the lock has a waiver for the control"),
        ),
        (
            Parts(standards=None),
            "core/sbom-core",
            ("planned", "the standards profile claims nothing for the standard"),
        ),
    ],
)
def test_what_is_not_proven_is_planned(
    tmp_path: Path, parts: Parts, control: str, expected: tuple[str, str]
) -> None:
    """An open row, control or profile lowers the claim, and its job is not cited."""
    export = _export(build_release(tmp_path / "demo", parts))
    assert _statuses(export)[control] == expected
    ci: Any = export.document["ci"]
    assert control not in ci


@pytest.mark.parametrize(
    ("parts", "message"),
    [
        (Parts(claims=_claims(sbom_core=None)), r"claims missing for \['core/sbom-core'\]"),
        (
            Parts(claims={**_claims(), "core/other": claim("core/other")}),
            r"claims without control \['core/other'\]",
        ),
        (Parts(claims=_claims(sbom_core={"path": "LICENSE"})), "names no job that tests"),
        (
            Parts(claims=_claims(sbom_core=ON_JOB)),
            "core/sbom-core is conformance-tested in the profile, the claim has no proof",
        ),
        (
            Parts(claims=_claims(sbom_core={**ON_JOB, "path": "SECURITY.md"})),
            "does not name SECURITY.md with its present bytes as evidence of core/sbom-core",
        ),
        (
            Parts(sources={"SECURITY.md": "Changed after the profile.\n"}),
            "the audit contradicts the claim for core/signed-releases",
        ),
        (
            Parts(claims=_claims(market_law={"path": "docs/none.md"})),
            "docs/none.md, the proof of core/market-law, is not committed",
        ),
        (
            Parts(claims=_claims(static_typing={**ON_JOB, "workflow": ".github/workflows/x.yml"})),
            "the workflow .github/workflows/x.yml is not committed",
        ),
        (
            Parts(claims=_claims(automated_tests={**ON_JOB, "job": "tests"})),
            "job tests of .* is not in the committed file",
        ),
        (
            Parts(claims=_claims(test_coverage={"path": "coverage.json", "value": "98%"})),
            "the measured value differs from the value in its proof$",
        ),
        (_dated(""), "CHANGELOG.md needs one section ## .1.2.0. - YYYY-MM-DD"),
        (_dated("## [1.1.0] - 2026-12-31\n"), "CHANGELOG.md needs one section"),
        (_dated("## [1.2.0] - Unreleased\n"), "CHANGELOG.md needs one section"),
        (_dated("## [1.2.0] - 2026-12-31 [YANKED]\n"), "CHANGELOG.md needs one section"),
        (_dated("## [1.2.0] - 2026-12-31\n" * 2), "CHANGELOG.md needs one section"),
        (_dated("## [1.2.0] - 2026-13-31\n"), "month must be in 1..12"),
        (Parts(profile={"deployable_and_sellable": None}), "leaves deployable_and_sellable open"),
        (Parts(name="other"), "^the audit is for other, the captures anulum/demo$"),
    ],
)
def test_a_release_that_contradicts_itself_is_refused(
    tmp_path: Path, parts: Parts, message: str
) -> None:
    """A wrong claim is never lowered silently, it stops the export."""
    release = build_release(tmp_path / "demo", parts)
    with pytest.raises(ValueError, match=message):
        _export(release)


def test_the_name_of_the_audited_repository_is_compared_without_case(tmp_path: Path) -> None:
    """A checkout can write the name of its GitHub repository in capitals."""
    export = _export(build_release(tmp_path / "demo", Parts(name="DEMO")))
    assert export.document["repository"] == REPOSITORY


def test_the_document_names_every_file_that_it_was_made_from(release: Release) -> None:
    """Another audit or capture gives another document, even when it says the same."""
    files, claims = release.files, release.tree.blob(CLAIMS)
    assert claims is not None and files.standards_profile is not None
    named = {
        "audit": files.audit,
        "claims": claims,
        "jobs": files.jobs,
        "lock": files.lock,
        "profile": files.profile,
        "registry": files.registry,
        "snapshot": files.snapshot,
        "standards_profile": files.standards_profile,
    }
    export = _export(release)
    assert export.document["inputs"] == {
        f"{name}_sha256": hashlib.sha256(data).hexdigest() for name, data in named.items()
    }
    later = _export(release, replace(files, jobs=files.jobs + b"\n"))
    assert later.claims == export.claims
    statements = [
        generate(release.tree.path, item.document, revision=release.tree.revision)[
            "conformance.intoto.json"
        ]
        for item in (export, later)
    ]
    digests = {json.loads(statement)["predicate"]["input_sha256"] for statement in statements}
    assert len(digests) == 2


def test_the_regulatory_trigger_is_the_one_of_the_repository_profile(tmp_path: Path) -> None:
    """A repository that nobody sells is not turned into a product."""
    parts = Parts(profile={"deployable_and_sellable": False})
    export = _export(build_release(tmp_path / "demo", parts))
    assert export.document["deployable_and_sellable"] is False
    assert "core/market-law" not in _statuses(export)


def test_a_profile_that_states_a_kind_is_exported(tmp_path: Path) -> None:
    """The second version of the profile is read with the names of the audit's registry."""
    second = {"schema_version": "rigor.standards.repository-profile.v2", "kind": "website"}
    export = _export(build_release(tmp_path / "demo", Parts(profile=second)))
    assert export.document["deployable_and_sellable"] is True


def test_a_release_without_a_standards_profile_says_so(tmp_path: Path) -> None:
    """An input that the audit did not have stays empty and is not left out."""
    inputs: Any = _export(build_release(tmp_path / "demo", Parts(standards=None))).document[
        "inputs"
    ]
    assert inputs["standards_profile_sha256"] is None


def test_a_job_that_failed_stops_the_export_although_no_status_needs_it(release: Release) -> None:
    """The claim for the automated tests is planned anyway, but it names the job."""
    runs = json.loads(release.files.jobs)["runs"]
    runs[0]["jobs"][0]["conclusion"] = "failure"
    with pytest.raises(ValueError, match="ended as 'failure', not as success"):
        _export(release, release.with_json("jobs", runs=runs))


OTHER = "b" * 40


@pytest.mark.parametrize(
    ("name", "changes", "message"),
    [
        ("audit", {"schema_version": "rigor.standards.v2"}, "must be rigor.standards.v1"),
        ("audit", {"tier0": {"schema_version": "rigor.tier0.v2"}}, "must be rigor.tier0.v3"),
        ("audit", {"commit_sha": OTHER}, "for another repository or commit"),
        ("audit", {"repository": "other"}, "for another repository or commit"),
        ("audit", {"packs": []}, "a pack that the audit did not admit"),
        ("audit", {"controls": []}, "the lock applies core/demo-licensing, the audit does not"),
        ("jobs", {"revision": OTHER}, "need the same commit"),
        ("jobs", {"repository": "anulum/other"}, "differ in repository"),
        ("snapshot", {"revision": OTHER}, "need the same commit"),
        ("snapshot", {"remote": {"visibility": "internal"}}, "'internal' is neither public"),
        ("profile", {"domain": "other"}, "the audit used another repository profile"),
        ("registry", {"schema_version": "2.0"}, "the audit used another registry"),
        ("standards_profile", {"commit_sha": OTHER}, "the audit used another standards profile"),
    ],
)
def test_files_of_another_commit_or_audit_are_refused(
    release: Release, name: str, changes: dict[str, Any], message: str
) -> None:
    """Every file has to name the same commit and the inputs of the same audit."""
    with pytest.raises(ValueError, match=message):
        _export(release, release.with_json(name, **changes))


def test_an_admission_that_was_refused_does_not_count(release: Release) -> None:
    """A pack the audit lists but refused cannot carry the lock."""
    packs = json.loads(release.files.audit)["packs"]
    packs[0]["admitted"] = False
    with pytest.raises(ValueError, match="a pack that the audit did not admit"):
        _export(release, release.with_json("audit", packs=packs))


@pytest.mark.parametrize(
    ("facts", "message"),
    [
        (None, "resolved without the facts of the repository"),
        ({"repository": "other"}, "for another repository than the audit"),
        ({"kind": "website"}, "for another kind than the audit"),
        ({"repository_profile_sha256": "a" * 64}, "another repository_profile_sha256 than"),
        ({"registry_sha256": "a" * 64}, "for another registry_sha256 than the audit"),
    ],
)
def test_a_lock_of_other_facts_is_refused(
    tmp_path: Path, facts: dict[str, str] | None, message: str
) -> None:
    """A lock that applies the same controls still has to come from the same files."""
    with pytest.raises(ValueError, match=message):
        _export(build_release(tmp_path / "demo", Parts(facts=facts)))


@pytest.mark.parametrize("tools", [None, (scanner("1.0.1"),)])
def test_a_lock_of_other_tools_is_refused(
    tmp_path: Path, tools: tuple[AdapterLock, ...] | None
) -> None:
    """The lock names the tools whose locks the audit read, and no others."""
    with pytest.raises(ValueError, match="names other tools than the adapter locks of the audit"):
        _export(build_release(tmp_path / "demo", Parts(audited_tools=tools)))


def test_a_release_without_tools_is_exported(tmp_path: Path) -> None:
    """A lock that names no tool agrees with an audit that read no adapter locks."""
    parts = Parts(audited_tools=None, locked_tools=())
    release = build_release(tmp_path / "demo", parts)
    assert json.loads(release.files.audit)["inputs"]["adapter_locks_sha256"] is None
    assert set(_statuses(_export(release))) == set(CONTROLS)


def test_a_lock_cannot_leave_out_what_the_audit_does_not_rule_out(release: Release) -> None:
    """A duty is not dropped without a word, nor one whose applicability is still open."""
    controls = json.loads(release.files.audit)["controls"]

    def export(applicability: str) -> ReleaseExport:
        extra = {**controls[0], "control_id": "domain/extra", "applicability": applicability}
        return _export(release, release.with_json("audit", controls=[*controls, extra]))

    assert export("not-applicable").claims == _export(release).claims
    for applicability in ("applicable", "unknown"):
        with pytest.raises(
            ValueError, match=r"^the lock leaves out \['domain/extra'\], the audit"
        ):
            export(applicability)


def test_a_control_the_audit_sees_as_not_applicable_is_refused(release: Release) -> None:
    """The lock and the audit have to agree on what applies."""
    controls = json.loads(release.files.audit)["controls"]
    controls[0]["applicability"] = "not-applicable"
    with pytest.raises(ValueError, match="the lock applies core/demo-licensing, the audit does"):
        _export(release, release.with_json("audit", controls=controls))


def test_a_snapshot_without_its_commit_is_refused(release: Release) -> None:
    """The first snapshot schema cannot say which commit it shows."""
    old = {"schema_version": "rigor.tier0.snapshot.v1", "remote": {"visibility": "public"}}
    files = replace(release.files, snapshot=json.dumps(old).encode())
    with pytest.raises(ValueError, match="does not name its commit"):
        _export(release, files)


def test_files_that_are_no_object_and_an_absent_claims_file_are_refused(release: Release) -> None:
    """A list instead of an object names the file that holds it."""
    with pytest.raises(ValueError, match="the completion receipt is not an object"):
        _export(release, replace(release.files, receipts=(b"[]",)))
    with pytest.raises(ValueError, match=r"the claims file none\.json is not committed"):
        export_release(release.tree, release.files, claims_path="none.json")


def test_a_real_audit_is_no_rehearsal(release: Release) -> None:
    """The flag is the audit's, which admits rehearsal packs only in a dry run."""
    assert (
        _export(release, release.with_json("audit", dry_run=False)).document["rehearsal"] is False
    )


@pytest.mark.parametrize("arguments", [("--no-annotate",), ("--annotate", "--message", "x")])
def test_the_tag_can_hold_the_documents_of_the_release(
    tmp_path: Path, arguments: tuple[str, ...]
) -> None:
    """The documents are made and committed first, so every address in them exists in the tag."""
    release = build_release(tmp_path / "demo")
    document = _export(release).document
    revision = release.tree.revision
    staged = generate(release.tree.path, json.loads(json.dumps(document)), revision=revision)
    for name, data in staged.items():
        release.repository.write_text(name, data.decode())
    release.repository.commit()
    release.repository.git_command("tag", *arguments, "v1.2.0")
    links = json.loads(staged["discoverability.json"])["links"].values()
    base = f"https://github.com/{REPOSITORY}/blob/v1.2.0/"
    linked = {address.removeprefix(base) for address in links}
    assert linked == {"COMPLIANCE.md", "PRACTICES.md"}
    tagged = release.repository.git_command("ls-tree", "--name-only", "v1.2.0").stdout
    assert linked <= set(tagged.split())
    assert _export(release).document == document


def test_a_version_that_another_commit_released_is_refused(tmp_path: Path) -> None:
    """A commit after the release still names its version until somebody raises it."""
    first = build_release(tmp_path / "demo", Parts(tag="v1.2.0"))
    assert _export(first).document["date"] == "2026-12-31"
    first.repository.write_text("later.txt", "later\n")
    revision = first.repository.commit()
    files = first.with_json("audit", commit_sha=revision)
    files = replace(
        files,
        jobs=first.with_json("jobs", revision=revision).jobs,
        snapshot=first.with_json("snapshot", revision=revision).snapshot,
    )
    tree = read_release_commit(first.tree.path, files)
    with pytest.raises(ValueError, match=r"^v1\.2\.0 is another release, its history lacks"):
        export_release(tree, files, claims_path=CLAIMS)


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"schema_version": "rigor.release.claims.v2", "claims": {}},
        {"schema_version": "rigor.release.claims.v1", "claims": []},
        {"schema_version": "rigor.release.claims.v1"},
        {"schema_version": "rigor.release.claims.v1", "claims": {}, "status": "certified"},
    ],
)
def test_another_claims_document_is_refused(document: object) -> None:
    """Only the exact schema is read."""
    with pytest.raises(
        ValueError, match=r"must be rigor\.release\.claims\.v1 with an object claims"
    ):
        parse_release_claims(json.dumps(document).encode())


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"status": "certified"}, "needs the texts"),
        ({"stage": ""}, "needs the texts"),
        ({"value": 99}, "needs the texts"),
        ({"name": "SBOM | core"}, "has an unsupported name"),
        ({"topic": "supply chain"}, "has an unsupported topic"),
        ({"stage": "later"}, "has an unsupported stage"),
        ({"workflow": WORKFLOW}, "needs a workflow and its job together"),
        ({"job": "quality"}, "needs a workflow and its job together"),
    ],
)
def test_a_claim_cannot_state_a_status_or_half_a_job(
    changes: dict[str, Any], message: str
) -> None:
    """The refusal names the control."""
    claims = {"core/sbom-core": {**claim("core/sbom-core"), **changes}}
    document = {"schema_version": "rigor.release.claims.v1", "claims": claims}
    with pytest.raises(ValueError, match=f"^the claim for core/sbom-core {message}"):
        parse_release_claims(json.dumps(document).encode())
    with pytest.raises(ValueError, match=r"^the claim for a needs the texts"):
        parse_release_claims(b'{"schema_version": "rigor.release.claims.v1", "claims": {"a": 1}}')


def _arguments(release: Release, folder: Path) -> list[str]:
    """Write the files of a release and return the arguments of the command."""
    folder.mkdir()
    arguments = ["release-export", "--root", str(release.tree.path), "--claims", CLAIMS]
    for name in ("audit", "lock", "jobs", "snapshot", "profile", "registry", "standards_profile"):
        (folder / name).write_bytes(getattr(release.files, name))
        arguments += [f"--{name.replace('_', '-')}", str(folder / name)]
    (folder / "receipt").write_bytes(release.files.receipts[0])
    return [*arguments, "--receipt", str(folder / "receipt")]


def test_the_command_writes_the_input_once(
    release: Release, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The file is the document, the output gives the reasons, and nothing is overwritten."""
    arguments = [*_arguments(release, tmp_path / "in"), "--output", str(tmp_path / "input.json")]
    assert main(arguments) == 0
    written = (tmp_path / "input.json").read_text(encoding="utf-8")
    assert json.loads(written) == json.loads(json.dumps(_export(release).document))
    assert "core/market-law: aligned (the status of the committed" in capsys.readouterr().out
    assert main(arguments) == 2
    assert (tmp_path / "input.json").read_text(encoding="utf-8") == written
    assert capsys.readouterr().err.startswith("release export refused: ")


def test_the_command_without_a_standards_profile_refuses_an_audit_that_had_one(
    release: Release, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Leaving an input out is as wrong as giving another one, and writes no file."""
    arguments = _arguments(release, tmp_path / "in")
    place = arguments.index("--standards-profile")
    del arguments[place : place + 2]
    output = tmp_path / "input.json"
    assert main([*arguments, "--output", str(output)]) == 2
    assert not output.exists()
    assert "the audit used another standards profile" in capsys.readouterr().err


def test_the_command_runs_as_a_program(release: Release, tmp_path: Path) -> None:
    """The documented command exits with the status of the export."""
    output = tmp_path / "input.json"
    command = [sys.executable, "-W", "error", "-m", "rigor_foundry"]
    command += [*_arguments(release, tmp_path / "in"), "--output", str(output)]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    assert (completed.returncode, completed.stderr) == (0, "")
    assert output.is_file()


def test_a_profile_row_for_other_bytes_is_refused(tmp_path: Path) -> None:
    """The proof of the claim has to be an artefact of the row."""
    rows = [standard_row("sbom-core", "implements", "README.md"), *STANDARD_ROWS[1:]]
    release = build_release(tmp_path / "demo", Parts(standards=rows))
    with pytest.raises(ValueError, match="does not name LICENSE with its present bytes"):
        _export(release)


@pytest.mark.parametrize("package", ["anulum-demo", "demo"])
def test_export_uses_the_committed_cargo_package(tmp_path: Path, package: str) -> None:
    """Export the tagged version of a Rust binary even with a tool-only Python manifest."""
    cargo = (
        f'[package]\nname = "{package}"\nversion = "1.2.0"\nlicense = "Apache-2.0"\n'
        '[[bin]]\nname = "demo"\npath = "src/main.rs"\n'
    )
    parts = Parts(sources={"pyproject.toml": "[tool.ruff]\n", "Cargo.toml": cargo})
    release = build_release(tmp_path / "demo", parts)
    release.repository.write_text("Cargo.toml", cargo.replace("1.2.0", "9.9.9"))
    document = _export(release).document
    assert document["repository"] == REPOSITORY
    if package == "demo":
        assert "package" not in document
    else:
        assert document["package"] == package
    staged = generate(release.tree.path, document, revision=release.tree.revision)
    assert len(staged) == 6
    assert sha256(cargo) in staged["conformance.intoto.json"].decode()


def test_export_uses_the_committed_python_distribution(tmp_path: Path) -> None:
    """Keep the names of the distribution and its repository apart in every staged file."""
    manifest = (
        '[project]\nname = "example-demo"\nversion = "1.2.0"\nlicense = "Apache-2.0"\n'
        f'[project.urls]\nRepository = "https://github.com/{REPOSITORY}"\n'
    )
    release = build_release(tmp_path / "demo", Parts(sources={"pyproject.toml": manifest}))
    document = _export(release).document
    assert (document["repository"], document["package"]) == (REPOSITORY, "example-demo")
    staged = generate(release.tree.path, document, revision=release.tree.revision)
    predicate = json.loads(staged["conformance.intoto.json"])["predicate"]
    assert (predicate["project"], predicate["repository"]) == ("example-demo", REPOSITORY)
    assert json.loads(staged["discoverability.json"])["links"]["Compliance"] == (
        f"https://github.com/{REPOSITORY}/blob/v1.2.0/COMPLIANCE.md"
    )
    without = {key: value for key, value in document.items() if key != "package"}
    with pytest.raises(ValueError, match="repository mismatch"):
        generate(release.tree.path, without, revision=release.tree.revision)


def test_export_requires_a_link_for_a_distinct_distribution(tmp_path: Path) -> None:
    """The owner's name in front of the repository name binds nothing."""
    manifest = '[project]\nname = "example-demo"\nversion = "1.2.0"\nlicense = "Apache-2.0"\n'
    release = build_release(tmp_path / "demo", Parts(sources={"pyproject.toml": manifest}))
    with pytest.raises(ValueError, match="no source link that names the repository"):
        _export(release)


def test_export_requires_a_matching_cargo_binary(tmp_path: Path) -> None:
    """A distinct package cannot claim an unrelated repository through the export."""
    cargo = (
        '[package]\nname = "anulum-demo"\nversion = "1.2.0"\nlicense = "Apache-2.0"\n'
        '[[bin]]\nname = "another"\n'
    )
    parts = Parts(sources={"pyproject.toml": "[tool.ruff]\n", "Cargo.toml": cargo})
    with pytest.raises(ValueError, match="repository mismatch"):
        _export(build_release(tmp_path / "demo", parts))
