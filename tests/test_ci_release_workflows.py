# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the workflows that build, sign and draft a release
"""Hold the real release workflows to the release gate, and run their own scripts."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS
from release_commit_support import audited_repository, commit_documents, release_documents
from release_workflow_support import changed
from repository_audit_git_repository import GitRepository
from test_check_commit_checks import COMMIT, check_run, pages
from test_ci_workflows import copy_workflow_repository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_release_workflow import SAME_REPOSITORY, release_shape
from rigor_foundry.tier0_repository import RepoKind, read_committed_tree
from tools._repository import ROOT
from tools.check_ci_workflows import ci_workflow_errors
from tools.ci_release_workflows import (
    BUILD_RELEASE_WORKFLOW,
    RELEASE_FILES_CALL,
    RELEASE_WORKFLOW,
    check_caches_at_a_release,
    check_release_build,
)
from tools.ci_workflows import read_workflow

LISTED = {
    "rigor_foundry-9.9.9-py3-none-any.whl": b"wheel",
    "rigor_foundry-9.9.9.tar.gz": b"source",
    "rigor-foundry.cdx.json": b"{}",
    "rigor-foundry-cle.json": b"{}",
    "rigor-foundry-ro-crate-metadata.json": b"{}",
    "rigor-foundry-vex.cdx.json": b"{}",
    "SOURCE_COMMIT": b"0" * 40,
}


def test_the_release_gate_qualifies_the_real_release_workflows(tmp_path: Path) -> None:
    """Commit both workflows as they are and read them as the gate reads a release."""
    repository = GitRepository.create(tmp_path / "rigor-foundry")
    for relative in (BUILD_RELEASE_WORKFLOW, RELEASE_WORKFLOW):
        repository.write_text(relative, (ROOT / relative).read_text(encoding="utf-8"))
    commit = repository.commit()
    shape = release_shape(
        read_committed_tree(GitRunner(), "rigor-foundry", repository.root, RepoKind.FLAGSHIP),
        github="anulum/rigor-foundry",
        source_commit=commit,
        tag_name="v9.9.9",
        caller_path=RELEASE_WORKFLOW,
        policy=None,
    )
    assert (shape.classification, shape.reasons) == (SAME_REPOSITORY, ())


def test_a_version_tag_of_the_owner_is_the_only_caller() -> None:
    """The caller passes nothing in, and the draft job takes the files after the signature."""
    release = read_workflow(ROOT / RELEASE_WORKFLOW)
    assert release["on"] == {"push": {"tags": ["v*"]}, "workflow_dispatch": None}
    assert release["permissions"] == {"contents": "read"}
    assert release["jobs"]["files"] == RELEASE_FILES_CALL
    draft = release["jobs"]["release"]
    assert (draft["needs"], draft["permissions"]) == ("files", {"contents": "write"})
    assert not any(step.get("uses", "").startswith("actions/checkout@") for step in draft["steps"])
    assert draft["steps"][-1]["with"] == {
        "draft": True,
        "body_path": "release-notes/release-notes.md",
        "fail_on_unmatched_files": True,
        "files": "release-files/*\nrelease-provenance/*\n",
    }


def test_nothing_is_built_before_the_hosted_checks_of_the_tagged_commit() -> None:
    """The first job alone may read check runs, and the build waits for it."""
    jobs = read_workflow(ROOT / RELEASE_WORKFLOW)["jobs"]
    checks = jobs["checks"]
    assert list(jobs) == ["checks", "files", "release"]
    assert not {"if", "needs", "continue-on-error"} & set(checks)
    assert checks["permissions"] == {"checks": "read", "contents": "read"}
    assert [name for name, job in jobs.items() if "checks" in job["permissions"]] == ["checks"]
    assert jobs["files"]["needs"] == "checks"
    asked, judged = checks["steps"][-2:]
    assert asked["env"] == {"GH_TOKEN": "${{ github.token }}"}
    assert asked["run"] == (
        "gh api --paginate --slurp "
        '"repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA/check-runs?per_page=100" '
        '> "$RUNNER_TEMP/check-runs.json"'
    )
    assert not any({"if", "continue-on-error"} & set(step) for step in (asked, judged))


@pytest.mark.parametrize(("conclusion", "code"), [("success", 0), ("failure", 1)])
def test_a_tag_on_a_red_commit_stops_the_release(
    tmp_path: Path, conclusion: str, code: int
) -> None:
    """Run the last step as it is on an answer that GitHub could have given."""
    step = read_workflow(ROOT / RELEASE_WORKFLOW)["jobs"]["checks"]["steps"][-1]
    document = pages(check_run(90, "CI gate", conclusion=conclusion), without="CI gate")
    (tmp_path / "check-runs.json").write_text(json.dumps(document), encoding="utf-8")
    assert _run(step, ROOT, RUNNER_TEMP=str(tmp_path), GITHUB_SHA=COMMIT) == code


def test_a_run_that_may_not_release_fails_with_a_message(tmp_path: Path) -> None:
    """The step stands for exactly those runs that the build would leave out without a word."""
    step = read_workflow(ROOT / RELEASE_WORKFLOW)["jobs"]["checks"]["steps"][1]
    assert step["if"] == f"${{{{ !({RELEASE_FILES_CALL['if']}) }}}}"
    actor = {
        "GITHUB_ACTOR": "somebody",
        "GITHUB_REF": "refs/tags/v9.9.9",
        "GITHUB_REPOSITORY_OWNER": "anulum",
    }
    assert _run(step, tmp_path, **actor) == 1
    assert '"::error::Nothing is released: $GITHUB_ACTOR started this run at' in step["run"]


def test_the_draft_carries_the_text_of_the_changelog(tmp_path: Path) -> None:
    """The build writes the text where the draft reads it, and a missing text stops the draft."""
    build = read_workflow(ROOT / BUILD_RELEASE_WORKFLOW)["jobs"]["build"]["steps"]
    draft = read_workflow(ROOT / RELEASE_WORKFLOW)["jobs"]["release"]["steps"]
    (check,) = [step for step in build if "tools.check_changelog" in step.get("run", "")]
    assert '--notes "$RUNNER_TEMP/release-notes.md"' in check["run"]
    assert build[-1]["with"] == {
        "name": "release-notes",
        "path": "${{ runner.temp }}/release-notes.md",
        "if-no-files-found": "error",
    }
    assert draft[4]["with"] == {"name": "release-notes", "path": "release-notes/"}
    text = tmp_path / draft[-1]["with"]["body_path"]
    assert _run(draft[5], tmp_path) == 1
    text.parent.mkdir()
    text.write_text("", encoding="utf-8")
    assert _run(draft[5], tmp_path) == 1
    text.write_text("### Added\n", encoding="utf-8")
    assert _run(draft[5], tmp_path) == 0


def test_every_file_that_the_draft_holds_is_signed() -> None:
    """The signed files and the drafted files are one folder, filled by one artifact."""
    steps = read_workflow(ROOT / BUILD_RELEASE_WORKFLOW)["jobs"]["sign"]["steps"]
    draft = read_workflow(ROOT / RELEASE_WORKFLOW)["jobs"]["release"]["steps"]
    assert steps[3]["with"] == {"subject-path": "release-files/*"}
    assert steps[1] == draft[1]
    assert steps[1]["with"] == {"name": "release-files", "path": "release-files/"}


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("  workflow_call:\n", "  workflow_call:\n    inputs: {}\n", "another form"),
        ("  workflow_call:\n", "  workflow_call:\n  push:\n", "another form"),
        ("  workflow_call:\n", "  push:\n", "another form"),
        ("  workflow_call:\n", "  workflow_call: {}\n", "another form"),
        ("jobs:\n", "env:\n  LANG: C\njobs:\n", "another form"),
        ("permissions:\n  contents: read\n", "permissions: write-all\n", "other-permissions"),
        ("      attestations: write\n", "", "signing-permissions"),
        ("    needs: [build, compare]\n", "", "one-signing-job"),
        ("    permissions:\n", "    container: alpine\n    permissions:\n", "signing-job-apart"),
        ('          cp "$BUNDLE"', '          mv "$BUNDLE"', "signing-commands"),
        (
            '          python-version: "3.13.18"\n',
            '          python-version: "3.13.18"\n          cache: pip\n',
            "restores a cache in reproduce$",
        ),
        (
            "      - name: Rebuild the packages independently\n",
            f"      - uses: actions/cache/restore@{'0' * 40}\n"
            "      - name: Rebuild the packages independently\n",
            "restores a cache in reproduce$",
        ),
    ],
)
def test_a_change_that_the_gate_would_refuse_is_found_before_a_release(
    old: str, new: str, message: str
) -> None:
    """Change one place of the real workflow; the message names the broken condition."""
    text = (ROOT / BUILD_RELEASE_WORKFLOW).read_text(encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        check_release_build(changed((old, new), text=text))


def test_a_called_job_without_steps_restores_no_cache() -> None:
    """A job that only calls another workflow has no steps to read."""
    text = (ROOT / BUILD_RELEASE_WORKFLOW).read_text(encoding="utf-8")
    call = f"jobs:\n  extra:\n    uses: anulum/example/.github/workflows/x.yml@{'0' * 40}\n"
    check_release_build(changed(("jobs:\n", call), text=text))


ANOTHER_EVENT = "github.event_name != 'release'"
CACHED = "{uses: actions/setup-python@0, with: {cache: pip}}"


def _workflow(on: str, step: str = CACHED, condition: str = "") -> str:
    """Return a workflow with one job of one step."""
    guard = f"if: {condition}, " if condition else ""
    return f"on: {on}\njobs:\n  build: {{{guard}steps: [{step}]}}\n"


@pytest.mark.parametrize(
    "text",
    [
        _workflow("release"),
        _workflow("[pull_request, release]"),
        _workflow("{release: {types: [published]}}"),
        _workflow("{release: {types: [published]}}", condition="github.event_name == 'release'"),
        _workflow("push"),
        _workflow("create"),
        _workflow("{push: {branches: [main]}, create: null}"),
        _workflow("{push: null}"),
        _workflow("{push: {paths: [src/**]}}"),
        _workflow("{push: {branches: [main], tags: ['v*']}}"),
        _workflow("{push: {branches: [main], tags-ignore: [draft]}}"),
        _workflow("{push: {tags: ['v*']}, release: null}", condition=ANOTHER_EVENT),
        _workflow("release", "{uses: Actions/Cache@0}"),
        _workflow("release", "{uses: actions/cache/restore@0}"),
        _workflow("release", "{uses: astral-sh/setup-uv@0}"),
        _workflow("release", "{uses: ./.github/actions/setup-native-python}"),
        _workflow("release", "{uses: docker/build-push-action@0, with: {cache-from: type=gha}}"),
    ],
)
def test_a_cache_in_a_job_that_can_run_for_a_release_is_refused(text: str) -> None:
    """Every event of a release or a tag counts, and every way to restore a cache."""
    with pytest.raises(ValueError, match=r"^x\.yml restores a cache at a release in build$"):
        check_caches_at_a_release("x.yml", text)


@pytest.mark.parametrize(
    "text",
    [
        _workflow("pull_request"),
        _workflow("{push: {branches: [main]}}"),
        _workflow("{push: {branches-ignore: [old]}, workflow_dispatch: null}"),
        _workflow("{push: {branches: [main]}, release: null}", condition=ANOTHER_EVENT),
        _workflow("release", "{uses: actions/setup-python@0, with: {python-version: '3.14'}}"),
        _workflow("release", "{run: make}"),
    ],
)
def test_a_cache_that_no_release_can_see_is_allowed(text: str) -> None:
    """A job may restore one when no release and no tag starts it, or its condition says so."""
    check_caches_at_a_release("x.yml", text)


@pytest.mark.parametrize(
    ("workflow", "old", "new"),
    [
        (
            ".github/workflows/docs.yml",
            "github.event_name != 'release'\n",
            "github.event_name != 'pull_request'\n",
        ),
        (
            RELEASE_WORKFLOW,
            "      id-token: write\n",
            "      id-token: write\n      packages: write\n",
        ),
        (RELEASE_WORKFLOW, "build-release.yml\n", "build-release.yml\n    secrets: inherit\n"),
        (RELEASE_WORKFLOW, "    needs: checks\n", ""),
        (RELEASE_WORKFLOW, "github.actor == github.repository_owner\n", "true\n"),
        (BUILD_RELEASE_WORKFLOW, "    needs: [build, compare]\n", ""),
        (
            ".github/workflows/sbom.yml",
            "\njobs:\n",
            f"\njobs:\n  files:\n    uses: ./{BUILD_RELEASE_WORKFLOW}\n",
        ),
    ],
)
def test_the_workflow_guard_refuses_another_caller_or_another_build(
    tmp_path: Path, workflow: str, old: str, new: str
) -> None:
    """Change one real workflow of a copied repository; the guard of every commit refuses."""
    root = copy_workflow_repository(tmp_path)
    assert ci_workflow_errors(root) == []
    inventory = root / ".github/ci-workflows.json"
    if workflow.endswith("sbom.yml"):
        records = json.loads(inventory.read_text(encoding="utf-8"))
        records["workflows"][workflow]["jobs"].insert(0, "files")
        inventory.write_text(json.dumps(records), encoding="utf-8")
    path = root / workflow
    path.write_text(changed((old, new), text=path.read_text(encoding="utf-8")), encoding="utf-8")
    assert ci_workflow_errors(root)


def _run(step: dict[str, Any], folder: Path, **variables: str) -> int:
    """Run the script of one step in its working directory below a folder."""
    completed = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=folder / step.get("working-directory", "."),
        env={"PATH": os.environ["PATH"], **variables},
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    return completed.returncode


@pytest.mark.parametrize(
    ("commits", "code"),
    [("no-documents", 0), ("documents", 0), ("documents-and-more", 2), ("unknown", 128)],
)
def test_the_build_compares_the_tagged_commit_with_the_audited_one(
    tmp_path: Path, commits: str, code: int
) -> None:
    """Run the step as it is; a commit that Git cannot read is no commit without documents."""
    repository, commit = audited_repository(tmp_path / "atlas")
    if commits.startswith("documents"):
        if commits == "documents-and-more":
            repository.write_text("later.txt", "later\n")
        commit = commit_documents(repository, release_documents(commit))
    repository.git_command("tag", "v1.0.0")
    steps = read_workflow(ROOT / BUILD_RELEASE_WORKFLOW)["jobs"]["build"]["steps"]
    (step,) = [one for one in steps if "release-commit" in one.get("run", "")]
    assert step["env"] == {"PYTHONPATH": "${{ github.workspace }}/src"}
    variables = {
        "GITHUB_REF_NAME": "v1.0.0",
        "GITHUB_SHA": "f" * 40 if commits == "unknown" else commit,
        "PYTHONPATH": str(ROOT / "src"),
    }
    assert _run(step, repository.root, **variables) == code


@pytest.mark.parametrize(
    ("change", "code"), [("none", 0), ("other-bytes", 1), ("missing", 1), ("bad-line", 1)]
)
def test_changed_files_never_reach_the_signature(tmp_path: Path, change: str, code: int) -> None:
    """The check before the signature and the one before the draft are the same command."""
    folder = tmp_path / "release-files"
    folder.mkdir()
    lines = []
    for name, data in LISTED.items():
        (folder / name).write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
    if change == "other-bytes":
        (folder / "rigor-foundry.cdx.json").write_bytes(b"[]")
    if change == "missing":
        (folder / "SOURCE_COMMIT").unlink()
    if change == "bad-line":
        lines.append("no digest\n")
    (folder / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
    sign = read_workflow(ROOT / BUILD_RELEASE_WORKFLOW)["jobs"]["sign"]["steps"][2]
    draft = read_workflow(ROOT / RELEASE_WORKFLOW)["jobs"]["release"]["steps"][3]
    assert sign == draft
    assert _run(sign, tmp_path) == code


def test_the_vulnerabilities_are_stated_about_the_finished_inventory() -> None:
    """The audit may end with 1; only the last command decides whether the release goes on."""
    steps = read_workflow(ROOT / BUILD_RELEASE_WORKFLOW)["jobs"]["build"]["steps"]
    names = [step.get("name") for step in steps]
    stated = names.index("Complete the inventory and state the known vulnerabilities (VEX)")
    assert stated == names.index("Inventory installed release runtime") + 1
    script = steps[stated]["run"]
    finished, audited, written = (
        script.index(f"python -m {name}")
        for name in ("tools.finish_release_sbom", "pip_audit", "tools.build_release_vex")
    )
    assert finished < audited < written
    assert "if ! python -m pip_audit -r requirements/runtime.txt --require-hashes" in script
    assert script.endswith("--output dist/rigor-foundry-vex.cdx.json\n")


def test_the_lifecycle_document_and_the_advisories_come_before_the_list_of_files() -> None:
    """The first needs every earlier tag; the signature covers both through the list."""
    steps = read_workflow(ROOT / BUILD_RELEASE_WORKFLOW)["jobs"]["build"]["steps"]
    assert steps[1]["with"]["fetch-depth"] == 0
    names = [step.get("name") for step in steps]
    written = names.index("Write the lifecycle document (ECMA-428)")
    assert steps[written]["run"] == (
        'python -m tools.build_release_cle --tag "$GITHUB_REF_NAME" '
        '--repository "$GITHUB_REPOSITORY" --output dist/rigor-foundry-cle.json'
    )
    advisories = steps[names.index("Write the security advisories (CSAF 2.0)")]["run"]
    assert advisories.startswith("python -m tools.build_release_csaf --version ")
    assert advisories.endswith(" --output dist")
    assert names[written + 1 : written + 5] == [
        "Write the security advisories (CSAF 2.0)",
        "Name the source commit",
        "Describe the files of the release (RO-Crate 1.3)",
        "Bind release files to source and checksums",
    ]
    described = steps[written + 3]["run"]
    assert described.startswith("python -m tools.build_release_crate --directory dist --version ")


def test_the_bundle_is_named_after_the_release(tmp_path: Path) -> None:
    """The publication looks for exactly this name beside the release's files."""
    bundle = tmp_path / "attestation.json"
    bundle.write_bytes(b"signed")
    step = read_workflow(ROOT / BUILD_RELEASE_WORKFLOW)["jobs"]["sign"]["steps"][4]
    assert _run(step, tmp_path, BUNDLE=str(bundle), GITHUB_REF_NAME="v9.9.9") == 0
    name = "rigor-foundry-v9.9.9-provenance.sigstore.json"
    assert (tmp_path / "release-provenance" / name).read_bytes() == b"signed"
    publication = (ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
    assert f"release-files/{name.replace('v9.9.9', '$RELEASE_TAG')}" in publication
