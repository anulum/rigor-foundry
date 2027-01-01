# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — release evidence tests
"""Exercise release staging against real Git objects."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_oscal_export import _lock as two_control_lock

from rigor_foundry.addendum_g import (
    AddendumInputs,
    Row,
    collect_addendum_inputs,
    declared_paths,
    generate,
    generate_inputs,
    inspect_repository,
    main,
)
from rigor_foundry.conformance import STATEMENT, digest, encode
from rigor_foundry.models import canonical_digest

README = (
    b'![badge](badge.svg)\n<p align="center">\n<a>\n<img src="protoscience_logo.svg">\n</a></p>\n'
)
WORKFLOW = b"name: Checks\non: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
PATH = ".github/workflows/ci.yml"


@pytest.fixture
def checkout(tmp_path: Path) -> tuple[Path, Row]:
    """Build a disposable commit and a sealed two-control input."""
    root = tmp_path / "project"
    root.mkdir()
    files = {
        "README.md": README,
        "LICENSE": b"AGPL",
        "REUSE.toml": b'[[annotations]]\npath=["**"]\nSPDX-License-Identifier="AGPL-3.0-or-later"\n',
        "SECURITY.md": b"report",
        "CONTRIBUTING.md": b'{"value":"99%"}',
        PATH: WORKFLOW,
        "pyproject.toml": b'[project]\nname="example"\nversion="1.0.0"\nlicense="AGPL-3.0-or-later"\n',
    }
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    for args in (
        ["init"],
        ["add", "--", *files],
        [
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgSign=false",
            "commit",
            "-m",
            "test: create fixture",
        ],
    ):
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
    meta = inspect_repository(root)
    lock, _ = two_control_lock()
    repo = "example/example"
    subject = {"revision": meta["revision"], "repository": repo}
    rows = [
        {
            "control": "core/app-security",
            "category": "standard",
            "name": "Example standard",
            "topic": "example",
            "status": "conformance-tested",
            "path": "SECURITY.md",
            "sha256": meta["files"]["SECURITY.md"],
        },
        {
            "control": "core/numerics",
            "category": "practice",
            "name": "Checks",
            "topic": "checks",
            "status": "enforced in CI",
            "path": "CONTRIBUTING.md",
            "sha256": meta["files"]["CONTRIBUTING.md"],
            "openssf": {"ids": ["test"], "no_counterpart": None},
            "ssdf": {"ids": ["PW.8.2"], "no_counterpart": None},
        },
    ]
    job = {
        **subject,
        "job": "check",
        "workflow": PATH,
        "workflow_sha256": digest(WORKFLOW),
        "url": "https://github.com/example/example/actions/runs/1/job/2",
        "conclusion": "success",
    }
    return root, {
        "repository": repo,
        "visibility": "public",
        "date": "2026-12-12",
        "receipts": [digest(b"receipt")],
        "deployable_and_sellable": False,
        "rehearsal": False,
        "targets": {"SLSA level 3": "open"},
        "lock": lock.to_dict(),
        "scan": {**subject, "lock_digest": lock.lock_digest, "claims": rows},
        "ci": {r["control"]: job.copy() for r in rows},
    }


def test_stage(
    checkout: tuple[Path, Row], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Working tree changes stay outside both the snapshot and the output."""
    root, doc = checkout
    (root / "README.md").write_bytes(b"dirty")
    source = tmp_path / "input.json"
    out = tmp_path / "stage"
    args = ["--root", str(root), "--input", str(source), "--output", str(out)]
    source.write_bytes(b'{"ci":{},"ci":{}}')
    assert main(args) == 2 and not out.exists()
    refusal = "the input or the destination is refused: "
    assert capsys.readouterr().err == f"{refusal}duplicate key\n"
    source.write_bytes(encode({key: value for key, value in doc.items() if key != "scan"}))
    assert main(args) == 2 and not out.exists()
    missing = f"{refusal}a field is missing or malformed (KeyError('scan'))\n"
    assert capsys.readouterr().err == missing
    source.write_bytes(encode(doc))
    assert main(args) == 0
    assert main(args) == 2
    staged = {p.name: p.read_bytes() for p in out.iterdir()}
    assert staged == generate(root, doc)
    command = [sys.executable, "-m", "rigor_foundry.addendum_g", *args]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    assert completed.returncode == 2
    assert completed.stderr.endswith(f"{refusal}new external directory required\n")
    again = tmp_path / "again"
    command = [sys.executable, "-W", "error", "-m", "rigor_foundry", "release-stage", *args]
    refused = subprocess.run(command, check=False, capture_output=True, text=True)
    assert refused.returncode == 2
    assert refused.stderr == completed.stderr.splitlines(keepends=True)[-1]
    command[-1] = str(again)
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    assert (completed.returncode, completed.stderr) == (0, "")
    assert {p.name: p.read_bytes() for p in again.iterdir()} == staged
    assert (root / "README.md").read_bytes() == b"dirty"

    assert staged["README.md"].startswith(b"![badge]")
    assert json.loads(staged["discoverability.json"])["topics"] == ["checks", "example"]
    statement = json.loads(staged[STATEMENT])
    assert statement["predicate"]["input_sha256"] == digest(source.read_bytes())
    for entry in statement["subject"]:
        assert entry["digest"]["sha256"] == digest(staged[entry["name"]])


def test_a_root_that_git_refuses_stages_nothing(
    checkout: tuple[Path, Row], tmp_path: Path
) -> None:
    """The trusted Git runner's refusal ends as the documented exit, not a traceback."""
    _, doc = checkout
    plain = tmp_path / "no-repository"
    plain.mkdir()
    source = tmp_path / "input.json"
    source.write_bytes(encode(doc))
    out = tmp_path / "stage"
    assert main(["--root", str(plain), "--input", str(source), "--output", str(out)]) == 2
    assert not out.exists()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("conclusion", "failure"),
        ("revision", "0" * 40),
        ("repository", "other/example"),
        ("job", "missing"),
        ("workflow_sha256", "0" * 64),
        ("url", "https://example.org"),
    ],
)
def test_ci_subject(checkout: tuple[Path, Row], field: str, value: str) -> None:
    """Check the committed workflow and receipt subject."""
    root, doc = checkout
    doc["ci"]["core/numerics"][field] = value
    with pytest.raises(ValueError):
        generate(root, doc)


def test_counterparts_print_as_their_sources_write_them(checkout: tuple[Path, Row]) -> None:
    """Every identifier is printed, and a source without one is named with its reason."""
    root, doc = checkout
    row = doc["scan"]["claims"][1]
    row["openssf"] = {"ids": ["test", "require_2FA"], "no_counterpart": None}
    row["ssdf"] = {"ids": ["PO.3.2", "PS.1.1", "PW.8.2", "RV.1.10"], "no_counterpart": None}
    practices = generate(root, doc)["PRACTICES.md"].decode()
    assert "| test, require_2FA / PO.3.2, PS.1.1, PW.8.2, RV.1.10 |" in practices
    row["openssf"] = {"ids": [], "no_counterpart": "no criterion names a limit of complexity"}
    row["ssdf"] = {"ids": [], "no_counterpart": "SP 800-218 names none: read in full (v1.1)"}
    practices = generate(root, doc)["PRACTICES.md"].decode()
    assert (
        "| no counterpart: no criterion names a limit of complexity"
        " / no counterpart: SP 800-218 names none: read in full (v1.1) |"
    ) in practices


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ("openssf", "test"),
        ("openssf", None),
        ("openssf", ["test"]),
        ("openssf", {"ids": ["test"]}),
        ("openssf", {"ids": "test", "no_counterpart": None}),
        ("openssf", {"ids": ["test"], "no_counterpart": None, "nearest": "build"}),
        ("openssf", {"ids": ["test", "test"], "no_counterpart": None}),
        ("openssf", {"ids": ["test"], "no_counterpart": "none"}),
        ("openssf", {"ids": [], "no_counterpart": None}),
        ("openssf", {"ids": [], "no_counterpart": ""}),
        ("openssf", {"ids": [], "no_counterpart": "none | certified"}),
        ("openssf", {"ids": [], "no_counterpart": 1}),
        ("openssf", {"ids": ["PW.8.2"], "no_counterpart": None}),
        ("openssf", {"ids": [1], "no_counterpart": None}),
        ("ssdf", {"ids": ["PW8.2"], "no_counterpart": None}),
        ("ssdf", {"ids": ["PW.8"], "no_counterpart": None}),
        ("ssdf", {"ids": ["PX.8.2"], "no_counterpart": None}),
        ("ssdf", {"ids": ["test"], "no_counterpart": None}),
    ],
)
def test_malformed_counterparts_are_refused(
    checkout: tuple[Path, Row], source: str, value: object
) -> None:
    """A practice names real identifiers or says why it has none, never both or neither."""
    root, doc = checkout
    doc["scan"]["claims"][1][source] = value
    with pytest.raises(ValueError, match=r"counterparts|invalid release field"):
        generate(root, doc)


@pytest.mark.parametrize(
    "field", ["active_waiver_ids", "missing_adapter_ids", "risk_acceptance_waiver_ids"]
)
def test_an_open_control_carries_only_a_planned_claim(
    checkout: tuple[Path, Row], field: str
) -> None:
    """A waiver or an absent adapter in the lock refuses every other status."""
    root, doc = checkout
    lock = doc["lock"]
    control = next(
        item for item in lock["controls"] if item["control"]["control_id"] == "core/app-security"
    )
    control[field] = ["open"]
    for sealed, name in ((control, "effective_digest"), (lock, "lock_digest")):
        del sealed[name]
        sealed[name] = canonical_digest(sealed)
    doc["scan"]["lock_digest"] = lock["lock_digest"]
    with pytest.raises(ValueError, match="a control with a waiver or without its adapter"):
        generate(root, doc)
    row = doc["scan"]["claims"][0]
    row.update(status="planned", stage="release")
    del row["path"], row["sha256"], doc["ci"]["core/app-security"]
    assert "planned release" in generate(root, doc)["COMPLIANCE.md"].decode()


def test_measured(checkout: tuple[Path, Row]) -> None:
    """Planned rows stay out of discovery and reports bind exact values."""
    root, doc = checkout
    first, second = doc["scan"]["claims"]
    first.update(status="planned", stage="pilot")
    second.update(status="measured", value="99%")
    doc["ci"] = {}
    with pytest.raises(ValueError, match="a planned claim cannot name a proof"):
        generate(root, doc)
    proof = first.pop("path")
    with pytest.raises(ValueError, match="a planned claim cannot name a proof"):
        generate(root, doc)
    del first["sha256"]
    result = generate(root, doc)
    assert "| planned pilot | — | — |" in result["COMPLIANCE.md"].decode()
    assert f"[Proof]({proof})" not in result["COMPLIANCE.md"].decode()
    assert b"Example standard" not in result["README.md"]
    assert b"99%" in result["PRACTICES.md"]
    assert json.loads(result["discoverability.json"])["topics"] == []
    second["value"] = "100%"
    with pytest.raises(ValueError):
        generate(root, doc)


def test_only_a_proven_practice_names_its_languages(checkout: tuple[Path, Row]) -> None:
    """A standard is claimed whole, and a planned practice is proven for no language."""
    root, doc = checkout
    standard, practice = doc["scan"]["claims"]
    standard["languages"] = practice["languages"] = ["python"]
    with pytest.raises(ValueError, match="only a proven practice names its languages"):
        generate(root, doc)
    del standard["languages"], practice["path"], practice["sha256"], doc["ci"]["core/numerics"]
    practice.update(status="planned", stage="pilot")
    with pytest.raises(ValueError, match="only a proven practice names its languages"):
        generate(root, doc)


@pytest.mark.parametrize(
    "name",
    [
        "ISO/IEC 29110 Entry Profile, ISO 9001 and ISO/IEC 33001 Playbook Yardsticks",
        "CEN/CLC/TR 18202:2025 Quantum Computing Standardisation",
        "TCG TPM 2.0 and OASIS PKCS#11 Hardware Key Custody",
        "Nuclear I&C IEC 61513 (Annex A)",
        "I" * 120,
    ],
)
def test_a_standard_keeps_its_official_name(checkout: tuple[Path, Row], name: str) -> None:
    """A slash, comma, colon, ampersand or number sign belongs to many official names."""
    root, doc = checkout
    doc["scan"]["claims"][0]["name"] = name
    assert f'<a id="standard-1"></a>{name} |' in generate(root, doc)["COMPLIANCE.md"].decode()


@pytest.mark.parametrize(
    "name",
    [
        "A | B",
        "[A](B)",
        "<b>A</b>",
        "`A`",
        "A &amp; B",
        "A\nB",
        "Read https://example.org",
        "/A",
        "",
        "I" * 121,
    ],
)
def test_a_name_cannot_change_the_page_around_it(checkout: tuple[Path, Row], name: str) -> None:
    """Markup, an address, a line break and an overlong name are refused."""
    root, doc = checkout
    doc["scan"]["claims"][0]["name"] = name
    with pytest.raises(ValueError, match=r"^invalid release field$"):
        generate(root, doc)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("control", "unknown"),
        ("status", "certified"),
        ("status", "green"),
        ("path", "docs/internal/note"),
        ("path", "missing"),
        ("sha256", "0" * 64),
        ("name", "Checks"),
    ],
)
def test_bad_claim(checkout: tuple[Path, Row], field: str, value: str) -> None:
    """Refuse unbound or ambiguous rows."""
    root, doc = checkout
    doc["scan"]["claims"][0][field] = value
    with pytest.raises(ValueError):
        generate(root, doc)


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("repository", "example/other", "repository mismatch"),
        ("receipts", [], "missing receipts"),
        ("deployable_and_sellable", "false", "invalid stage"),
        ("rehearsal", None, "does not say whether it is a rehearsal"),
        ("rehearsal", 0, "does not say whether it is a rehearsal"),
    ],
)
def test_metadata_failure(
    checkout: tuple[Path, Row], field: str, value: object, reason: str
) -> None:
    """Require the correct project, receipts, a typed stage and a word about rehearsal."""
    root, doc = checkout
    doc[field] = value
    with pytest.raises(ValueError, match=reason):
        generate(root, doc)


def test_scan_failure(checkout: tuple[Path, Row]) -> None:
    """Fail on stale scans and unsubstantiated non-CI assertions."""
    root, doc = checkout
    doc["ci"].pop("core/app-security")
    row = doc["scan"]["claims"][0]
    for status in ["certified", "green"]:
        row["status"] = status
        with pytest.raises(ValueError, match=r"needs a certificate|unsupported status"):
            generate(root, doc)
    doc["scan"]["revision"] = "0" * 40
    with pytest.raises(ValueError, match="another repository, commit or profile lock"):
        generate(root, doc)


def test_licence_boundary(checkout: tuple[Path, Row]) -> None:
    """Reject conflicting baselines and an enterprise profile in a public stage."""
    root, doc = checkout
    for path, problem in [("pyproject.toml", "baseline"), ("REUSE.toml", "private staging")]:
        target = root / path
        target.write_bytes(
            target.read_bytes().replace(b"AGPL-3.0-or-later", b"LicenseRef-Enterprise")
        )
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.org",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                "test: update licence",
                "--",
                path,
            ],
            cwd=root,
            check=True,
            capture_output=True,
        )
        doc["scan"]["revision"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True
        ).strip()
        with pytest.raises(ValueError, match=problem):
            generate(root, doc)


def _with_licences(root: Path, licence: str, declared: str) -> None:
    """Commit a project licence and one annotation for each declared licence."""
    (root / "pyproject.toml").write_text(
        f'[project]\nname="example"\nversion="1.0.0"\nlicense={licence}\n', encoding="utf-8"
    )
    (root / "REUSE.toml").write_text(
        "".join(
            f'[[annotations]]\npath=["{name}/**"]\nSPDX-License-Identifier="{name}"\n'
            for name in declared.split()
        ),
        encoding="utf-8",
    )
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.org"]
    command = ["git", *identity, "-c", "commit.gpgSign=false", "commit", "-am", "test: licence"]
    subprocess.run(command, cwd=root, check=True, capture_output=True)


def test_a_project_may_join_several_licences(checkout: tuple[Path, Row]) -> None:
    """The whole expression reaches the documents once REUSE declares each licence."""
    root, doc = checkout
    _with_licences(root, '"Apache-2.0 AND AGPL-3.0-or-later"', "MIT AGPL-3.0-or-later Apache-2.0")
    meta = inspect_repository(root)
    assert meta["license"] == "Apache-2.0 AND AGPL-3.0-or-later"
    assert list(meta["annotations"].values()) == ["MIT", "AGPL-3.0-or-later", "Apache-2.0"]
    doc["scan"]["revision"] = meta["revision"]
    for job in doc["ci"].values():
        job["revision"] = meta["revision"]
    compliance = generate(root, doc)["COMPLIANCE.md"].decode()
    assert "\nApache-2.0 AND AGPL-3.0-or-later\n" in compliance


@pytest.mark.parametrize(
    ("licence", "declared", "problem"),
    [
        ('"Apache-2.0 AND AGPL-3.0-or-later"', "Apache-2.0", "baseline"),
        ('"Apache-2.0 AND AGPL-3.0-or-later"', "AGPL-3.0-or-later", "baseline"),
        ('"Apache-2.0 AND LicenseRef-Closed"', "Apache-2.0 LicenseRef-Closed", "private staging"),
        ('"LicenseRef-Closed AND Apache-2.0"', "Apache-2.0 LicenseRef-Closed", "private staging"),
        ('"Apache-2.0 OR MIT"', "Apache-2.0 MIT", "invalid release field"),
        ('"(Apache-2.0 AND MIT)"', "Apache-2.0 MIT", "invalid release field"),
        ('"Apache-2.0 AND "', "Apache-2.0", "invalid release field"),
        ('{text = "Apache-2.0"}', "Apache-2.0", "invalid release field"),
    ],
)
def test_a_licence_expression_keeps_every_boundary(
    checkout: tuple[Path, Row], licence: str, declared: str, problem: str
) -> None:
    """An undeclared or closed licence is refused wherever it stands in the expression."""
    root, doc = checkout
    _with_licences(root, licence, declared)
    doc["scan"]["revision"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()
    with pytest.raises(ValueError, match=problem):
        generate(root, doc)


def test_explicit_revision_and_reuse_lists(checkout: tuple[Path, Row]) -> None:
    """A later HEAD cannot change a pinned render, even across package spelling changes."""
    root, doc = checkout
    original = doc["scan"]["revision"]
    expected = generate(root, doc)

    def commit() -> str:
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.org",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-am",
                "test: update inputs",
            ],
            cwd=root,
            check=True,
            capture_output=True,
        )
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()

    manifest = root / "pyproject.toml"
    manifest.write_text(manifest.read_text().replace('"example"', '"Example__Test"'))
    reuse = root / "REUSE.toml"
    reuse.write_text(
        '# Meta\u2028data\n[[annotations]] # project licence\npath=["**"]\n'
        'SPDX-License-Identifier=["AGPL-3.0-or-later", "LicenseRef-Custom_1"]\n'
    )
    current = commit()
    assert generate(root, doc, revision=original) == expected
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "tag.gpgSign=false",
            "tag",
            "-a",
            "release",
            "-m",
            "fixture",
        ],
        cwd=root,
        check=True,
        capture_output=True,
    )
    tag = subprocess.check_output(["git", "rev-parse", "release"], cwd=root, text=True).strip()
    with pytest.raises(ValueError, match="expected a commit ID"):
        inspect_repository(root, revision=tag)
    assert inspect_repository(root, revision=current)["annotations"] == {
        "2": "AGPL-3.0-or-later, LicenseRef-Custom_1"
    }
    with pytest.raises(ValueError, match="invalid release field"):
        inspect_repository(root, revision="HEAD")
    doc["repository"] = doc["scan"]["repository"] = "example/example-test"
    doc["scan"]["revision"] = current
    for job in doc["ci"].values():
        job.update(repository=doc["repository"], revision=current)
        job["url"] = job["url"].replace("/example/example/", "/example/example-test/")
    assert b"LicenseRef-Custom_1" in generate(root, doc, revision=current)["COMPLIANCE.md"]
    reuse.write_text('[[annotations]]\npath=["**"]\nSPDX-License-Identifier=[]\n')
    commit()
    with pytest.raises(ValueError, match="empty licence list"):
        inspect_repository(root)


def test_build_inputs_are_revision_bound(checkout: tuple[Path, Row]) -> None:
    """Only committed regular files at the requested revision belong in the predicate."""
    root, doc = checkout
    original = doc["scan"]["revision"]
    manifest = root / "pyproject.toml"
    initial = manifest.read_bytes()
    lock = root / "pylock.toml"
    locked = b'lock-version = "1.0"\n'
    lock.write_bytes(locked)
    manifest.write_bytes(initial + b"\n")
    before = generate(root, doc, revision=original)
    files = json.loads(before[STATEMENT])["predicate"]["files"]
    assert files["pyproject.toml"] == digest(initial)
    assert "pylock.toml" not in files

    subprocess.run(["git", "add", "--", lock.name, manifest.name], cwd=root, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgSign=false",
            "commit",
            "-m",
            "test: record release inputs",
        ],
        cwd=root,
        check=True,
        capture_output=True,
    )
    revision = inspect_repository(root)["revision"]
    assert generate(root, doc, revision=original) == before
    doc["scan"]["revision"] = revision
    for job in doc["ci"].values():
        job["revision"] = revision
    lock.write_bytes(b"uncommitted")
    after = generate(root, doc, revision=revision)
    files = json.loads(after[STATEMENT])["predicate"]["files"]
    assert files["pyproject.toml"] == digest(initial + b"\n")
    assert files["pylock.toml"] == digest(locked)


def test_the_generator_reads_only_its_declared_inputs(
    checkout: tuple[Path, Row], tmp_path: Path
) -> None:
    """Regenerate the same bytes from the collected inputs after the repository is gone."""
    root, doc = checkout
    expected = generate(root, doc)
    inputs = collect_addendum_inputs(root, doc)
    assert set(inputs.blobs) == declared_paths(
        doc, pylock=False, manifest=inputs.blobs["pyproject.toml"]
    )
    moved = tmp_path / "moved-away"
    shutil.move(root, moved)
    shutil.rmtree(moved)
    assert generate_inputs(inputs) == expected


def test_an_undeclared_input_is_refused(checkout: tuple[Path, Row]) -> None:
    """Refuse inputs that hold a file the document does not declare."""
    root, doc = checkout
    inputs = collect_addendum_inputs(root, doc)
    extra = AddendumInputs(inputs.revision, inputs.document, {**inputs.blobs, "extra.md": b"x"})
    with pytest.raises(ValueError, match="does not declare"):
        generate_inputs(extra)


def test_the_declaration_leaves_malformed_entries_to_the_generator() -> None:
    """Name the fixed files, the proofs and the CI workflows, and skip what is malformed."""
    fixed = {
        "CONTRIBUTING.md",
        "LICENSE",
        "README.md",
        "REUSE.toml",
        "SECURITY.md",
        "pyproject.toml",
    }
    document = {
        "scan": {
            "claims": [
                "not a row",
                {"path": 5, "status": "measured", "control": "a"},
                {"path": "proof.json", "status": "enforced in CI", "control": "b"},
                {"path": "other.json", "status": "enforced in CI", "control": "c"},
                {"path": "third.json", "status": "conformance-tested", "control": "d"},
            ]
        },
        "ci": {
            "b": {"workflow": ".github/workflows/ci.yml"},
            "c": "not a job",
            "d": {"workflow": 7},
        },
    }
    assert declared_paths(document, pylock=True, manifest=b"[project]\n") == fixed | {
        "pylock.toml",
        "proof.json",
        "other.json",
        "third.json",
        ".github/workflows/ci.yml",
    }
    lists = declared_paths({"scan": [], "ci": []}, pylock=False, manifest=b"[project]\n")
    assert lists == fixed


def test_a_pylock_that_is_not_a_regular_file_is_refused(checkout: tuple[Path, Row]) -> None:
    """Refuse a commit whose pylock.toml is present but not a committed regular file."""
    root, doc = checkout
    (root / "pylock.toml").symlink_to("README.md")
    subprocess.run(["git", "-C", str(root), "add", "pylock.toml"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-q",
            "-m",
            "test: link pylock",
        ],
        check=True,
    )
    with pytest.raises(ValueError, match="not a committed regular file"):
        collect_addendum_inputs(root, doc)
