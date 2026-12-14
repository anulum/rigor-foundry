# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — release evidence tests
"""Exercise release staging against real Git objects."""

import json
import subprocess
from pathlib import Path

import pytest
from test_oscal_export import _lock as two_control_lock

from rigor_foundry.addendum_g import Row, generate, inspect_repository, main
from rigor_foundry.conformance import STATEMENT, digest, encode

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
            "openssf": "tests",
            "ssdf": "PW8.1",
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
        "lock": lock.to_dict(),
        "scan": {**subject, "lock_digest": lock.lock_digest, "claims": rows},
        "ci": {r["control"]: job.copy() for r in rows},
    }


def test_stage(checkout: tuple[Path, Row], tmp_path: Path) -> None:
    """Working tree changes stay outside both the snapshot and the output."""
    root, doc = checkout
    (root / "README.md").write_bytes(b"dirty")
    source = tmp_path / "input.json"
    out = tmp_path / "stage"
    args = ["--root", str(root), "--input", str(source), "--output", str(out)]
    source.write_bytes(b'{"ci":{},"ci":{}}')
    assert main(args) == 2 and not out.exists()
    source.write_bytes(encode(doc))
    assert main(args) == 0
    assert main(args) == 2
    staged = {p.name: p.read_bytes() for p in out.iterdir()}
    assert staged == generate(root, doc)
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


def test_measured(checkout: tuple[Path, Row]) -> None:
    """Planned rows stay out of discovery and reports bind exact values."""
    root, doc = checkout
    first, second = doc["scan"]["claims"]
    first.update(status="planned", stage="pilot")
    second.update(status="measured", value="99%")
    doc["ci"] = {}
    result = generate(root, doc)
    assert b"Example standard" not in result["README.md"]
    assert b"99%" in result["PRACTICES.md"]
    assert json.loads(result["discoverability.json"])["topics"] == []
    second["value"] = "100%"
    with pytest.raises(ValueError):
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
    ("field", "value"),
    [("repository", "example/other"), ("receipts", []), ("deployable_and_sellable", "false")],
)
def test_metadata_failure(checkout: tuple[Path, Row], field: str, value: object) -> None:
    """Require the correct project, receipts and a typed stage."""
    root, doc = checkout
    doc[field] = value
    with pytest.raises(ValueError):
        generate(root, doc)


def test_scan_failure(checkout: tuple[Path, Row]) -> None:
    """Fail on stale scans and unsubstantiated non-CI assertions."""
    root, doc = checkout
    doc["ci"].pop("core/app-security")
    row = doc["scan"]["claims"][0]
    for status in ["certified", "green"]:
        row["status"] = status
        with pytest.raises(ValueError, match=r"certificate|unsupported status"):
            generate(root, doc)
    doc["scan"]["revision"] = "0" * 40
    with pytest.raises(ValueError, match="stale scan"):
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
        '# Metadata\n[[annotations]] # project licence\npath=["**"]\n'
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
