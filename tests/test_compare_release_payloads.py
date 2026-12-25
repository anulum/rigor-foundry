# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the independent rebuild and its comparison
"""Build the real package twice in different surroundings and compare the bytes."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from distribution_support import copy_build_inputs
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.ci_release_workflows import BUILD_RELEASE_WORKFLOW
from tools.ci_workflows import read_workflow

PREPARE = "python -m tools.check_distribution_metadata --prepare"


def _build(folder: Path, umask: int, zone: str) -> Path:
    """Build both packages as the release workflow does and return their folder."""
    source = copy_build_inputs(folder / "source")
    output = folder / "packages"
    output.mkdir()
    for command in (
        ["build", "--no-isolation", "--outdir", str(output), str(source)],
        ["tools.check_distribution_metadata", "--prepare"],
    ):
        wheels = map(str, output.glob("*.whl")) if command[-1] == "--prepare" else ()
        subprocess.run(
            [sys.executable, "-m", *command, *wheels],
            cwd=ROOT,
            env={**os.environ, "TZ": zone, "PYTHONPATH": f"{ROOT / 'src'}{os.pathsep}{ROOT}"},
            umask=umask,
            capture_output=True,
            check=True,
            timeout=HANG_GUARD_SECONDS,
        )
    return output


@pytest.fixture(scope="module")
def builds(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """Return two builds that share neither the folder, the umask nor the time zone."""
    base = tmp_path_factory.mktemp("builds")
    return (
        _build(base / "one", 0o022, "UTC"),
        _build(base / "another-and-longer-name", 0o077, "Asia/Tokyo"),
    )


def _compare(one: Path, other: Path, report: Path) -> subprocess.CompletedProcess[str]:
    """Run the script of the release workflow on two folders."""
    return subprocess.run(
        ["/bin/bash", "tools/compare_release_payloads.sh", str(one), str(other), str(report)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )


def test_two_independent_builds_give_the_same_bytes(
    builds: tuple[Path, Path], tmp_path: Path
) -> None:
    """The record names both packages with one digest each, and no difference."""
    report = tmp_path / "report"
    completed = _compare(*builds, report)
    assert (completed.returncode, completed.stdout, completed.stderr) == (0, "", "")
    recorded = (report / "canonical.sha256").read_text(encoding="utf-8")
    names = [line.split("  ")[1] for line in recorded.splitlines()]
    assert sorted(names) == sorted(path.name for path in builds[0].iterdir())
    assert len(names) == 2
    assert recorded == (report / "rebuilt.sha256").read_text(encoding="utf-8")
    assert (report / "comparison.txt").read_bytes() == b""


@pytest.mark.parametrize("suffix", [".whl", ".tar.gz"])
def test_one_changed_byte_in_either_package_fails(
    builds: tuple[Path, Path], tmp_path: Path, suffix: str
) -> None:
    """The difference is printed and kept with the name of the changed package."""
    changed = shutil.copytree(builds[1], tmp_path / "changed")
    (package,) = changed.glob(f"*{suffix}")
    package.write_bytes(package.read_bytes() + b"\0")
    completed = _compare(builds[0], changed, tmp_path / "report")
    assert completed.returncode == 1
    assert package.name in completed.stdout
    kept = (tmp_path / "report/comparison.txt").read_text(encoding="utf-8")
    assert kept == completed.stdout


@pytest.mark.parametrize(
    ("fault", "message"),
    [
        ("no wheel", "contains 0 wheel(s) and 1 source archive(s); expected one of each"),
        ("no archive", "contains 1 wheel(s) and 0 source archive(s); expected one of each"),
        ("two wheels", "contains 2 wheel(s) and 1 source archive(s); expected one of each"),
        ("two archives", "contains 1 wheel(s) and 2 source archive(s); expected one of each"),
        ("linked wheel", "contains a package that is not a regular file"),
        ("linked archive", "contains a package that is not a regular file"),
        ("folder as wheel", "contains a package that is not a regular file"),
        ("folder as archive", "contains a package that is not a regular file"),
    ],
)
def test_a_folder_that_is_not_one_release_is_refused(
    tmp_path: Path, fault: str, message: str
) -> None:
    """Refuse on either side, before anything is compared."""
    good, bad = tmp_path / "good", tmp_path / "bad"
    for folder in (good, bad):
        folder.mkdir()
        (folder / "a-1-py3-none-any.whl").write_bytes(b"wheel")
        (folder / "a-1.tar.gz").write_bytes(b"source")
    package = bad / ("a-1-py3-none-any.whl" if "wheel" in fault else "a-1.tar.gz")
    if fault.startswith("two"):
        shutil.copyfile(package, package.with_name(f"b{package.name}"))
    else:
        package.unlink()
    if fault.startswith("linked"):
        package.symlink_to(good / package.name)
    if fault.startswith("folder"):
        package.mkdir()
    for number, pair in enumerate([(good, bad), (bad, good)]):
        completed = _compare(*pair, tmp_path / f"report-{number}")
        assert completed.returncode == 2
        assert message in completed.stderr


def test_an_older_record_is_never_written_over(tmp_path: Path) -> None:
    """A folder that exists may hold the record of another comparison."""
    (tmp_path / "report").mkdir()
    assert _compare(tmp_path, tmp_path, tmp_path / "report").returncode == 1


def test_nothing_is_signed_before_the_comparison() -> None:
    """The rebuild runs elsewhere with another Python and the recipe of the first build."""
    jobs = read_workflow(ROOT / BUILD_RELEASE_WORKFLOW)["jobs"]
    assert jobs["sign"]["needs"] == ["build", "compare"]
    assert jobs["compare"]["needs"] == ["build", "reproduce"]
    assert "needs" not in jobs["reproduce"]
    build, again = jobs["build"]["steps"], jobs["reproduce"]["steps"]
    assert build[2]["with"]["python-version"] != again[2]["with"]["python-version"]
    for text in ("requirements/bootstrap.txt", "python -m build --no-isolation", PREPARE):
        assert text in build[3]["run"]
        assert text in again[3]["run"]
    steps = {step.get("name"): step for step in jobs["compare"]["steps"]}
    assert steps["Compare the two independent builds"]["run"] == (
        "bash tools/compare_release_payloads.sh release-files rebuilt-files release-reproduction"
    )
