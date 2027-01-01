# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Actual pytest partition semantics
"""Exercise real final collection, preserved fixtures and refusal of selectors."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from test_run_test_shard import (
    FIXTURE_MODULES,
    execute_shard,
    place_plan,
    shard_environment,
    shard_repository,
)

from tools._repository import ROOT
from tools.test_shard_evidence import (
    UNPLANNED,
    read_record,
    validate_junit,
    validate_observations,
)
from tools.test_shard_schedule import module_of, plan_digest, read_document, validate_plan


@pytest.mark.parametrize("hook", ["finish", "late-registered-wrapper"])
def test_actual_final_collection_has_disjoint_complete_parameterized_shards(
    tmp_path: Path,
    hook: str,
) -> None:
    """All partitions observe late collection ordering and execute original items.

    Parameters
    ----------
    tmp_path : Path
        Actual independent fixture root.
    hook : str
        Final collection hook used to reorder the actual item inventory.
    """
    root = shard_repository(tmp_path)
    record_final = '        Path("final-items.json").write_text(json.dumps([item.nodeid for item in session.items]))\n'
    if hook == "finish":
        collection_hook = (
            "def pytest_collection_finish(session):\n"
            "        session.items.reverse()\n" + record_final
        )
    else:
        collection_hook = (
            "class LateWrapper:\n"
            "    @pytest.hookimpl(wrapper=True, tryfirst=True)\n"
            "    def pytest_collection(self, session):\n"
            "        result = yield\n"
            "        session.items.reverse()\n" + record_final + "        return result\n"
            "@pytest.hookimpl(trylast=True)\n"
            "def pytest_configure(config):\n"
            '    config.pluginmanager.register(LateWrapper(), "late-registered-wrapper")\n'
        )
    (root / "conftest.py").write_text(
        "import json, pytest\nfrom pathlib import Path\n" + collection_hook
    )
    control = subprocess.run(
        [sys.executable, "-m", "pytest", "tests", "--collect-only", "-q", "-p", "no:randomly"],
        cwd=root,
        env=shard_environment(root),
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert control.returncode == 0, control.stdout + control.stderr
    complete: list[str] = json.loads((root / "final-items.json").read_text())
    plan = validate_plan(read_document(place_plan(root, 4)), count=4)
    seen: list[str] = []
    for index in range(4):
        result = execute_shard(root, index)
        assert result.returncode == 0, result.stdout + result.stderr
        directory = root / f".rigor-test-shard/shard-{index}"
        record = json.loads((directory / "observations.json").read_text())
        assert record["collected"] == complete
        # Each shard runs its planned module's items, in final collection order.
        assert record["selected"] == [
            item for item in complete if plan.modules[module_of(item)] == index
        ]
        assert len({module_of(item) for item in record["selected"]}) == 1
        seen.extend(record["selected"])
        directory.rename(root / f"retained-{index}")
    assert sorted(seen) == sorted(complete) and len(complete) == 7
    dispatch = [item for item in complete if "::TestDispatch::test_dispatch[" in item]
    assert dispatch[0].endswith("[version1]")
    assert dispatch[-1].endswith("[version0]")


@pytest.mark.parametrize(
    "selector",
    [
        "--collect-only",
        "-x",
        "-k nonexistent",
        "-m nonexistent",
        "--lf",
        "--ff",
        "--nf",
        "--sw",
        "--deselect=tests/test_dispatch.py::missing",
        "--ignore=other",
        "--ignore-glob=other*",
        "--pyargs",
        "--keep-duplicates",
    ],
)
def test_real_selection_and_early_exit_options_cannot_produce_a_receipt(
    tmp_path: Path, selector: str
) -> None:
    """Actual pytest configuration filters are rejected before partition admission.

    Parameters
    ----------
    tmp_path : Path
        Actual fixture root.
    selector : str
        Forbidden complete-collection configuration option.
    """
    root = shard_repository(tmp_path)
    config = root / "pyproject.toml"
    config.write_text(
        config.read_text().replace("--strict-markers", "--strict-markers " + selector)
    )
    result = execute_shard(root)
    assert result.returncode != 0
    assert "complete test shard invocation required" in result.stderr
    assert not (root / ".rigor-test-shard/shard-0/receipt.json").exists()


@pytest.mark.parametrize(
    "case", ["duplicate", "empty", "unplanned", "missing-arguments", "selected-file"]
)
def test_actual_collection_refuses_duplicates_empty_partitions_and_partial_commands(
    tmp_path: Path, case: str
) -> None:
    """No duplicate, absent or manually selected inventory qualifies as complete.

    Parameters
    ----------
    tmp_path : Path
        Actual fixture root.
    case : str
        Actual collection or command defect.
    """
    root = shard_repository(tmp_path)
    if case == "duplicate":
        (root / "conftest.py").write_text(
            "def pytest_collection_finish(session):\n    session.items.append(session.items[0])\n"
        )
        result = execute_shard(root)
        assert "duplicate collected test identity" in result.stdout + result.stderr
    elif case == "empty":
        # The plan gives shard 3 a module that now collects nothing.
        place_plan(root, 4)
        (root / "tests/test_shard_two.py").write_text("VALUE = 1\n")
        result = execute_shard(root, 3, 4, place=False)
        assert "empty test shard" in result.stdout + result.stderr
    elif case == "unplanned":
        # A module added after planning is collected but named by no plan. Pytest
        # runs directly here, so the refusal is measured in its own process.
        plan = place_plan(root, 4)
        (root / "tests/test_shard_four.py").write_text("def test_late():\n    pass\n")
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "tests",
                "-p",
                "tools.pytest_test_shards",
                "--test-shard-index=0",
                "--test-shard-count=4",
                f"--test-shard-plan={plan}",
                "--test-shard-observations=observations.json",
            ],
            cwd=root,
            env=shard_environment(root),
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert "tests/test_shard_four.py" in result.stdout + result.stderr
        assert "not in the shard plan" in result.stdout + result.stderr
    else:
        args = [sys.executable, "-m", "pytest", "-p", "tools.pytest_test_shards"]
        if case == "selected-file":
            args.extend(
                [
                    "tests/test_dispatch.py",
                    "--test-shard-index=0",
                    "--test-shard-count=4",
                    "--test-shard-observations=observations.json",
                ]
            )
        result = subprocess.run(
            args,
            cwd=root,
            env=shard_environment(root),
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert "complete test shard invocation required" in result.stderr
    assert result.returncode != 0
    assert not (root / ".rigor-test-shard/shard-0/receipt.json").exists()


def test_existing_skip_xfail_and_nested_unsharded_pytest_semantics(tmp_path: Path) -> None:
    """Real existing outcomes complete normally and children receive no shard flags.

    Parameters
    ----------
    tmp_path : Path
        Actual fixture root.
    """
    root = shard_repository(tmp_path)
    (root / "tests/test_dispatch.py").write_text(
        (root / "tests/test_dispatch.py").read_text()
        + '\n@pytest.mark.skip(reason="fixture platform case")\ndef test_skipped():\n    pass\n'
        + '@pytest.mark.xfail(reason="fixture expected failure", strict=True)\ndef test_expected():\n    assert False\n'
        + "def test_nested(tmp_path):\n"
        + '    p = tmp_path / "test_child.py"\n'
        + '    p.write_text("def test_first():\\n    pass\\ndef test_second():\\n    pass\\n")\n'
        + '    child = subprocess.run([sys.executable, "-m", "pytest", str(p), "-q", "--noconftest"], capture_output=True, text=True)\n'
        + "    assert child.returncode == 0, child.stdout + child.stderr\n"
        + '    assert "2 passed" in child.stdout\n'
    )
    result = execute_shard(root, count=1)
    assert result.returncode == 0, result.stdout + result.stderr
    record = json.loads((root / ".rigor-test-shard/shard-0/observations.json").read_text())
    assert len(record["selected"]) == 10
    outcomes = [
        phases
        for phases in record["phases"].values()
        if ["setup", "skipped"] in phases or ["call", "skipped"] in phases
    ]
    assert len(outcomes) == 2


@pytest.mark.parametrize("case", ["complete", "reserved", "duplicate", "empty"])
def test_public_pytest_entrypoint_observes_real_collection_and_terminal_phases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """Exercise the plugin through pytest's public API under outer quality coverage.

    Parameters
    ----------
    tmp_path : Path
        Actual independent pytest repository.
    monkeypatch : pytest.MonkeyPatch
        Set only the real current directory for this nested pytest invocation.
    case : str
        Complete actual execution, complete execution beside reserved primary
        owner modules that fail on import, duplicate collection or an empty
        partition.
    """
    root = shard_repository(tmp_path)
    (root / "tests/test_dispatch.py").write_text(
        "import pytest\nclass TestCases:\n"
        '    @pytest.mark.parametrize("value", [0, 1])\n'
        "    def test_parameter(self, value):\n        assert value in {0, 1}\n"
        '@pytest.mark.skip(reason="existing fixture platform case")\ndef test_platform():\n    pass\n'
        '@pytest.mark.xfail(reason="existing expected outcome", strict=True)\ndef test_expected():\n    assert False\n'
    )
    if case == "reserved":
        from tools.native_test_profiles import PRIMARY_TEST_NAMES

        for name in PRIMARY_TEST_NAMES:
            (root / "tests" / name).write_text(
                'raise AssertionError("reserved primary owner was imported")\n'
            )
    if case == "duplicate":
        (root / "conftest.py").write_text(
            "def pytest_collection_finish(session):\n    session.items.append(session.items[0])\n"
        )
    index, count = (3, 4) if case == "empty" else (0, 1)
    if case != "empty":
        # This process already imported the real package, so the run keeps to
        # the rewritten module alone.
        for name in FIXTURE_MODULES:
            (root / "tests" / name).unlink()
    plan_path = place_plan(root, count)
    if case == "empty":
        # The plan gives shard 3 a module that now collects nothing.
        (root / "tests/test_shard_two.py").write_text("VALUE = 1\n")
    monkeypatch.chdir(root)
    result = pytest.main(
        [
            "tests",
            "-q",
            "--import-mode=importlib",
            "-p",
            "tools.pytest_test_shards",
            f"--test-shard-index={index}",
            f"--test-shard-count={count}",
            f"--test-shard-plan={plan_path}",
            "--test-shard-observations=observations.json",
        ]
    )
    if case in {"complete", "reserved"}:
        assert result == 0
        plan = validate_plan(read_document(plan_path), count=1)
        observed = read_record(root / "observations.json")
        assert len(validate_observations(observed, 0, 1, plan, plan_digest(plan_path))) == 4
    else:
        assert result != 0


def test_real_job_argument_subtests_preserve_parent_phases_and_junit_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Observe the unchanged real job API tests with their actual unittest subtests.

    Parameters
    ----------
    tmp_path : Path
        Owned fixture with the complete current production package and original
        whole public job-observation test file.
    monkeypatch : pytest.MonkeyPatch
        Set the current directory for the actual nested public pytest invocation.
    """
    root = tmp_path / "native-job-observations"
    shutil.copytree(ROOT / "src", root / "src", ignore=shutil.ignore_patterns("__pycache__"))
    (root / "tests").mkdir()
    name = "tests/test_windows_job_observation.py"
    shutil.copy2(ROOT / name, root / name)
    shutil.copy2(ROOT / "pyproject.toml", root / "pyproject.toml")
    assert (root / name).read_bytes() == (ROOT / name).read_bytes()
    monkeypatch.chdir(root)
    # Another test file may have imported the plugin in this process. Its own assertions
    # then stay as they are, and nothing here reads them.
    imported = (
        "ignore:Module already imported so cannot be rewritten:pytest.PytestAssertRewriteWarning"
    )
    result = pytest.main(
        [
            name,
            "-q",
            "-W",
            imported,
            "--import-mode=importlib",
            "-p",
            "tools.pytest_native_tests",
            "--test-shard-index=0",
            "--test-shard-count=1",
            "--test-shard-observations=observations.json",
            "--junitxml=junit.xml",
        ]
    )
    assert result == 0
    observed = read_record(root / "observations.json")
    assert (observed["schema_version"], observed["plan"]) == (4, UNPLANNED)
    selected = validate_observations(observed, 0, 1, None, UNPLANNED)
    assert len(selected) == 6
    assert sum(len(events) for events in observed["subtests"].values()) == 8
    assert all(
        events == [["call", "passed"]] * len(events) for events in observed["subtests"].values()
    )
    assert all(len(events) <= 3 for events in observed["phases"].values())
    validate_junit((root / "junit.xml").read_bytes(), len(selected), 8)
    assert (root / name).read_bytes() == (ROOT / name).read_bytes()


def test_ordinary_collection_never_imports_reserved_owner_aliases(tmp_path: Path) -> None:
    """Keep separately required names out before actual pytest module imports.

    Parameters
    ----------
    tmp_path : Path
        Owned real shard repository. Aliases contain an ordinary maintained test,
        never a reserved control body or a primary execution fixture.
    """
    from tools.native_test_profiles import PRIMARY_TEST_NAMES

    root = shard_repository(tmp_path)
    for name in PRIMARY_TEST_NAMES:
        shutil.copyfile(ROOT / "tests/test_windows_job_observation.py", root / "tests" / name)
    result = execute_shard(root, 0, 1)
    assert result.returncode == 0, result.stdout + result.stderr
    observed = read_record(root / ".rigor-test-shard/shard-0/observations.json")
    assert len(observed["collected"]) == 7
    assert not {module_of(node) for node in observed["collected"]} & {
        f"tests/{name}" for name in PRIMARY_TEST_NAMES
    }
    assert sum(node.startswith("tests/test_dispatch.py::") for node in observed["collected"]) == 4
