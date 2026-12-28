# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — shell and container definition lint tests
"""Run the pinned linters over real repositories, clean and defective."""

from __future__ import annotations

import os
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_shell_and_containers import (
    ActionStep,
    action_steps,
    container_definitions,
    lint,
    main,
    shell_scripts,
    workflow_files,
)
from tools.lint_executables import ACTIONLINT, HADOLINT, SHELLCHECK, default_path

_WORKFLOW = {
    ".github/workflows/ci.yml": (
        "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n"
        "      - run: ls\n"
    ),
}
_CLEAN = {
    **_WORKFLOW,
    "tool.sh": "#!/bin/sh\nprintf '%s\\n' \"$1\"\n",
    "Dockerfile": "FROM scratch\nUSER 1\n",
}


def _repository(root: Path, files: dict[str, str]) -> Path:
    """Create a real Git repository with the given untracked, visible files.

    Parameters
    ----------
    root : Path
        The new repository's directory.
    files : dict[str, str]
        Relative paths with their text.

    Returns
    -------
    Path
        The repository.
    """
    root.mkdir()
    subprocess.run(["git", "init", "--quiet", str(root)], check=True, timeout=HANG_GUARD_SECONDS)
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def _lint(root: Path) -> tuple[str, ...]:
    """Return the reports of the installed pinned linters.

    Parameters
    ----------
    root : Path
        The repository.

    Returns
    -------
    tuple[str, ...]
        The reports.
    """
    return lint(default_path(ACTIONLINT), default_path(SHELLCHECK), default_path(HADOLINT), root)


def test_this_repository_passes_with_every_surface_read(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The command accepts the repository, and the inventories hold its known files.

    Parameters
    ----------
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    assert main([]) == 0, capsys.readouterr().err
    assert capsys.readouterr().out == (
        "Actionlint 1.7.12, ShellCheck 0.12.0 and Hadolint 2.18.0 report nothing\n"
    )
    assert {".github/workflows/ci.yml", ".github/workflows/ci-quality.yml"} <= set(
        workflow_files()
    )
    assert "tools/run_semgrep.sh" in shell_scripts()
    assert container_definitions() == (
        ".clusterfuzzlite/Dockerfile",
        ".devcontainer/Dockerfile",
        "Dockerfile",
    )
    labels = [step.label for step in action_steps()]
    assert "action.yml step 2" in labels
    assert ".github/actions/setup-native-python/action.yml step 1" in labels


def test_scripts_and_definitions_are_found_by_name_and_interpreter(tmp_path: Path) -> None:
    """Suffixes, interpreter lines and every container file name are recognised.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    root = _repository(
        tmp_path / "repository",
        {
            "a.sh": "true\n",
            "b.bash": "true\n",
            "hook": "#!/usr/bin/env bash\ntrue\n",
            "plain-sh": "#!/bin/sh\n",
            "options": "#!/usr/bin/env -S dash -e\n",
            "python": "#!/usr/bin/env python3\n",
            "fish": "#!/usr/bin/fish\n",
            "shellac": "#!/usr/bin/shellac\n",
            "notes.md": "Run `#!/bin/sh` scripts.\n",
            "Dockerfile": "",
            "images/Containerfile": "",
            "Dockerfile.dev": "",
            "web.dockerfile": "",
            "Dockerfiles.md": "",
        },
    )
    (root / "binary").write_bytes(b"#!/bin/sh\0")
    (root / "loop").symlink_to("absent")
    assert shell_scripts(root) == ("a.sh", "b.bash", "hook", "options", "plain-sh")
    assert container_definitions(root) == (
        "Dockerfile",
        "Dockerfile.dev",
        "images/Containerfile",
        "web.dockerfile",
    )


def test_action_steps_keep_their_shell_and_blank_their_expressions(tmp_path: Path) -> None:
    """Every step but PowerShell and Python is listed, with its expressions blanked.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    root = _repository(
        tmp_path / "repository",
        {
            "one/action.yml": (
                "runs:\n  using: composite\n  steps:\n"
                "    - uses: actions/checkout@v1\n"
                "    - {shell: bash, run: 'echo ${{ inputs.a }}'}\n"
                "    - {shell: pwsh, run: 'Write-Output 1'}\n"
                "    - {shell: sh, run: 'true'}\n"
                "    - {shell: 'python -I {0}', run: 'print(1)'}\n"
                "    - {shell: '/bin/dash -e {0}', run: 'false'}\n"
                "    - {shell: 'env /bin/ksh {0}', run: 'pwd'}\n"
                "    - {run: 'id'}\n"
            ),
            "two/action.yaml": "runs:\n  using: composite\n  steps:\n    - {shell: bash, run: ls}\n",
            "three/action.yml": "runs:\n  using: node24\n  main: index.js\n",
        },
    )
    assert action_steps(root) == (
        ActionStep("one/action.yml step 2", "bash", "echo " + "_" * len("${{ inputs.a }}")),
        ActionStep("one/action.yml step 4", "sh", "true"),
        ActionStep("one/action.yml step 6", "dash", "false"),
        ActionStep("one/action.yml step 7", "env", "pwd"),
        ActionStep("one/action.yml step 8", "", "id"),
        ActionStep("two/action.yaml step 1", "bash", "ls"),
    )


def test_a_defect_on_each_surface_is_reported(tmp_path: Path) -> None:
    """An unquoted variable, a bash form in a sh step, a wrong key and a floating tag are named.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    assert _lint(_repository(tmp_path / "clean", _CLEAN)) == ()
    root = _repository(
        tmp_path / "defective",
        {
            "tool.sh": "#!/bin/sh\nrm $1\n",
            "Dockerfile": "FROM debian:latest\nUSER 1\n",
            "action.yml": (
                "runs:\n  using: composite\n  steps:\n    - {shell: sh, run: '[[ -n $HOME ]]'}\n"
            ),
            ".github/workflows/ci.yml": (
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n"
                "      - run: rm $1\n        shel: bash\n"
            ),
            ".github/workflows/later.yaml": "name: Later\non: push\njobs: {}\n",
            ".github/workflows/nested/other.yml": "not a workflow\n",
            "docs/.github/workflows/sample.yml": "not a workflow\n",
            ".github/workflows/private.yml": "a file that Git ignores\n",
            ".gitignore": "private.yml\n",
        },
    )
    assert workflow_files(root) == (".github/workflows/ci.yml", ".github/workflows/later.yaml")
    script, step, workflow, container = _lint(root)
    assert "tool.sh:2:4: note: Double quote" in script and "SC2086" in script
    assert step.startswith("action.yml step 1\n") and "SC3010" in step
    assert "Dockerfile:1 DL3007" in container
    assert ".github/workflows/ci.yml:7:9: shellcheck reported issue" in workflow
    assert "SC2086" in workflow
    assert '.github/workflows/ci.yml:8:9: unexpected key "shel"' in workflow
    assert ".github/workflows/later.yaml:3:" in workflow and "private.yml" not in workflow


def test_a_step_is_read_whatever_form_its_shell_takes(tmp_path: Path) -> None:
    """A shell template is linted, and a shell this check does not know is a finding.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    steps = "".join(
        f"    - {{shell: '{shell}', run: 'rm $1'}}\n"
        for shell in ("bash -e {0}", "/bin/sh {0}", "dash {0}", "ksh", "fish {0}", "pwsh")
    )
    root = _repository(
        tmp_path / "repository",
        {**_CLEAN, "action.yml": f"runs:\n  using: composite\n  steps:\n{steps}"},
    )
    *read, unknown = _lint(root)
    assert [report.split("\n")[0] for report in read] == [
        f"action.yml step {number}" for number in range(1, 5)
    ]
    assert all("SC2086" in report for report in read)
    assert unknown == "action.yml step 5: this check cannot read the shell 'fish'"


def test_an_inline_shellcheck_directive_is_a_finding_wherever_it_stands(tmp_path: Path) -> None:
    """A directive hides a real defect from ShellCheck, so the directive is reported.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    hidden = "# shellcheck disable=SC2086\nrm $1\n"
    root = _repository(
        tmp_path / "repository",
        {
            "Dockerfile": _CLEAN["Dockerfile"],
            "action.yml": (
                "runs:\n  using: composite\n  steps:\n    - shell: bash\n"
                '      run: "\\x23shellcheck\\tdisable=SC2086\\nrm $1"\n'
            ),
            ".github/workflows/ci.yml": (
                "on: push\njobs:\n  call:\n    uses: ./.github/workflows/other.yaml\n"
                "  test:\n    runs-on: ubuntu-24.04\n    steps:\n"
                "      - uses: ./local\n"
                "      - run: |\n          set -e\n          # shellcheck disable=SC2086\n"
                "          rm $1\n"
            ),
            ".github/workflows/other.yaml": (
                "on: workflow_call\njobs:\n  called:\n    runs-on: ubuntu-24.04\n    steps:\n"
                "      - run: |\n          # shellcheck source=/dev/null\n          . ./values\n"
            ),
            "local/action.yml": (
                "name: Local\ndescription: Local\nruns:\n  using: composite\n  steps: []\n"
            ),
            "docs/ci.yml": "Write `# shellcheck disable=SC2086` never.\n",
            "prose.sh": "#!/bin/sh\n# Read by shellcheck in CI; ShellCheck is pinned.\n",
        },
    )
    (root / "tool.sh").write_bytes(b"#!/bin/sh\n# \xe9\n" + hidden.encode())
    assert _lint(root) == tuple(
        f"{place}: a ShellCheck directive could lower the check; change the code instead"
        for place in (
            "tool.sh:3",
            "action.yml step 1:1",
            ".github/workflows/ci.yml job test step 2:2",
            ".github/workflows/other.yaml job called step 1:1",
        )
    )


def test_configuration_files_and_pragmas_cannot_lower_the_check(tmp_path: Path) -> None:
    """Neither a repository's own linter settings nor option variables are read.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    root = _repository(
        tmp_path / "repository",
        {
            ".github/workflows/ci.yml": _WORKFLOW[".github/workflows/ci.yml"].replace(
                "ls\n", "rm $1\n"
            ),
            ".github/actionlint.yaml": (
                "paths:\n  .github/workflows/ci.yml:\n    ignore: ['shellcheck reported.+']\n"
            ),
            "tool.sh": "#!/bin/sh\nrm $1\n",
            ".shellcheckrc": "disable=all\n",
            "Dockerfile": "# hadolint ignore=DL3007\nFROM debian:latest\nUSER 1\n",
            ".hadolint.yaml": "ignored: [DL3007]\n",
        },
    )
    script, workflow, container = _lint(root)
    assert "SC2086" in script and "SC2086" in workflow
    assert "DL3007" in container
    lowered = {"SHELLCHECK_OPTS": "--exclude=SC2086", "HADOLINT_IGNORE": "DL3007"}
    completed = subprocess.run(  # nosec B603
        [sys.executable, "-m", "tools.check_shell_and_containers", "--root", str(root)],
        cwd=ROOT,
        env=os.environ | lowered,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 1
    assert completed.stderr.count("SC2086") >= 2 and "DL3007" in completed.stderr


def test_file_names_that_begin_with_a_dash_are_files_not_options(tmp_path: Path) -> None:
    """A script or definition named like an option is still linted.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    root = _repository(
        tmp_path / "repository",
        {
            **_WORKFLOW,
            "-e.sh": "#!/bin/sh\nrm $1\n",
            "-t.dockerfile": "FROM debian:latest\nUSER 1\n",
        },
    )
    script, container = _lint(root)
    assert "-e.sh:2" in script and "SC2086" in script
    assert "-t.dockerfile:1 DL3007" in container


@pytest.mark.parametrize("absent", ["tool.sh", "Dockerfile", ".github/workflows/ci.yml"])
def test_a_repository_without_one_surface_is_not_passed_unread(
    tmp_path: Path, absent: str
) -> None:
    """An empty inventory is a finding, so the check cannot pass over nothing.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    absent : str
        The file the repository lacks.
    """
    files = {name: text for name, text in _CLEAN.items() if name != absent}
    assert _lint(_repository(tmp_path / "repository", files)) == (
        "no workflow, no shell script or no container definition was found to lint",
    )


def test_a_linter_that_fails_silently_is_reported_by_its_code(tmp_path: Path) -> None:
    """A real command that exits 1 without output still fails the check.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    root = _repository(tmp_path / "repository", _CLEAN)
    failing = Path("/usr/bin/false")
    reports = lint(default_path(ACTIONLINT), failing, default_path(HADOLINT), root)
    assert reports[0] == "false exited with code 1"
    assert "/usr/bin/false" in reports[1]
    reports = lint(failing, default_path(SHELLCHECK), default_path(HADOLINT), root)
    assert reports == ("false exited with code 1",)


def test_the_command_reports_findings_and_refuses_other_executables(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Findings, an unpinned executable, an absent one and a plain directory all exit 1.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    root = _repository(tmp_path / "repository", {**_CLEAN, "tool.sh": "#!/bin/sh\nrm $1\n"})
    assert main(["--root", str(root)]) == 1
    assert "SC2086" in capsys.readouterr().err
    assert main(["--actionlint", "/usr/bin/false"]) == 1
    assert "/usr/bin/false is not the pinned actionlint 1.7.12" in capsys.readouterr().err
    assert main(["--shellcheck", "/usr/bin/false"]) == 1
    assert "/usr/bin/false is not the pinned shellcheck 0.12.0" in capsys.readouterr().err
    assert main(["--hadolint", "/usr/bin/false"]) == 1
    assert "/usr/bin/false is not the pinned hadolint 2.18.0" in capsys.readouterr().err
    assert main(["--hadolint", str(tmp_path / "absent")]) == 1
    assert "No such file" in capsys.readouterr().err
    plain = tmp_path / "plain"
    plain.mkdir()
    assert main(["--root", str(plain)]) == 1
    assert "not a git repository" in capsys.readouterr().err
    completed = subprocess.run(  # nosec B603
        [sys.executable, "-m", "tools.check_shell_and_containers", "--root", str(root)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 1
    assert "SC2086" in completed.stderr
