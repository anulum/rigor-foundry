# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — shell and container definition lint
"""Lint every workflow, shell script, composite action shell step and container definition.

Actionlint reads the workflow files and passes their shell steps to ShellCheck.
ShellCheck reads the repository's shell scripts, found by name or by interpreter line,
and the shell steps of its composite actions, which Actionlint does not read. Hadolint
reads the container definitions. The three executables must be the pinned ones. They
report every severity and take their settings from the command line alone: an
``actionlint.yaml``, a ``.shellcheckrc``, a ``.hadolint.yaml`` or a variable such as
``SHELLCHECK_OPTS`` or ``HADOLINT_IGNORE`` cannot lower the check. ShellCheck has no option that switches its
inline directives off, so a directive is itself a finding, also in a workflow step,
which Actionlint passes to ShellCheck. A step whose shell this check does not know is
a finding too.
"""

from __future__ import annotations

import argparse
import re
import subprocess  # nosec B404
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

import yaml

from tools._repository import ROOT, RepositoryError, read_text, visible_files
from tools.command_limit import COMMAND_SECONDS
from tools.lint_executables import (
    ACTIONLINT,
    HADOLINT,
    SHELLCHECK,
    ExecutablePinError,
    default_path,
    verify_installed,
)

_SHELL_SUFFIXES: Final = frozenset({".sh", ".bash"})
_SHELL_LINE: Final = re.compile(r"#!.*[/ ](?:sh|bash|dash|ksh)(?:\s|$)")
_CONTAINER_NAME: Final = re.compile(
    r"(?:dockerfile|containerfile)(?:\..+)?|.+\.(?:dockerfile|containerfile)", re.IGNORECASE
)
_ACTION_NAMES: Final = frozenset({"action.yml", "action.yaml"})
_WORKFLOW: Final = re.compile(r"\.github/workflows/[^/]+\.ya?ml")
_STEP_SHELLS: Final = frozenset({"sh", "bash", "dash", "ksh"})
_OTHER_LANGUAGES: Final = frozenset({"pwsh", "python"})
_DIRECTIVE: Final = re.compile(r"#[^\S\n]*shellcheck\s")
_EXPRESSION: Final = re.compile(r"\$\{\{.*?\}\}")
_SHELLCHECK_OPTIONS: Final = ("--norc", "--severity=style", "--color=never", "--format=gcc")
_HADOLINT_CONFIG: Final = "ignored: []\n"
# The linters read option variables, so they get a closed environment.
_ENVIRONMENT: Final = {"LC_ALL": "C.UTF-8", "PATH": "/usr/bin:/bin"}


@dataclass(frozen=True)
class ActionStep:
    """One step of a composite action with its shell's command and blanked expressions."""

    label: str
    shell: str
    script: str


def shell_scripts(root: Path = ROOT) -> tuple[str, ...]:
    """Return the repository's shell scripts.

    Parameters
    ----------
    root : Path
        The repository.

    Returns
    -------
    tuple[str, ...]
        Relative paths of files with a shell suffix or a shell interpreter line.
    """
    return tuple(
        path.as_posix()
        for path in visible_files(root)
        if (root / path).is_file()
        and (path.suffix in _SHELL_SUFFIXES or _SHELL_LINE.match(read_text(path, root) or ""))
    )


def workflow_files(root: Path = ROOT) -> tuple[str, ...]:
    """Return the repository's workflow files.

    Parameters
    ----------
    root : Path
        The repository.

    Returns
    -------
    tuple[str, ...]
        Relative paths of the YAML files directly in the workflow directory.
    """
    return tuple(
        path.as_posix() for path in visible_files(root) if _WORKFLOW.fullmatch(path.as_posix())
    )


def container_definitions(root: Path = ROOT) -> tuple[str, ...]:
    """Return the repository's container definitions.

    Parameters
    ----------
    root : Path
        The repository.

    Returns
    -------
    tuple[str, ...]
        Relative paths of files named like a Dockerfile or a Containerfile.
    """
    return tuple(
        path.as_posix() for path in visible_files(root) if _CONTAINER_NAME.fullmatch(path.name)
    )


def action_steps(root: Path = ROOT) -> tuple[ActionStep, ...]:
    """Return the shell steps of the repository's composite actions.

    Parameters
    ----------
    root : Path
        The repository.

    Returns
    -------
    tuple[ActionStep, ...]
        Each step that runs a script, except PowerShell and Python steps. Its shell is
        the command of the ``shell`` value, so ``/bin/bash -e {0}`` reads as ``bash``.
        A ``${{ }}`` expression in the script becomes underscores of the same length,
        as Actionlint does, so reported columns stay exact.
    """
    steps = []
    for path in visible_files(root):
        if path.name not in _ACTION_NAMES:
            continue
        action = yaml.safe_load((root / path).read_text(encoding="utf-8"))
        for number, step in enumerate(action["runs"].get("steps", ()), start=1):
            if "run" not in step:
                continue
            command = next(iter(str(step.get("shell", "")).split()), "")
            shell = PurePosixPath(command).name
            if shell not in _OTHER_LANGUAGES:
                script = _EXPRESSION.sub(lambda match: "_" * len(match.group()), step["run"])
                steps.append(ActionStep(f"{path.as_posix()} step {number}", shell, script))
    return tuple(steps)


def directives(root: Path = ROOT) -> tuple[str, ...]:
    """Return a report of every inline ShellCheck directive in the repository.

    Parameters
    ----------
    root : Path
        The repository.

    Returns
    -------
    tuple[str, ...]
        The place of each comment that ShellCheck would obey in a shell script, a
        composite action step or a workflow step. Bytes outside UTF-8 hide nothing.
    """
    texts = [
        (path, (root / path).read_bytes().decode("utf-8", errors="replace"))
        for path in shell_scripts(root)
    ]
    texts.extend((step.label, step.script) for step in action_steps(root))
    for path in workflow_files(root):
        workflow = yaml.safe_load((root / path).read_text(encoding="utf-8"))
        texts.extend(
            (f"{path} job {name} step {number}", step["run"])
            for name, job in workflow["jobs"].items()
            for number, step in enumerate(job.get("steps", ()), start=1)
            if "run" in step
        )
    return tuple(
        f"{label}:{number}: a ShellCheck directive could lower the check; change the code instead"
        for label, text in texts
        for number, line in enumerate(text.split("\n"), start=1)
        if _DIRECTIVE.search(line)
    )


def linter_report(argv: Sequence[str], root: Path, script: str | None = None) -> str:
    """Run one linter and return its report, empty when it accepts its input.

    Parameters
    ----------
    argv : Sequence[str]
        The command.
    root : Path
        The working directory.
    script : str | None
        Text for standard input, or None for none.

    Returns
    -------
    str
        The report; a linter that fails without one is reported by its exit code.
    """
    completed = subprocess.run(  # nosec B603
        argv,
        cwd=root,
        env=_ENVIRONMENT,
        input=script or "",
        check=False,
        capture_output=True,
        shell=False,
        text=True,
        timeout=COMMAND_SECONDS,
    )
    if completed.returncode == 0:
        return ""
    report = (completed.stdout + completed.stderr).strip()
    return report or f"{Path(argv[0]).name} exited with code {completed.returncode}"


def lint(actionlint: Path, shellcheck: Path, hadolint: Path, root: Path = ROOT) -> tuple[str, ...]:
    """Return every linter report over the repository.

    Parameters
    ----------
    actionlint : Path
        The Actionlint executable.
    shellcheck : Path
        The ShellCheck executable.
    hadolint : Path
        The Hadolint executable.
    root : Path
        The repository.

    Returns
    -------
    tuple[str, ...]
        The reports; empty when the linters accept every file. An inline ShellCheck
        directive, an action step in an unknown shell and a repository without workflows,
        shell scripts or container definitions are reported, never passed unread.
    """
    workflows = workflow_files(root)
    scripts = shell_scripts(root)
    containers = container_definitions(root)
    if not workflows or not scripts or not containers:
        return ("no workflow, no shell script or no container definition was found to lint",)
    reports = list(directives(root))
    reports.append(linter_report([str(shellcheck), *_SHELLCHECK_OPTIONS, "--", *scripts], root))
    for step in action_steps(root):
        if step.shell not in _STEP_SHELLS:
            reports.append(f"{step.label}: this check cannot read the shell {step.shell!r}")
            continue
        report = linter_report(
            [str(shellcheck), *_SHELLCHECK_OPTIONS, f"--shell={step.shell}", "-"],
            root,
            step.script,
        )
        reports.append(f"{step.label}\n{report}" if report else "")
    with tempfile.TemporaryDirectory(prefix="rigor-linters-") as directory:
        workflow_config = Path(directory) / "actionlint.yaml"
        workflow_config.write_text("", encoding="utf-8")
        reports.append(
            linter_report(
                [
                    str(actionlint),
                    "-no-color",
                    f"-config-file={workflow_config}",
                    f"-shellcheck={shellcheck}",
                    "-pyflakes=",
                    *workflows,
                ],
                root,
            )
        )
        config = Path(directory) / "hadolint.yaml"
        config.write_text(_HADOLINT_CONFIG, encoding="utf-8")
        reports.append(
            linter_report(
                [
                    str(hadolint),
                    "--no-color",
                    "--disable-ignore-pragma",
                    "--failure-threshold=style",
                    f"--config={config}",
                    "--",
                    *containers,
                ],
                root,
            )
        )
    return tuple(report for report in reports if report)


def main(argv: Sequence[str] | None = None) -> int:
    """Lint the repository with the pinned executables.

    Parameters
    ----------
    argv : Sequence[str] | None
        ``[--actionlint PATH] [--shellcheck PATH] [--hadolint PATH] [--root PATH]``;
        None reads the process arguments.

    Returns
    -------
    int
        0 when the linters accept every file, 1 otherwise.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actionlint", type=Path, default=default_path(ACTIONLINT))
    parser.add_argument("--shellcheck", type=Path, default=default_path(SHELLCHECK))
    parser.add_argument("--hadolint", type=Path, default=default_path(HADOLINT))
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args(argv)
    try:
        verify_installed(ACTIONLINT, arguments.actionlint)
        verify_installed(SHELLCHECK, arguments.shellcheck)
        verify_installed(HADOLINT, arguments.hadolint)
        reports = lint(
            arguments.actionlint.absolute(),
            arguments.shellcheck.absolute(),
            arguments.hadolint.absolute(),
            arguments.root,
        )
    except (OSError, ExecutablePinError, RepositoryError) as error:
        print(error, file=sys.stderr)
        return 1
    for report in reports:
        print(report, file=sys.stderr)
    if reports:
        return 1
    print(
        f"Actionlint {ACTIONLINT.version}, ShellCheck {SHELLCHECK.version} and "
        f"Hadolint {HADOLINT.version} report nothing"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
