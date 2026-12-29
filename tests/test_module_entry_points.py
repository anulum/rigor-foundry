# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests that a module with a main function runs it
"""A module with a ``main`` function runs it under ``python -m``.

Without the last lines that call it, Python imports the module, does nothing and ends with 0.
Whoever starts a check that way reads a pass that nobody measured.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = ("src/rigor_foundry", "tools", "benchmarks", "fuzz")


def _endings() -> dict[str, tuple[bool, str]]:
    """Return for each module with a ``main``: whether that returns a status, and the last lines."""
    endings = {}
    for folder in FOLDERS:
        for path in sorted((ROOT / folder).rglob("*.py")):
            body = ast.parse(path.read_text(encoding="utf-8")).body
            for node in body:
                if isinstance(node, ast.FunctionDef) and node.name == "main":
                    status = node.returns is None or ast.unparse(node.returns) != "None"
                    endings[path.relative_to(ROOT).as_posix()] = (status, ast.unparse(body[-1]))
    return endings


def test_every_module_with_a_main_function_runs_it() -> None:
    """No module ends with 0 without having worked, and none drops the status of ``main``."""
    start = "if __name__ == '__main__':\n    "
    with_status = {
        f"{start}{end}"
        for end in (
            "raise SystemExit(main())",
            "raise SystemExit(main(sys.argv[1:]))",
            "sys.exit(main())",
        )
    }
    endings = _endings()
    assert "src/rigor_foundry/cli.py" in endings
    wrong = [
        path
        for path, (status, end) in endings.items()
        if end not in (with_status if status else {f"{start}main()"})
    ]
    assert wrong == []


@pytest.mark.parametrize(
    ("arguments", "status"),
    [
        (["--version"], 0),
        (["residuals-check", "--root", "no-such-folder"], 1),
        (["no-command"], 2),
    ],
)
def test_the_command_line_module_answers_as_the_package_does(
    arguments: list[str], status: int, tmp_path: Path
) -> None:
    """``python -m rigor_foundry.cli`` gives the output and the status of the package."""
    package, module = (
        subprocess.run(
            [sys.executable, "-W", "error", "-m", name, *arguments],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
            check=False,
        )
        for name in ("rigor_foundry", "rigor_foundry.cli")
    )
    assert (module.returncode, module.stdout) == (package.returncode, package.stdout)
    assert module.returncode == status
    assert module.stdout + module.stderr
