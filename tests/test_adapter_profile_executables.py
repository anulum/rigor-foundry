# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of a built-in profile whose program cannot be used
"""Run a built-in profile in an environment of its own, in which its program is not usable.

Other tests use the programs of the environment that runs the suite at the same moment, so
none of them is replaced or changed here.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository
from tool_environment_support import make_environment

from rigor_foundry.adapters import AdapterResult

# The folders of packages are added as the interpreter adds them, which also lets a run with
# coverage measure this process.
PROGRAM = """
import json, site, sys
from pathlib import Path
for folder in [item for item in sys.path if item.endswith("site-packages")]:
    site.addsitedir(folder)
from rigor_foundry.adapters import run_adapter
from rigor_foundry.models import AdapterSpec
seen = []
spec = AdapterSpec.from_dict(json.loads(sys.argv[2]), 0)
result = run_adapter(Path(sys.argv[1]), spec, trusted=True, invocation_guard=seen.append)
print(json.dumps({"result": result.to_dict(), "seen": [[i.stage, i.version] for i in seen]}))
"""


def run_with_trivy(
    folder: Path, program: str, *, mode: int = 0o700, timeout_seconds: int = HANG_GUARD_SECONDS
) -> tuple[AdapterResult, list[list[str | None]]]:
    """Run the Trivy profile where ``bin/trivy`` is the given program with the given mode.

    Parameters
    ----------
    folder : Path
        An empty folder for the environment and the repository.
    program : str
        Text of the program.
    mode : int
        Its file mode.
    timeout_seconds : int
        The limit that the policy states for each call.

    Returns
    -------
    tuple[AdapterResult, list[list[str | None]]]
        The result, and the stage and version of each call that was about to start.
    """
    prefix = folder / "environment"
    make_environment(prefix)
    trivy = prefix / "bin" / "trivy"
    trivy.write_text(program, encoding="utf-8")
    trivy.chmod(mode)
    repository = GitRepository.create(folder / "repository")
    repository.write_text("security/trivy.yaml", "format: json\n")
    repository.write_text("infra/Dockerfile", "FROM alpine:3.20\nUSER 1000\n")
    repository.commit()
    declaration = {
        "name": "trivy",
        "profile": "trivy-repository-json-v1",
        "configuration_path": "security/trivy.yaml",
        "target_paths": ["infra"],
        "timeout_seconds": timeout_seconds,
        "scope": "full",
        "working_directory": ".",
        "required": True,
    }
    ended = subprocess.run(
        [
            str(prefix / "bin" / "python"),
            "-B",
            "-c",
            PROGRAM,
            str(repository.root),
            json.dumps(declaration),
        ],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(item for item in sys.path if item)},
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert ended.returncode == 0, ended.stderr
    answer = json.loads(ended.stdout)
    return AdapterResult.from_dict(answer["result"]), answer["seen"]


def test_profile_unavailable_evidence_is_durable_and_fail_closed(tmp_path: Path) -> None:
    """A program that cannot be executed produces unavailable evidence, never a pass."""
    result, seen = run_with_trivy(tmp_path, "#!/bin/sh\n", mode=0o600)
    assert seen == []
    assert not result.passed
    assert not result.complete
    assert result.returncode == 126
    assert result.profile_evidence is not None
    assert result.profile_evidence.status == "unavailable"
    assert result.profile_evidence.reason == "executable-unavailable"
    invalid_outer = result.to_dict()
    assert AdapterResult.from_dict(invalid_outer) == result
    invalid_outer["returncode"] = 0
    with pytest.raises(ValueError, match="unavailable profile execution fields"):
        AdapterResult.from_dict(invalid_outer)


def test_profile_rejects_unsafe_executable_mode_as_unavailable(tmp_path: Path) -> None:
    """A program that its group may write is not started."""
    result, seen = run_with_trivy(tmp_path, "#!/bin/sh\n", mode=0o720)
    assert seen == []
    assert result.profile_evidence is not None
    assert result.profile_evidence.reason == "executable-unavailable"


@pytest.mark.parametrize(
    ("program", "timeout_seconds"),
    [
        ("#!/bin/sh\nexit 9\n", HANG_GUARD_SECONDS),
        ("#!/usr/bin/python3\nimport os\nos.write(1, b'\\xff')\n", HANG_GUARD_SECONDS),
        ("#!/bin/sh\nsleep 3600\n", 30),
    ],
)
def test_profile_version_failures_are_durable_unavailable_evidence(
    tmp_path: Path, program: str, timeout_seconds: int
) -> None:
    """Failing, non-UTF-8 and endless version commands cannot produce scan evidence.

    Parameters
    ----------
    tmp_path : Path
        Isolated folder supplied by pytest.
    program : str
        Text of the program.
    timeout_seconds : int
        The limit that the policy states for the call.
    """
    result, seen = run_with_trivy(tmp_path, program, timeout_seconds=timeout_seconds)
    assert seen == [["version", None]]
    assert result.profile_evidence is not None
    assert result.profile_evidence.status == "unavailable"
    assert result.profile_evidence.reason == "version-unavailable"


def test_the_version_call_may_take_as_long_as_the_policy_allows(tmp_path: Path) -> None:
    """A tool that starts slowly on a busy host is read, because the policy's limit counts."""
    program = '#!/bin/sh\ntest "$1" != --version || sleep 31\necho "Version: 0.76.1"\n'
    _result, seen = run_with_trivy(tmp_path, program)
    assert seen == [["version", None], ["audit", "Version: 0.76.1"]]
