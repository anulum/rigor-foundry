# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — complete implementation observation tests
"""Observe real package/interpreter inputs without reducing them to one module."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import sysconfig
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest
from hang_guard import HANG_GUARD_SECONDS
from invalid_arguments import invalid_arguments

from rigor_foundry.audit_primitives import canonical_digest
from rigor_foundry.context_owner_implementation import (
    MAX_INTERPRETER_BYTES,
    observe_owner_implementation,
)
from rigor_foundry.policy_read_budget import PolicyReadBudget1


def implementation_budget(**changes: int) -> PolicyReadBudget1:
    """Supply explicit ceilings that include the full package."""
    limits = {
        "max_document_bytes": 8 * 1024**2,
        "max_source_bytes": 8 * 1024**2,
        "max_total_source_bytes": 64 * 1024**2,
        "max_sources": 4096,
        "max_rules": 16384,
        "max_references": 65536,
        "max_depth": 32,
    }
    return PolicyReadBudget1.build(**{**limits, **changes})


def package(root: Path) -> Path:
    """Create a real package with Python code, nested code and non-code runtime data."""
    root.mkdir()
    (root / "__init__.py").write_text("VALUE = 1\n")
    (root / "data.json").write_text('{"enabled":true}')
    (root / "nested").mkdir()
    (root / "nested" / "module.py").write_text("NAME = 'module'\n")
    (root / "__pycache__").mkdir()
    (root / "__pycache__" / "cache.pyc").write_bytes(b"generated")
    return root


def test_entire_package_and_actual_interpreter_have_stable_identities(tmp_path: Path) -> None:
    """Changing nested code or runtime data changes content, while cache bytes stay excluded."""
    root = package(tmp_path / "package")
    first = observe_owner_implementation(root, budget=implementation_budget())
    assert observe_owner_implementation(root, budget=implementation_budget()) == first
    assert len(first.snapshot_digest) == 64
    (root / "__pycache__" / "cache.pyc").write_bytes(b"different-cache")
    assert observe_owner_implementation(root, budget=implementation_budget()) == first
    (root / "data.json").write_text('{"enabled":false}')
    changed_data = observe_owner_implementation(root, budget=implementation_budget())
    assert changed_data.implementation_digest != first.implementation_digest
    (root / "nested" / "module.py").write_text("NAME = 'changed'\n")
    assert (
        observe_owner_implementation(root, budget=implementation_budget()).implementation_digest
        != changed_data.implementation_digest
    )
    with pytest.raises(ValueError, match="changed while"):
        replace(first, closing_identity="0" * 64)
    with pytest.raises(ValueError):
        replace(first, implementation_digest="bad")
    object.__setattr__(first, "closing_identity", "0" * 64)
    with pytest.raises(ValueError):
        _ = first.snapshot_digest


@pytest.mark.parametrize(
    "case",
    [
        "symlink-file",
        "symlink-directory",
        "fifo",
        "not-package",
        "source-budget",
        "reference-budget",
        "byte-budget",
    ],
)
def test_unsupported_or_incomplete_package_observation_refuses(
    pytestconfig: pytest.Config, tmp_path: Path, case: str
) -> None:
    """Real unsupported inputs and exhausted ceilings refuse a complete observation."""
    root = package(tmp_path / "package")
    limits = implementation_budget()
    if case == "symlink-file":
        (root / "alias.py").symlink_to(root / "__init__.py")
    elif case == "symlink-directory":
        (root / "alias").symlink_to(root / "nested", target_is_directory=True)
    elif case == "fifo":
        os.mkfifo(root / "input")
    elif case == "not-package":
        (root / "__init__.py").unlink()
    elif case == "source-budget":
        limits = implementation_budget(max_sources=1)
    elif case == "reference-budget":
        limits = implementation_budget(max_references=1)
    else:
        limits = implementation_budget(max_source_bytes=1)
    with pytest.raises(ValueError):
        observe_owner_implementation(root, budget=limits)
    with (
        pytest.raises(ValueError, match="budget is required"),
        invalid_arguments(pytestconfig, "context_owner_implementation", "budget"),
    ):
        observe_owner_implementation(root, budget=cast(PolicyReadBudget1, {}))


OBSERVE = """
import json, sys
from pathlib import Path
from rigor_foundry.context_owner_implementation import observe_owner_implementation
from rigor_foundry.policy_read_budget import PolicyReadBudget1

root, budget = Path(sys.argv[1]), PolicyReadBudget1.from_dict(json.loads(sys.argv[2]))
try:
    print(observe_owner_implementation(root, budget=budget).implementation_digest)
except (ValueError, RuntimeError) as error:
    print(type(error).__name__, error)
"""


def _observed_by(interpreter: Path, root: Path, budget: PolicyReadBudget1) -> str:
    """Return the digest or the refusal that a run of one interpreter prints."""
    library = sysconfig.get_config_var("LIBDIR")
    environment = {
        **os.environ,
        "LD_LIBRARY_PATH": library if isinstance(library, str) else "",
        "PYTHONHOME": sys.base_prefix,
        "PYTHONPATH": os.pathsep.join(path for path in sys.path if path),
    }
    return subprocess.run(
        [interpreter, "-c", OBSERVE, root, json.dumps(budget.to_dict())],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    ).stdout.strip()


def _interpreter(target: Path, size: int) -> Path:
    """Copy the running interpreter and extend it to a size; a program ignores such a tail."""
    shutil.copy(Path(sys.executable).resolve(), target)
    if target.stat().st_size < size:
        os.truncate(target, size)
    return target


def test_an_interpreter_above_the_source_limits_is_hashed_as_before(tmp_path: Path) -> None:
    """A static build of 24 MiB is observed under a budget for the package alone.

    The expected digest is the one that the bytes of all inputs always gave, so an identity
    recorded with a small interpreter stays valid.

    Parameters
    ----------
    tmp_path : Path
        Holds the package and the interpreter.
    """
    root = package(tmp_path / "package")
    files = {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.suffix != ".pyc"
    }
    interpreter = _interpreter(tmp_path / "python", 24 * 1024**2)
    size = sum(len(payload) for payload in files.values())
    budget = implementation_budget(
        max_source_bytes=max(len(payload) for payload in files.values()),
        max_total_source_bytes=size,
        max_sources=len(files) + 1,
    )
    assert _observed_by(interpreter, root, budget) == canonical_digest(
        {
            "domain": "context-owner-package-and-interpreter",
            "runtime": {
                "version": sys.version,
                "implementation": sys.implementation.name,
                "cache_tag": sys.implementation.cache_tag,
            },
            "interpreter_sha256": hashlib.sha256(interpreter.read_bytes()).hexdigest(),
            "files": [
                {"relative_path": name, "sha256": hashlib.sha256(files[name]).hexdigest()}
                for name in sorted(files)
            ],
        }
    )
    without_interpreter = implementation_budget(max_sources=len(files))
    assert _observed_by(interpreter, root, without_interpreter) == (
        "ValueError implementation census exceeds the source budget"
    )


def test_an_interpreter_outside_its_limit_or_with_a_second_link_refuses(tmp_path: Path) -> None:
    """The interpreter has a limit and a link check of its own.

    Parameters
    ----------
    tmp_path : Path
        Holds the package and the interpreters. The large one occupies only the copied bytes.
    """
    root = package(tmp_path / "package")
    budget = implementation_budget()
    largest = _interpreter(tmp_path / "largest", MAX_INTERPRETER_BYTES)
    assert len(_observed_by(largest, root, budget)) == 64
    os.truncate(largest, MAX_INTERPRETER_BYTES + 1)
    assert _observed_by(largest, root, budget) == ("ValueError source file exceeds the byte limit")
    linked = _interpreter(tmp_path / "linked", 0)
    (tmp_path / "second-link").hardlink_to(linked)
    assert _observed_by(linked, root, budget) == (
        f"StableReadError regular path has multiple hard links: {linked}"
    )
