# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the digest of the tier0-audit rules
"""Hold the list of rule modules against what the rules import."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from rigor_foundry import tier0_rules_digest
from rigor_foundry.tier0_rules_digest import RULE_MODULES, audit_rules_sha256

PACKAGE = Path(tier0_rules_digest.__file__).parent
EVALUATED = (
    *("tier0_rules_f", "tier0_core_languages", "tier0_rules_p", "tier0_rules_r"),
    "tier0_release_tags",
)
"""What the audit calls for an answer; the last one says which tags start the release rows."""
GIT_LAYER = {
    "audit_primitives",
    "git_blobs",
    "git_isolation",
    "git_provenance",
    "stable_reads",
    "trusted_executable",
    "windows_abi",
    "windows_directory_inventory",
    "windows_git",
    "windows_handles",
    "windows_permissions",
    "windows_process",
}
"""The modules that find, check and start Git. They read a commit and decide no row."""


def _imported(name: str) -> set[str]:
    """Return the modules of the package that a module imports, in either form."""
    found = set()
    for node in ast.walk(ast.parse((PACKAGE / f"{name}.py").read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.module:
            if node.level == 1:
                found.add(node.module)
            elif node.module.startswith("rigor_foundry."):
                found.add(node.module.removeprefix("rigor_foundry."))
    return found


def test_the_digest_covers_every_module_that_decides_a_row() -> None:
    """What the rules import, themselves included, is in the list or in the layer that starts Git."""
    seen: set[str] = set()
    pending: list[str] = list(EVALUATED)
    while pending:
        name = pending.pop()
        if name not in seen:
            seen.add(name)
            pending.extend(_imported(name))
    assert set(RULE_MODULES) | GIT_LAYER == seen
    assert not set(RULE_MODULES) & GIT_LAYER
    assert list(RULE_MODULES) == sorted(RULE_MODULES)


def test_the_digest_is_made_from_the_bytes_of_the_modules() -> None:
    """One line for each module, with the digest of its file."""
    lines = b""
    for name in RULE_MODULES:
        data = (PACKAGE / f"{name}.py").read_bytes()
        lines += f"{name}.py {hashlib.sha256(data).hexdigest()}\n".encode()
    assert audit_rules_sha256() == hashlib.sha256(lines).hexdigest()
