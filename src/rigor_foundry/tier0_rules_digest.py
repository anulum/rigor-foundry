# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — digest of the tier0-audit rules
"""Name the rules that decide the rows of ``tier0-audit`` by one digest.

Two results can be compared row by row only when the same rules made them. The
package version does not tell this, because the rules also change between two
releases. The digest covers the modules that decide a row: the rules, the view and
the evidence they read, and the readers of workflows, hooks and languages. The
layer that starts Git is not part of it.
"""

from __future__ import annotations

import hashlib
from functools import cache
from importlib import resources
from typing import Final

RULE_MODULES: Final = (
    "conformance",
    "jcs",
    "language_capabilities",
    "line_numbers",
    "model_primitives",
    "path_presence",
    "python_syntax",
    "release_commit",
    "release_identity",
    "same_repository_signer",
    "signing_commands",
    "standards_release_records",
    "standards_release_workflow",
    "tier0_commit_hooks",
    "tier0_commit_record",
    "tier0_core_evidence",
    "tier0_core_languages",
    "tier0_generated_pages",
    "tier0_hosted_commands",
    "tier0_javascript",
    "tier0_lean",
    "tier0_make_recipes",
    "tier0_node_scripts",
    "tier0_npm_scripts",
    "tier0_package_scope",
    "tier0_pixi_tasks",
    "tier0_published_crates",
    "tier0_release_tags",
    "tier0_repository",
    "tier0_reuse_hook",
    "tier0_row_exceptions",
    "tier0_rules_c",
    "tier0_rules_f",
    "tier0_rules_p",
    "tier0_rules_r",
    "tier0_slsa_packets",
    "tier0_slsa_workflows",
    "tier0_source",
    "tier0_started_programs",
    "tier0_view",
    "tier0_workflow_yaml",
    "tier0_yaml_lines",
    "toml_documents",
    "workflow_yaml",
)
"""The modules of this package that decide a row, sorted by name."""


@cache
def audit_rules_sha256() -> str:
    """Return the digest of the installed audit rules.

    Returns
    -------
    str
        The SHA-256 of one line for each of :data:`RULE_MODULES`, in their order:
        the file name, a space, the SHA-256 of the file's bytes and a line feed.
    """
    package = resources.files("rigor_foundry")
    lines = [
        f"{name}.py {hashlib.sha256(package.joinpath(f'{name}.py').read_bytes()).hexdigest()}\n"
        for name in RULE_MODULES
    ]
    return hashlib.sha256("".join(lines).encode("ascii")).hexdigest()
