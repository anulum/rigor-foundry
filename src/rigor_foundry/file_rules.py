# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the rule families that judge files
"""Name the rule families that judge files, for whole repositories and for single cells."""

from __future__ import annotations

from functools import partial

from .api_compatibility import ApiCompatibilityFamily
from .application_security import application_security_candidates
from .architecture import ArchitectureFamily
from .data_privacy import data_privacy_candidates
from .git_inventory import GitInventory
from .godfiles import large_file_candidates
from .models import AuditPolicy, Candidate
from .operations import operations_candidates
from .performance import performance_candidates
from .reliability import reliability_candidates
from .rule_families import FileFamily, FileJudge, scan_files
from .scientific import scientific_candidates
from .test_authenticity import (
    first_party_packages,
    python_test_candidates,
    text_rule_candidates,
)
from .unread_code import unparsed_python_candidates


def python_judges(inventory: GitInventory, policy: AuditPolicy) -> tuple[FileJudge, ...]:
    """Return the rules that judge Python code without looking at other files.

    Parameters
    ----------
    inventory : GitInventory
        Exact Git-tracked repository inventory, which names the first-party packages.
    policy : AuditPolicy
        Repository policy with the source and test roots.

    Returns
    -------
    tuple[FileJudge, ...]
        One function for each family. They fit a file as well as a cell of a notebook.
    """
    return (
        partial(
            python_test_candidates,
            policy=policy,
            packages=first_party_packages(inventory, policy),
        ),
        application_security_candidates,
        reliability_candidates,
        data_privacy_candidates,
        partial(scientific_candidates, policy=policy),
        partial(operations_candidates, policy=policy),
        partial(performance_candidates, policy=policy),
    )


def scan_file_rules(inventory: GitInventory, policy: AuditPolicy) -> tuple[Candidate, ...]:
    """Return the candidates of every rule that judges the tracked files in one pass.

    Parameters
    ----------
    inventory : GitInventory
        Exact Git-tracked repository inventory.
    policy : AuditPolicy
        Repository policy.

    Returns
    -------
    tuple[Candidate, ...]
        The candidates family by family. Each Python file was parsed once for all of them.
    """
    return scan_files(
        inventory,
        FileFamily(partial(text_rule_candidates, policy=policy)),
        *(FileFamily(judge) for judge in python_judges(inventory, policy)),
        FileFamily(partial(large_file_candidates, policy=policy)),
        ArchitectureFamily(inventory, policy),
        ApiCompatibilityFamily(inventory, policy),
        FileFamily(partial(unparsed_python_candidates, policy=policy)),
    )
