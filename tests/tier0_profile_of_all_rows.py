# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a repository profile with every row that has a rule
"""Give tests a repository profile that asks for every row that the audit knows."""

from __future__ import annotations

from typing import Any

from rigor_foundry.tier0_profile import STATUSES
from rigor_foundry.tier0_rules_c import C_ROWS
from rigor_foundry.tier0_rules_f import F_ROWS
from rigor_foundry.tier0_rules_p import P_ROWS, T_ROWS
from rigor_foundry.tier0_rules_r import R_ROWS


def profile_of_all_rows() -> dict[str, Any]:
    """Return a profile in which every row is decided and applies to every repository.

    Returns
    -------
    dict[str, Any]
        The document, ready to be written as JSON.
    """
    rows = [
        {
            "id": row,
            "practice": f"practice {row}",
            "stage": row[0],
            "phase": "local_scaffold",
            "applicability": "all",
            "marker": "tracked files",
            "status": "decided",
        }
        for family in (F_ROWS, P_ROWS, C_ROWS, R_ROWS, T_ROWS)
        for row, _rule in family
    ]
    return {
        "revision": "test",
        "checker_statuses": list(STATUSES),
        "practice_row_count": len(rows),
        "practice_rows": rows,
    }
