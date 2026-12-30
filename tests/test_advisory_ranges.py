# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the reading of affected versions
"""Read the affected versions in every form that maintainers have published.

The texts come from published advisories, one of them shortened. Only ``1.2-1.4`` and
``1.0 - < 1.4`` are made up.
"""

from __future__ import annotations

import pytest

from tools.advisory_ranges import affects

OPEN_RANGE = ">=14.3.0-canary.77, >=15, >=16"
REPAIRS = (
    "v16.0.7, v15.5.7, v15.4.8, v15.3.6, v15.2.6, v15.1.9, v15.0.5, 15.6.0-canary.58, "
    "16.1.0-canary.12"
)
WS = ">= 2.0.0 < 5.2.10, >= 6.0.0 < 6.2.9, >= 7.0.0 < 7.5.16, >= 8.0.0 < 8.23.4"
WS_OLD = "< 1.1.22, >= 2.0.0 < 2.1.8, >= 3.0.0 < 3.0.10, >= 4.0.0 < 5.0.13"
UNDICI = "< 6.28.1; 7.0.0 < 7.29.1; 8.0.0 < 8.10.2"
SERIES = "7.2, 7.3, 7.4, 7.5, 8, 9, 10"


@pytest.mark.parametrize(
    ("version", "affected", "patched", "answer"),
    [
        ("1.10.0", "< 1.11.2", "1.11.2", True),
        ("1.11.2", "< 1.11.2", "1.11.2", False),
        # The repaired versions close a range without an upper end.
        ("1.10.0", ">= 1.2.0", "1.11.2", True),
        ("1.11.2", ">= 1.2.0", "1.11.2", False),
        ("1.10.0", ">= 1.2.0", "", True),
        ("1.1.0", "> 1.2.0", "", False),
        ("1.2.0", "> 1.2.0", "", False),
        # A repair of another minor line proves nothing.
        ("15.5.0", OPEN_RANGE, REPAIRS, True),
        ("15.5.7", OPEN_RANGE, REPAIRS, False),
        ("15.6.0", OPEN_RANGE, REPAIRS, False),
        ("15.0.4", OPEN_RANGE, REPAIRS, True),
        ("16.3.1", ">= 16.0.0", "16.3.?", False),
    ],
)
def test_repaired_versions_close_an_open_range(
    version: str, affected: str, patched: str, answer: bool
) -> None:
    """Those of the own minor line decide, then those of the major version, then all."""
    assert affects(version, affected, patched) is answer


@pytest.mark.parametrize(
    ("version", "affected", "answer"),
    [
        ("1.10.0", "= 1.10.0 || = 1.10.1", True),
        ("8.23.2", WS, True),
        ("8.23.4", WS, False),
        ("5.2.10", WS, False),
        ("1.1.21", WS_OLD, True),
        ("2.1.8", WS_OLD, False),
        ("2.1.1", ">= 3.0.0, < 5.0.7, >= 2.0.0, < 2.1.2, < 1.1.16", True),
        # Semicolons, with a bare lower end.
        ("7.28.0", UNDICI, True),
        ("7.29.1", UNDICI, False),
        # From one version to another.
        ("7.20.0", "7.0.0 - 7.29.14", True),
        ("7.29.15", "7.0.0 - 7.29.14", False),
        ("8.0.0a3", "<7.26.10, 8.0.0-alpha.0 - 8.0.0-alpha.16", True),
        ("3.2.0", "3.0.1 through 3.3.3", True),
        ("3.12.1", "3.0.0 to 3.12.0", False),
        # Lists of versions, also beside a range.
        ("1.6.5", "1.6.5, 1.6.6", True),
        ("1.6.7", "1.6.5, 1.6.6", False),
        ("19.2.0", "19.1.4, 19.1.5 19.2.0, 19.2.1", True),
        ("0.8.0", "<= 0.7.3, 0.8.0", True),
        ("11.0.1", ">=10.2.0 <10.5.0 || 11.0.x", True),
        ("11.1.0", ">=10.2.0 <10.5.0 || 11.0.x", False),
        ("2.0.5", "2.x, 3.0.0, 3.0.1", True),
        # One range written backwards, and one upper end for each major version.
        ("5.0.0", "< 6.6.0,>4.16.0", True),
        ("4.16.0", "< 6.6.0,>4.16.0", False),
        ("2.1.0", "<3.1.1, <2.1.3, <1.16.5", True),
        ("2.1.3", "<3.1.1, <2.1.3, <1.16.5", False),
        # Other spellings of the signs, and words between the ends.
        ("3.3.1", "\u2264 3.3.1", True),
        ("5.8.2", "=< 5.8.1", False),
        ("14.1.0", "=>14.0 <14.2.25", True),
        ("8.0.0", "==8.0.0", True),
        ("1.4.1", ">=1.3.3 and <= 1.4.1", True),
        ("0.41.2", ">= 0.40.0 && < 0.41.2", False),
        ("0.14.1", "0.15.0 and earlier", True),
        ("0.16.0", "0.15.0 and earlier", False),
        # A part that names the version decides, whatever else the text says.
        ("3.9.9", ">=3.9.0, <=3.9.9; 3.9.9 tested", True),
        ("11.0.0", SERIES, False),
    ],
)
def test_every_form_that_maintainers_write_is_read(
    version: str, affected: str, answer: bool
) -> None:
    """Signs, lists, dashes and words lead to the same answer as for a reader."""
    assert affects(version, affected, "") is answer


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("1.17.0", "<=1.17.0/0.38b0"),
        ("9.9.9", "<=1.17.0/0.38b0"),
        ("6.7.0", "<= 6.5.1 (or latest - found on main)"),
        ("1.84.0", ">1.83.14, < 1.83.3"),
        ("1.2.5", "1.2-1.4"),
        ("1.2.5", "1.0 - < 1.4"),
        ("1.2.5", "all"),
        ("1.2.5", "all of them"),
        ("1.2.5", "*"),
        ("1.2.5", ""),
        ("3.10.0", ">=3.9.0, <=3.9.9; 3.9.9 tested"),
        # A short number may name a whole series.
        ("9.1.0", SERIES),
        # The version of a package itself can have a form of its own.
        ("1.0.0-next.25", "< 2.0.0"),
    ],
)
def test_a_text_that_is_not_understood_has_no_answer(version: str, affected: str) -> None:
    """It is never clean."""
    assert affects(version, affected, "") is None
