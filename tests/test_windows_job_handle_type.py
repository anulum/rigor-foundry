# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a job handle that is no native integer
"""A value of another type is refused before any native binding or query.

``test_windows_job_observation.py`` checks the integers that are no handle. Other tests run a
copy of that file on its own, so the values of another type stand here.
"""

from __future__ import annotations

from typing import cast

import pytest
from invalid_arguments import invalid_arguments

from rigor_foundry.windows_process import wait_windows_job_empty


@pytest.mark.parametrize("handle", [None, 1.0, "1"])
def test_a_handle_of_another_type_is_refused(pytestconfig: pytest.Config, handle: object) -> None:
    """An absent handle, a float and a text have no native value."""
    with (
        pytest.raises(ValueError, match="nonzero native integer"),
        invalid_arguments(pytestconfig, "windows_process", "job_handle"),
    ):
        wait_windows_job_empty(cast(int, handle))
