# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the measured processor time
"""Show that a measured block holds no work of Python's garbage collector."""

from __future__ import annotations

import gc

import pytest
from processor_time_support import own_work


@pytest.mark.parametrize("collects", [True, False], ids=["collector on", "collector off"])
def test_the_garbage_collector_rests_while_a_block_is_measured(collects: bool) -> None:
    """A hundred thousand new objects start no collection, and the collector is as before."""
    seen: list[str] = []

    def look(phase: str, _details: dict[str, int]) -> None:
        seen.append(phase)

    spent: list[float] = []
    enabled = gc.isenabled()
    gc.callbacks.append(look)
    try:
        (gc.enable if collects else gc.disable)()
        with own_work(spent):
            made = [[number] for number in range(100_000)]
            during = len(seen)
        after = gc.isenabled()
    finally:
        gc.callbacks.remove(look)
        (gc.enable if enabled else gc.disable)()
    assert (during, after, len(made), len(spent)) == (0, collects, 100_000, 1)
    assert spent[0] > 0


def test_a_block_that_fails_has_no_time() -> None:
    """The error reaches the test, no time is kept, and the collector works again."""
    spent: list[float] = []
    with pytest.raises(ValueError, match="broken"), own_work(spent):
        raise ValueError("broken")
    assert spent == []
    assert gc.isenabled()
