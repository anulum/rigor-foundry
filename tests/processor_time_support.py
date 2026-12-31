# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the processor time of a test's own work
"""Measure what a piece of work costs, without what the tests before it have left behind."""

from __future__ import annotations

import gc
import time
from collections.abc import Iterator
from contextlib import contextmanager


@contextmanager
def own_work(spent: list[float]) -> Iterator[None]:
    """Append the processor time of the block to a list.

    Python's garbage collector looks through every object of the process now and then. After a
    thousand tests one such look takes longer than the work that a test measures, and it falls
    into one block or the other by chance. It rests while the block runs.

    Parameters
    ----------
    spent : list[float]
        The times so far, in seconds.
    """
    collects = gc.isenabled()
    gc.disable()
    started = time.process_time()
    try:
        yield
        spent.append(time.process_time() - started)
    finally:
        if collects:
            gc.enable()
