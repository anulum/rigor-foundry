# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the fuzzing loop that every target starts
"""Start Atheris on one parser with changes that keep its record JSON."""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping

import atheris
from record_mutation import mutate_record

MAX_BYTES = 65_536
"""The most bytes of an input. libFuzzer would begin at four, where no record fits."""


def fuzz_records(consume: Callable[[bytes], None], record: Mapping[str, object]) -> None:
    """Fuzz one parser until libFuzzer ends the process.

    Parameters
    ----------
    consume : Callable[[bytes], None]
        What gets each input.
    record : Mapping[str, object]
        A record that the parser accepts; every change starts from it or from what came of it.
    """

    def change(data: bytes, max_size: int, seed: int) -> bytes:
        return mutate_record(data, max_size, seed, record, atheris.Mutate)

    sizes = (f"-max_len={MAX_BYTES}", "-len_control=0")
    atheris.Setup([sys.argv[0], *sizes, *sys.argv[1:]], consume, custom_mutator=change)
    atheris.Fuzz()
