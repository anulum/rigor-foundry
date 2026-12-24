# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests that pass a wrong type on purpose while the types are checked
"""Expect the type errors of a call that is wrong on purpose, and its own refusal too.

Taken over from SYNAPSE-CHANNEL. With Typeguard switched on, a wrong argument would stop a
call before the package's own check of it is reached. ``invalid_arguments`` records the named
errors instead, so the call goes on and the test sees the same refusal as without Typeguard.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from threading import get_ident

import pytest
from typeguard import TypeCheckError, TypeCheckMemo, config


@contextmanager
def invalid_arguments(pytestconfig: pytest.Config, module: str, *arguments: str) -> Iterator[None]:
    """Require the named wrong arguments, in their order, during one call.

    Any other type error is raised at once, that of a result included. In a run without
    Typeguard, and without a named argument, the call is only made.

    Parameters
    ----------
    pytestconfig : pytest.Config
        The configuration of the run, which knows whether the types are checked.
    module : str
        The module of ``rigor_foundry`` that declares the arguments.
    *arguments : str
        The name of each wrong argument, once for each time it is checked. One that another
        module declares is written ``module:name``.

    Yields
    ------
    None
        While the errors are recorded.
    """
    if not arguments or not pytestconfig.getoption("typeguard_packages", default=None):
        yield
        return
    remaining = [name if ":" in name else f"{module}:{name}" for name in arguments]
    unexpected = False
    thread = get_ident()
    previous = config.typecheck_fail_callback

    def require_expected(error: TypeCheckError, memo: TypeCheckMemo) -> None:
        """Take the next expected argument off the list, or raise the error."""
        nonlocal unexpected
        expected, _, name = (remaining[0] if remaining else "").partition(":")
        if (
            get_ident() != thread
            or not remaining
            or memo.globals["__name__"] != f"rigor_foundry.{expected}"
            or f'argument "{name}" (' not in str(error).partition("\n")[0]
        ):
            unexpected = True
            raise error
        remaining.pop(0)

    config.typecheck_fail_callback = require_expected
    try:
        yield
    finally:
        config.typecheck_fail_callback = previous
        if not unexpected:
            assert not remaining, f"no type error for {remaining}"
