# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — time limit of the commands that the tools call
"""The one limit for every command that a tool here calls and waits for.

A busy host needs minutes for a command that takes a second alone. The limit ends a command
that hangs, so it is the default of the package itself. It is repeated here because some of
the tools start before the package is installed.
"""

from typing import Final

COMMAND_SECONDS: Final = 300
