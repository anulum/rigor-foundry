# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — time limit of the commands that the tools call
"""The one limit for every command that a tool here calls and waits for.

A busy host needs minutes for a command that takes a second alone: the search for unused code
needs 16 seconds of processor time and took more than 300 beside other work. The limit is
there to end a command that hangs, so it is far above that. It stands here and not in the package because
some of the tools start before the package is installed.
"""

from typing import Final

COMMAND_SECONDS: Final = 1800
