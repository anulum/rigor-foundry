# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — how long a test waits for something before it calls it hung
"""The one limit for everything a test starts and then waits for.

A test host can be busy: a child that needs one second alone needed more than ten beside
other work. The limit is there to end a child that hangs, so it is far above what a slow one
needs. A test whose subject is a deadline states that deadline itself.
"""

from typing import Final

HANG_GUARD_SECONDS: Final = 600
