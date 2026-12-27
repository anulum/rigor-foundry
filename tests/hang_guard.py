# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — how long a test waits for something before it calls it hung
"""The one limit for everything a test starts and then waits for.

A test host can be busy: a child that needs one second alone needed more than ten beside
other work, and one that needs forty seconds needed more than ten minutes on a server with
many times more work than processors. The limit is there to end a child that hangs, so it is
far above what a slow one needs, and above the limit of the commands that a tool calls: the
tool then names the command itself. It is also the limit in a policy whose scanner a test
runs. A test whose subject is a deadline states that deadline.
"""

from typing import Final

HANG_GUARD_SECONDS: Final = 3600
