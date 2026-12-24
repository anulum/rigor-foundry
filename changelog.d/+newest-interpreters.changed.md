<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The workflows and the GitHub Action run the newest patch releases of Python: 3.11.18,
  3.12.16, 3.13.18, 3.14.11 and 3.15.3. The Action used 3.12.11 until now. The Windows and
  macOS jobs get theirs from uv 0.13.17.
- `python -m tools.check_action_pins` refuses a Python version that the workflows, the
  Action and the pages name in more than one patch release.
- The required checks of the interpreter tests are called `test (3.11)`, `test (3.12)` and
  `test (3.13)`, without a patch release, so a newer one leaves the names as they are.
