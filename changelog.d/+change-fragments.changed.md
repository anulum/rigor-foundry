<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A change is recorded as a file of its own in `changelog.d`, and a release collects the
  files into `CHANGELOG.md`. `python -m tools.check_changelog` builds that section on every
  push without writing it. It refuses an entry that was written past the files, and one that
  tells a change of something that the newest release does not have.
