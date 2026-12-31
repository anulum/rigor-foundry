<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` finds what a hosted job starts behind a script. Rows C08, C11 and C23 follow
  the Make targets that a script calls, `/usr/bin/make` like `make`, and the scripts that a Python
  script imports, to any depth. A pydoclint run in a target that no job starts still shows nothing.
- Rows C08 and C23 of `rigor tier0-audit` no longer count a gate whose failure ends no job: a step
  or a job that may fail or never runs, and a command with `|| true`.
- Row F24 knows `rumdl` as a checker of Markdown.
