<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` finds what a hosted job starts behind a script. Rows C08, C11 and C23 follow
  the Make targets that a script calls, `/usr/bin/make` like `make`, and the scripts that a Python
  script imports, to any depth. They also follow the tasks of a `pixi.toml` that a job starts
  with `pixi run`, and a command that a Python script begins with a variable such as `PYTHON`. A
  pydoclint run in a target that no job starts still shows nothing.
- Rows C08 and C23 of `rigor tier0-audit` no longer count a gate whose failure ends no job: a step
  or a job that may fail or never runs, a command with `|| true`, and a line of a Make recipe with
  `-` in front.
- `rigor tier0-audit` tells a script that a job starts from one that it only reads. After
  `shellcheck tools/all.sh` row C11 counted what stands in that script.
- Row C23 of `rigor tier0-audit` takes a sign of the shell between quotes for text, so
  `pydoclint --exclude='build|tests' src` counts.
- Row F24 knows `rumdl` as a checker of Markdown.
