<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` reads what the hosted jobs do with Lean proofs, and its result has the schema
  `rigor.tier0.v4`. `rigor standards-audit` holds the same result.
  - Row C11 is `y` only when a hosted job builds the proofs, a warning ends the build, the axioms
    are compared with those of Lean and no source holds an open proof or an axiom of its own. A
    `lean-toolchain` file was enough before, also when nobody built the proofs. A repository can
    lose the row by this.
  - Rows about tests, documentation and warnings have an answer for Lean beside a program. The new
    field `out_of_scope_languages` names the rows of which the practice is not asked, with the
    reason. Mutation testing stays without an answer.
  - `--baseline` reads results of `rigor.tier0.v3` and earlier as before.
  - The Python function `rigor_foundry.tier0_core_languages.source_status` is gone;
    `evaluate_core_rows` gives the same answers.
