<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A rule for websites is no longer left out without a word. `standards-audit` and
  `profile-lock` compared a condition on `repo.kind` with their option `--kind`, which holds the
  place of the repository in the audit, so it never held. The kind now comes from the
  repository profile alone. When a rule in scope asks for it and the profile does not state
  it, the applicability is `unknown`, and `profile-lock` stops.
