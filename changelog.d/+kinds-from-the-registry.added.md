<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The standards registry declares what a repository can be, with one definition each: a
  `website` or a `tool`. A `v2` repository profile may state either, so the rules for websites
  do not apply to a repository that only supplies tools for them. A registry without
  `repository_kinds`, or with a condition that names another kind, is refused. So is the
  registry that release 1.1.0 pins: take the one of ORDINANTIA since 29 December 2026.
- `rigor_foundry.standards_registry.read_registry` returns the packs and the kinds.
