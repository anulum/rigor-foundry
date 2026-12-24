<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The standards generator reads package metadata from a root Cargo manifest
  when the Python configuration contains no project table. It checks the package
  identity and records the manifest digest. A README can mark the logo block
  with comments so the generator places the standards section before it.
