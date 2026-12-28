<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` reads the whole marker of P09 and P14. Both rows were at most `check`.
  They are now `y` for the documents of a release that its statement binds, and a gap for pages
  written by hand or changed later. A repository whose PRACTICES.md no generator wrote changes
  from `check` to a gap. The digest of the rules (`rules_sha256`) changes with them: to compare
  two results, audit both commits again with this version.
