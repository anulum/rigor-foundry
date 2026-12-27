<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor release-export` takes the date of a release from the heading of its version in
  `CHANGELOG.md` of the audited commit. Before, it needed the annotated tag on this commit,
  so the tag could not hold the documents to which their own addresses lead. The documents
  are now made and committed first, and the tag follows. A tag of the version whose history
  lacks the audited commit stops the export.
