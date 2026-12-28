<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor release-commit` checks that the commit of a release adds only the six release
  documents to the audited commit. Until now the page about these documents asked for it in
  words, and nothing compared the two commits. The command also refuses documents that the
  statement does not bind, a changed part of `README.md` that people wrote, and a tag of
  another version.
