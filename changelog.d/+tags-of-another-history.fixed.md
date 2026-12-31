<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` no longer takes a repository for released because it still holds the tags of
  a history before its present first commit. Such tags are left out, and the new field
  `unrelated_release_tags` names them. Files of a release on the mirror start the release rows too.
