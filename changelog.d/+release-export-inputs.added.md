<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The file that `rigor release-export` writes has a field `inputs` with the SHA-256 of
  each file that it was made from, beside the receipts. The conformance statement binds
  these digests, because it holds the digest of the whole document.
- `rigor release-export` refuses an audit of another repository than the one that the
  settings snapshot and the CI jobs name, also when they name the same commit.
