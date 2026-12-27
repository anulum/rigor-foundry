<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The container image of a release has no tag before it is scanned, signed and attested, and
  the workflow fails when a tag names another image than the signed one. The image needs the
  provenance that the release workflow signs, so a release made by hand gets none.
