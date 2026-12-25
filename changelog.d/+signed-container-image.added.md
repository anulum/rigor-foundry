<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The container image of a release is signed with cosign, and its provenance and its SBOM
  are attested. All three are kept in the registry with the image. The release stops when
  one of them is missing. The page on validation shows how to check them.
