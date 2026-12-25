<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The release gate accepts the provenance bundles of a release among its assets. A
  release that carries its own bundle was refused before, because the bundle cannot be
  one of the files that it signs. Only a bundle that the gate has just verified passes, and
  every other asset still has to be signed. The `release` block of the result lists the
  signed files and the bundles apart under `assets`.
