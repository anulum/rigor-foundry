<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The fuzz targets run for half an hour every week with AddressSanitizer in ClusterFuzzLite,
  and each run goes on from the inputs that the last one found. The build fails when a target
  does not reach the parser that it tests.
