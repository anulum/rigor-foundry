<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The isolated Semgrep lock takes python-dotenv 1.2.5, which repairs GHSA-3f4c-pq79-c39p
  (CVE-2026-142609, high). No check of this repository calls the affected command.
