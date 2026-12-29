<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The result of `rigor tier0-audit` has the field `kind_stated`. It is `false` when nobody gave
  `--kind` and the audit took its default `flagship`, so the default is no longer mistaken for a
  classification of the repository. SARIF and the comparison with an earlier result say it too.
