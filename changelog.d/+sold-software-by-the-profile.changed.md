<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` asks for the handling of vulnerabilities in sold software (P13) when the
  repository profile says that the software is deployable and sellable. It took every release
  for a sale. The new option `--repository-profile` names the profile; `standards-audit` passes
  the one it reads already. A released repository without a statement and without the handling
  is `check` now and no longer `gap`. The field `row_notes` of the result says where the
  statement belongs, and names a release of software that is stated as not for sale. A
  baseline that was made with a profile is compared only with a run that has one.
