<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `tools/workflow_rights.toml` records every workflow job that may do more than read the
  source, with its rights and the reason. The guard of the workflows refuses a job whose
  rights differ from its entry, one that states no rights at all, and an entry that no job
  needs any more.
