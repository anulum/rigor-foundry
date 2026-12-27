<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- An execution authority and an execution ledger state in the record itself what they do not
  do. `ExecutionAuthority` carries `authority_notice` and `ExecutionLedger` carries
  `execution_notice`, both under schema `1.1`. The digest of the record covers the notice,
  and a record of schema `1.1` without the exact text is refused. Records of schema `1.0`
  are read as before, with their fields and digests. RigorFoundry 1.0.0 refuses records of
  schema `1.1`.
