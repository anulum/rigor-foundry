<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor attempt-judge` (provisional) judges one attempt of an operation from the
  evidence bundle that a coordination hub signed, and signs an in-toto statement about it
  with the operator's `rigor_gate` keys. It admits, or refuses with one of twelve published
  reasons, or ends with 3 when genuine evidence does not suffice for a judgement.
  It needs a later version of Synapse Channel than the published ones.
  `docs/attempt-statements.md` describes the form and every reason.
