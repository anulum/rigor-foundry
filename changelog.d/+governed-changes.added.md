<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor plan-admission` (provisional) signs the admission of a planned change as a DSSE envelope,
  with the operator's Ed25519 and ML-DSA-65 keys over one message. It refuses a blocking finding, a
  patch that does not replace one whole item, and definitions that differ from the graph before
  the change, which `--prior-definitions` names.
- `rigor_foundry.jcs` writes JSON in the canonical form of RFC 8785, numbers included, and refuses
  what that form cannot hold.
- `rigor_foundry.operator_keys` loads the operator's private keys with the checks that
  `rigor cra-pack` had: a private file with one link that does not change while it is read.
- Provisional Python modules prepare governed changes: rules and decisions that are bound to their
  sources, signed semantic reviews, inventories and task contexts, dispatch permits with a ledger
  of their use, and campaign admission. They grant nothing by themselves, and the
  earlier interfaces stay as they are. The pages from [Rule-chain candidate
  inspection](https://github.com/anulum/rigor-foundry/blob/main/docs/rule-chain-candidate.md) to [Campaign admission](https://github.com/anulum/rigor-foundry/blob/main/docs/campaign-admission.md)
  describe them.
- Two offline verifiers judge the policy and the evidence of a witness for a permit ledger. Both
  are switched off: their lists of accepted profiles are empty. See
  [Permit anchor verification](https://github.com/anulum/rigor-foundry/blob/main/docs/permit-anchor-verification.md).
- A project registry can name the folders of session logs and handovers for each project, also in a
  folder of the owning group. See [Record folders](https://github.com/anulum/rigor-foundry/blob/main/docs/record-folders.md).
