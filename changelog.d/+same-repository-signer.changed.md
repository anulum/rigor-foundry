<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The release gate no longer reports a variant that awaits an equivalence decision. A call of
  a build workflow in the released repository qualifies or is unclassified, so
  `rigor_foundry.standards_release_workflow.L3_VARIANT` is gone; the new class is
  `rigor_foundry.standards_release_workflow.SAME_REPOSITORY`.
- Release row R02 of `rigor tier0-audit` judges the newest release instead of the audited
  commit, and reads a build workflow of the repository with the release gate's code. A
  packet has to name the release: its commit, its tag and no self-hosted runner. A
  workflow that was repaired after the release, and a packet of an earlier release, no
  longer count.
- `rigor_foundry.tier0_slsa_workflows.matching_l3_signer_workflows` takes the committed tree
  of the release and its tag, `rigor_foundry.tier0_slsa_packets.packet_verifies_repo` takes the
  release, and `rigor_foundry.tier0_repository.CommittedTree.release_tags` returns each tag with
  the object that it names.
- These patterns of the row's former reader are gone:
  - `rigor_foundry.tier0_slsa_workflows.FULL_SHA_USES_RE`
  - `rigor_foundry.tier0_slsa_workflows.REUSABLE_CALL_RE`
  - `rigor_foundry.tier0_slsa_workflows.LOCAL_REUSABLE_CALL_RE`
  - `rigor_foundry.tier0_slsa_workflows.ATTEST_PROVENANCE_SHA_RE`
  - `rigor_foundry.tier0_slsa_workflows.ATTEST_GENERIC_SHA_RE`
  - `rigor_foundry.tier0_slsa_workflows.ATTEST_CUSTOM_PREDICATE_KEYS`
  - `rigor_foundry.tier0_slsa_workflows.BUILD_DIST_RUN_RE`
  - `rigor_foundry.tier0_slsa_workflows.BUILD_DIST_ACTION_RE`
  - `rigor_foundry.tier0_slsa_workflows.DOCKER_DIGEST_RE`
  - `rigor_foundry.tier0_slsa_workflows.ATTEST_SUBJECT_KEYS`
  - `rigor_foundry.tier0_slsa_workflows.EXACT_ATTEST_JOB_PERMS`
  - `rigor_foundry.tier0_slsa_workflows.OPTIONAL_ATTEST_JOB_PERMS`
