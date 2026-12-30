<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor tier0-audit` (provisional) audits one commit of a repository against the ratified
  repository standard, all 133 rows, without a network call. [The page on the command
  line](https://github.com/anulum/rigor-foundry/blob/main/docs/cli.md) describes every option and what a row counts.
  - It reads the profile from the path that you name and refuses another digest than the pinned
    one. The result (`rigor.tier0.v3`) names the digest of every input and of the rules.
  - The settings on GitHub and the state on PyPI come from a captured snapshot. A row that needs
    a fact which nobody read is `check`, and never met or failed.
  - A row counts what a workflow, a commit hook, Make or a configuration runs. A remark, a page or
    a list of dependencies that only names a tool shows nothing.
  - The rows on code start at first-party source in any language that the audit knows, also at the
    steps of a composite action. The result names the languages that a row leaves out.
  - `--baseline` compares with an earlier result and fails when a met row is lost.
    `--decision-record` takes out rows that an approved decision of the owner names, and
    `--repository-profile` says whether the software is for sale.
  - `--sarif-out` and `--code-scanning-sarif-out` write the result as SARIF 2.1.0.
  - The rules were taken over from the ecosystem's reviewed checker and gave its results for 169
    repositories. They are stricter about the signature of the commit, which has to verify
    against a pinned list of signers (`--allowed-signers`).
- `rigor standards-audit` (provisional) audits one commit against the StandardPacks of a pinned
  registry of 59 standards and 30 engineering practices, and computes the result of
  `rigor tier0-audit` in the same run.
  - It admits a pack only when it equals what the registry compiles to, has an admitted licence and
    verifies against the supplied trust store.
  - It decides for each control whether it applies, from the registry, the condition of the control
    and the repository profile. A fact that the profile does not state makes the answer `unknown`.
    Version 2 of the profile can also state the kind of the repository, such as `website`.
    A name of a scope domain or of a kind that the registry does not have is refused.
  - A claimed standard needs evidence: met rows of the audit, files of the commit with their
    digests, a mapping of practices, or a signed assessment by independent reviewers.
  - Blocks of the result say which rows prove a practice, whether the generated pages are what
    their generator writes, whether the newest release has its provenance, whether the copyright
    years are right, and whether the standards may be published. The last block, `eligibility`,
    lists everything that is open. It is never met yet, because nothing binds the signature of a
    pack to its maker.
  - An input from outside the commit counts only when its digest is pinned. `--dry-run` admits
    others and labels the result.
