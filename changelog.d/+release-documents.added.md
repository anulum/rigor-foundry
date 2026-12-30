<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor release-export` and `rigor release-stage` (provisional) make six documents about the
  standards and practices of a release, from the result of an audit and not by hand. [The page on
  conformance evidence](https://github.com/anulum/rigor-foundry/blob/main/docs/addendum-g.md) shows the whole way.
  - A committed file names the claims and cannot state a status. Each status follows from the
    audit, the repository profile and the newest hosted run of the commit. COMPLIANCE.md lists
    standards that are only targets apart from the claims.
  - The input is refused when its files name different commits or repositories. The documents
    bind the SHA-256 of each file that they were made from.
  - Name, version and licence come from `pyproject.toml` or the root `Cargo.toml` and the date
    from `CHANGELOG.md`. Both manifests have to agree when both declare the project.
  - A public project under its own licence (`LicenseRef-`) can have them too, when the snapshot
    says that the repository is public and the commit holds the text of the licence.
  - A rehearsal says in each document that it proves nothing, and no check accepts it.
- `rigor release-commit` checks that the commit of a release adds only these documents to the
  audited commit. It refuses documents that the statement does not bind, a changed part of
  `README.md` that people wrote, and a tag of another version.
- `rigor conformance-sign` signs the conformance statement with the operator's Ed25519 and
  ML-DSA-65 keys. It refuses a rehearsal, a file that the statement does not bind, and another
  repository or commit than the ones named.
- `rigor profile-lock` writes the profile lock that the documents need, from the project profile,
  the repository profile, the registry and the signed packs. It lists contradictions and writes
  nothing then. `rigor project-profile-seal` computes the digests of a project profile that was
  written by hand. Before, only a Python program could make either.
- `resolve_effective_profile` can take the facts of a repository: its profile, the registry and its
  kind. The lock then applies the controls that `rigor standards-audit` applies, and an unknown
  applicability blocks it. Such a lock has the provisional schema 1.2. Other locks keep their
  bytes.
- `rigor adapter-statement` says what a gate tool was in one run, and `rigor adapter-locks`
  measures the runs again and locks the statements that hold. [The page on these
  locks](https://github.com/anulum/rigor-foundry/blob/main/docs/adapter-statements.md) defines the digests for other programs.
- `python -m tools.capture_release_facts` writes the settings of a repository and the results of
  every workflow job of a commit from GitHub's and PyPI's answers. An answer that it cannot read
  ends it without a file.
