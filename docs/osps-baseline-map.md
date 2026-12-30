<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — the project beside the Open Source Project Security Baseline
-->

# OSPS Baseline map

This page sets RigorFoundry beside the Open Source Project Security (OSPS) Baseline of the
OpenSSF. It is a working record of what is there and what is missing. It is **not** a
certification, an attestation, or a claim of compliance, and nobody outside the project has
reviewed it.

| Source | Edition (verified at source on 2026-12-28) |
| --- | --- |
| OpenSSF, Open Source Project Security Baseline | [v2026.08.28](https://github.com/ossf/security-baseline/releases/tag/v2026.08.28) |

The page covers all three levels. **RigorFoundry does not meet level 1, 2 or 3 today.** A
direct commit to `main` is possible and is used (AC-03.01), which every level refuses.

## How to read the map

- Each line is one of the 64 requirements in force. The identifiers leave out the prefix
  `OSPS-`. BR-01.02 is retired and has no line.
- **Levels** are those that the source gives to the requirement.
- The third column names the subject in our words; the wording stands in the source.
- **Today** says what the branch `main` holds, with the file that shows it. A setting on
  GitHub was read on 2026-12-28 and can change without a commit.
- **Open** says what is missing or what nobody can check from outside. A dash means that we
  know of nothing.
- The newest release is 1.0.0. Where a line says what "releases after 1.0.0" will do, the
  workflow is in place and no release has used it yet.

## Access control

| Requirement | Levels | Subject | Today | Open |
| --- | --- | --- | --- | --- |
| AC-01.01 | 1–3 | A second factor at sign-in | The account of the maintainer at GitHub is the only one that can write. | How this account signs in cannot be checked from outside. |
| AC-02.01 | 1–3 | Rights of a new collaborator | There is no other collaborator. GitHub gives rights only after an invitation. | — |
| AC-03.01 | 1–3 | No direct commit to `main` | A branch rule asks for a pull request and one approval. | The rule does not bind the administrator. The maintainer publishes changes to `main` directly, after the gates that [CONTRIBUTING.md][contributing] describes. |
| AC-03.02 | 1–3 | `main` cannot be deleted by accident | The branch rule refuses the deletion and a forced push. | — |
| AC-04.01 | 2–3 | Lowest rights without a statement | A workflow without a statement may only read. | — |
| AC-04.02 | 3 | Only the needed rights in a job | [check_ci_workflows.py][ci-guard] holds the CI workflows to their rights. [workflow_rights.toml][rights] records every job that may do more than read the source, with its rights and the reason, and [check_action_pins.py][action-pins] refuses a job that differs. | — |

## Build and release

| Requirement | Levels | Subject | Today | Open |
| --- | --- | --- | --- | --- |
| BR-01.01 | 1–3 | Untrusted names and titles in a pipeline | Actionlint refuses an untrusted expression inside a script ([CI testing](ci-testing.md)). | — |
| BR-01.03 | 1–3 | Untrusted code gets no credentials | [check_action_pins.py][action-pins] refuses the trigger `pull_request_target`. The repository holds no Actions secret. | — |
| BR-01.04 | 3 | Input of collaborators in a pipeline | The [consumer action](integrations.md) passes its inputs through quoted variables. The workflow that publishes checks the named tag first ([publish.yml][publish]). | — |
| BR-02.01 | 2–3 | A version for each release | [check_release_tag.py][release-tag] needs a tag of three numbers that equals the version of the package. | — |
| BR-02.02 | 3 | The files belong to the release | `SHA256SUMS` lists the files of a release. Releases after 1.0.0 will also name the source commit and describe each file ([build_release_crate.py][release-crate]). | — |
| BR-03.01 | 1–3 | Encrypted project addresses | The addresses of the project use HTTPS ([pyproject.toml][pyproject]). | — |
| BR-03.02 | 1–3 | Protected distribution | The package index, the container registry and GitHub deliver over HTTPS. | — |
| BR-04.01 | 2–3 | A log of the changes | The [changelog][changelog] has a section for each release. | — |
| BR-05.01 | 2–3 | Standard tools for dependencies | `pip` installs with hashes ([ci-quality.yml][ci-quality]) and `npm ci` from a lock ([ci-vscode.yml][ci-vscode]). | — |
| BR-06.01 | 2–3 | Signed files | Release 1.0.0 has a Sigstore bundle for each of its two packages. Releases after 1.0.0 will have a signed provenance for every file ([build-release.yml][build-release]). | In release 1.0.0 the inventory and `SHA256SUMS` have no signature. |
| BR-07.01 | 1 | No secrets in the history | [check_secrets.py][secrets] refuses credentials in tracked files. GitHub refuses a push that holds a known kind of secret. | — |
| BR-07.02 | 3 | Rules for secrets | No secret is stored at GitHub, and a guard refuses a workflow that reads one. [Security](security.md#secrets-and-keys) says where keys are and when they are replaced. | — |

## Documentation

| Requirement | Levels | Subject | Today | Open |
| --- | --- | --- | --- | --- |
| DO-01.01 | 1–3 | User guides | [First repository](getting-started.md), a [tutorial](tutorials/finding-to-repair.md) and the [CLI](cli.md). | — |
| DO-02.01 | 1–3 | How to report a fault | [SUPPORT.md][support] and a form for faults. | — |
| DO-03.01 | 3 | How to check the files of a release | [Validation](validation.md) has the commands. | They need the signed files of a release after 1.0.0. |
| DO-03.02 | 3 | How to check who made a release | The commands name the workflow, the commit and the tag that have to stand in the signature. | As in DO-03.01. |
| DO-04.01 | 3 | Scope and duration of support | [SECURITY.md][security-policy] supports the latest release and `main`. | It names no span of time. |
| DO-05.01 | 3 | End of security updates | A release ends the support of those before it, as [SECURITY.md][security-policy] says. Releases after 1.0.0 will say it for machines too ([build_release_cle.py][cle]). | — |
| DO-06.01 | 2–3 | How dependencies are chosen and followed | [CONTRIBUTING.md][contributing] says how a new one is chosen, and how all are locked, reviewed and renewed. | — |
| DO-07.01 | 2–3 | How to build the software | [CONTRIBUTING.md][contributing] names the tools, the locks and the system libraries. | — |

## Governance

| Requirement | Levels | Subject | Today | Open |
| --- | --- | --- | --- | --- |
| GV-01.01 | 2–3 | Who has access | [MAINTAINERS.md][maintainers] names one person. | — |
| GV-01.02 | 2–3 | Roles and duties | [MAINTAINERS.md][maintainers] and [GOVERNANCE.md][governance]. | One person holds every role. |
| GV-02.01 | 1–3 | A place for public discussion | Issues and Discussions at GitHub ([SUPPORT.md][support]). | — |
| GV-03.01 | 1–3 | How to contribute | [CONTRIBUTING.md][contributing]. | — |
| GV-03.02 | 2–3 | What a contribution has to meet | The quality contract in [CONTRIBUTING.md][contributing]. | — |
| GV-04.01 | 3 | Review before somebody gets more rights | Nothing. | No text says how a new collaborator would be checked. |

## Legal

| Requirement | Levels | Subject | Today | Open |
| --- | --- | --- | --- | --- |
| LE-01.01 | 2–3 | Each commit states the right to contribute | [CONTRIBUTING.md][contributing] refers to section 5 of Apache-2.0. | No commit has to carry such a statement. |
| LE-02.01 | 1–3 | An open-source licence for the source | Apache-2.0, and a copyleft licence that the OSI approved for some modules ([REUSE.toml][reuse]). | — |
| LE-02.02 | 1–3 | An open-source licence for the releases | The package declares the same two licences ([pyproject.toml][pyproject]). | — |
| LE-03.01 | 1–3 | The licence in the repository | [LICENSE][licence] and the folder `LICENSES`. | — |
| LE-03.02 | 1–3 | The licence with the releases | Both texts are part of the package ([pyproject.toml][pyproject]). | — |

## Quality

| Requirement | Levels | Subject | Today | Open |
| --- | --- | --- | --- | --- |
| QA-01.01 | 1–3 | Public source | The [repository](https://github.com/anulum/rigor-foundry) is public. | — |
| QA-01.02 | 1–3 | A public record of the changes | The Git history. | The history holds commits without a signature. |
| QA-02.01 | 1–3 | A list of the direct dependencies | [pyproject.toml][pyproject] and [package.json][editor-package]. | — |
| QA-02.02 | 3 | An inventory with the release | A release carries a CycloneDX inventory of the installed package ([Validation](validation.md)). | — |
| QA-03.01 | 2–3 | Checks pass before a commit | A pull request needs the required hosted checks. | The maintainer runs the checks of the change before the push. The complete hosted run follows the push, and a failure is repaired before anything else is published. |
| QA-04.01 | 1–3 | A list of the code bases | The project has one repository ([SECURITY-INSIGHTS.yml][insights]). | — |
| QA-04.02 | 3 | Equal rules in all repositories | The project has one repository. | — |
| QA-05.01 | 1–3 | No generated programs in the repository | The compiled part of the editor extension is made from a [source with digests][koffi-source] and is not committed. | Some published Python packages are fixtures of the tests. |
| QA-05.02 | 1–3 | No binary files that nobody can review | The other binary files are pictures and compressed fixtures. | A reader has to unpack a fixture first. |
| QA-06.01 | 2–3 | Tests before a commit | The commit hooks and the tests of the change run before a push ([CONTRIBUTING.md][contributing]). | As in QA-03.01. |
| QA-06.02 | 3 | When and how tests run | [CI testing](ci-testing.md) and [VALIDATION.md][validation-matrix]. | — |
| QA-06.03 | 3 | Tests for each larger change | [VALIDATION.md][validation-matrix] asks for full coverage of a changed source file. | — |
| QA-07.01 | 3 | Approval by a second person | A pull request needs one approval. | The project has one maintainer, whose own commits nobody else approves. |

## Security assessment

| Requirement | Levels | Subject | Today | Open |
| --- | --- | --- | --- | --- |
| SA-01.01 | 2–3 | The design with its actions and actors | [Architecture](architecture.md) and the trust boundaries of the [threat model](THREAT_MODEL.md). | — |
| SA-02.01 | 2–3 | The interfaces for others | [CLI](cli.md), [Public API stability](api-stability.md) and [Integrations](integrations.md). | — |
| SA-03.01 | 2–3 | The likely and harmful problems | The [threat model](THREAT_MODEL.md) names threats, controls and residual risks. | It does not rate how likely or how harmful a threat is. |
| SA-03.02 | 3 | Threat model and attack surface | The same page. | It does not list every entry point of the attack surface. |

## Vulnerability management

| Requirement | Levels | Subject | Today | Open |
| --- | --- | --- | --- | --- |
| VM-01.01 | 2–3 | Coordinated disclosure with a time to answer | [SECURITY.md][security-policy] describes the disclosure. | It promises no time for an answer. |
| VM-02.01 | 1 | A security contact | [SECURITY.md][security-policy] and [SECURITY-INSIGHTS.yml][insights]. | — |
| VM-03.01 | 2–3 | A private way to report | An email address, and the private form at GitHub, which is switched on. | — |
| VM-04.01 | 2–3 | Published vulnerabilities | The [advisory register][advisories] holds one. Releases after 1.0.0 will publish each entry as a CSAF document, and GitHub shows it as an advisory of the repository. | — |
| VM-04.02 | 3 | Vulnerabilities that do not affect the project | Releases after 1.0.0 will carry them with a reason ([build_release_vex.py][vex]). | Release 1.0.0 has no such document. |
| VM-05.01 | 3 | A limit for findings in dependencies | A vulnerability that an audit finds fails its job. A waiver is for development packages of the editor and ends after seven days ([SECURITY.md][security-policy]). | No limit is set for findings about licences. |
| VM-05.02 | 3 | Findings are settled before a release | A vulnerability without a reviewed analysis stops the build of a release ([build_release_vex.py][vex]). | As in VM-05.01 for licences. |
| VM-05.03 | 3 | Each change is checked for bad dependencies | [security.yml][security-workflow] audits every lock on each push and pull request and compares it with OSV, which lists malicious packages too ([check_osv_locks.py][osv-locks]). | As in QA-03.01. |
| VM-06.01 | 3 | A limit for findings in the source | Any finding of Bandit or Semgrep fails its job ([SECURITY.md][security-policy]). | A finding of CodeQL becomes an alert and fails no job. |
| VM-06.02 | 3 | Each change is checked for weak code | The same scanners run on each push and pull request ([security.yml][security-workflow]). | As in VM-06.01. |

The [NIST SSDF practice map](ssdf-practice-map.md) looks at the same development by its
tasks, and the [FAIR4RS principles map](fair4rs-map.md) at how the software can be found and
reused.

[action-pins]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_action_pins.py
[advisories]: https://github.com/anulum/rigor-foundry/blob/main/.github/security-advisories.json
[build-release]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/build-release.yml
[changelog]: https://github.com/anulum/rigor-foundry/blob/main/CHANGELOG.md
[ci-guard]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_ci_workflows.py
[ci-quality]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/ci-quality.yml
[ci-vscode]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/ci-vscode.yml
[cle]: https://github.com/anulum/rigor-foundry/blob/main/tools/build_release_cle.py
[contributing]: https://github.com/anulum/rigor-foundry/blob/main/CONTRIBUTING.md
[editor-package]: https://github.com/anulum/rigor-foundry/blob/main/editors/vscode/package.json
[governance]: https://github.com/anulum/rigor-foundry/blob/main/GOVERNANCE.md
[insights]: https://github.com/anulum/rigor-foundry/blob/main/SECURITY-INSIGHTS.yml
[koffi-source]: https://github.com/anulum/rigor-foundry/blob/main/editors/vscode/native/koffi-source.json
[licence]: https://github.com/anulum/rigor-foundry/blob/main/LICENSE
[maintainers]: https://github.com/anulum/rigor-foundry/blob/main/MAINTAINERS.md
[osv-locks]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_osv_locks.py
[publish]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/publish.yml
[pyproject]: https://github.com/anulum/rigor-foundry/blob/main/pyproject.toml
[release-crate]: https://github.com/anulum/rigor-foundry/blob/main/tools/build_release_crate.py
[release-tag]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_release_tag.py
[reuse]: https://github.com/anulum/rigor-foundry/blob/main/REUSE.toml
[rights]: https://github.com/anulum/rigor-foundry/blob/main/tools/workflow_rights.toml
[secrets]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_secrets.py
[security-policy]: https://github.com/anulum/rigor-foundry/blob/main/SECURITY.md
[security-workflow]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/security.yml
[support]: https://github.com/anulum/rigor-foundry/blob/main/SUPPORT.md
[validation-matrix]: https://github.com/anulum/rigor-foundry/blob/main/VALIDATION.md
[vex]: https://github.com/anulum/rigor-foundry/blob/main/tools/build_release_vex.py
