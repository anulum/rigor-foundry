<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — its own development beside the practices of NIST SP 800-218
-->

# NIST SSDF practice map

This page sets the development of RigorFoundry itself beside the practices of the Secure
Software Development Framework (SSDF). It is a working record of what is there and what is
missing. It is **not** a certification, an attestation, or a claim of compliance, and nobody
outside the project has reviewed it.

| Source | Edition (verified at source on 2026-12-27) |
| --- | --- |
| NIST SP 800-218, Secure Software Development Framework (SSDF) Version 1.1 | Final, February 2022 ([doi.org](https://doi.org/10.6028/NIST.SP.800-218)) |

Version 1.2 is an [initial public draft](https://csrc.nist.gov/pubs/sp/800/218/r1/ipd) of
December 2025. This page does not map it.

## How to read the map

- The headings are the names and identifiers of the 19 practices. PW.3 is missing because
  version 1.1 moved it into PO.1 and PW.4.
- Each line is one of the 42 tasks. A task has an identifier and no name; its wording stands
  in the publication.
- **Today** says what the branch `main` holds, with the file that shows it. A file shows what
  is configured. It does not show that the last hosted run passed or that a setting on GitHub
  is switched on.
- **Open** says what is missing or what the repository cannot show.
- The newest release is 1.0.0. Where a line says what "releases after 1.0.0" will do, the
  workflow is in place and no release has used it yet.

## Prepare the Organization (PO)

### Define Security Requirements for Software Development (PO.1)

| Task | Today | Open |
| --- | --- | --- |
| PO.1.1 | [CONTRIBUTING.md][contributing] holds the rules for a change and its gates. Two guards hold every workflow to pinned actions and a hardened runner: [check_action_pins.py][action-pins] and [workflow_hardening.py][hardening]. | The requirements stand on several pages and in no single list. |
| PO.1.2 | [SECURITY.md][security-policy] states the security invariants, and the [threat model](THREAT_MODEL.md) names assets, threats and controls. A change that moves a trust boundary revises the model. | The invariants have no identifiers, so no record joins each one to the test that holds it. |
| PO.1.3 | The declared components come from public registries: [pyproject.toml][pyproject] and [package.json][editor-package]. Each is checked when it arrives (PW.4.4). | No text says what the supplier of a commercial component would have to meet. |

### Implement Roles and Responsibilities (PO.2)

| Task | Today | Open |
| --- | --- | --- |
| PO.2.1 | [GOVERNANCE.md][governance], [MAINTAINERS.md][maintainers] and [CODEOWNERS][codeowners] name who decides, who maintains and who owns each path. | One person holds every role. No deputy is named and no date is set for a review of the roles. |
| PO.2.2 | Nothing. | There is no training plan, no material and no record of a training. |
| PO.2.3 | [GOVERNANCE.md][governance] makes the project owner the final authority and asks for a higher review tier for a security change. | No statement of the owner commits the project to a secure development process as such. |

### Implement Supporting Toolchains (PO.3)

| Task | Today | Open |
| --- | --- | --- |
| PO.3.1 | The gate matrix in [VALIDATION.md][validation-matrix] names the tools of each gate, for local work and for CI. [SECURITY-INSIGHTS.yml][insights] lists the security tools and when they run. | The matrix does not say which risk a tool answers. |
| PO.3.2 | Actions are pinned to commits, Python tools to hashes and [downloaded linters][lint-pins] to digests. Workflows start with the right to read. Dependabot proposes newer actions and images ([dependabot.yml][dependabot]). | The hardened runner records outgoing connections and blocks none. GitHub's runner images and `setup-python` have no digest ([issue 9][issue-9]). |
| PO.3.3 | The quality job keeps the report and the gate record of the self-audit ([ci-quality.yml][ci-quality]). [code-scanning.yml][code-scanning] uploads the same audit as SARIF. | The kept files of a quality run expire after 30 days. |

### Define and Use Criteria for Software Security Checks (PO.4)

| Task | Today | Open |
| --- | --- | --- |
| PO.4.1 | [VALIDATION.md][validation-matrix] sets the coverage limits, and [mutation_targets.toml][mutation-targets] the floor of each module under mutation testing. A finding of Bandit, Semgrep or a dependency audit fails its job ([security.yml][security-workflow]), except a waived npm advisory (PW.4.4). | A CodeQL finding becomes an alert on GitHub and fails no job. The release workflow does not ask for open alerts. |
| PO.4.2 | [ci-workflows.json][ci-inventory] gives every job an owner, and the last job of [ci.yml][ci] needs success from every category. [capture_release_facts.py][capture] writes down the results of one commit. Releases after 1.0.0 will be built only when the hosted checks of their commit have succeeded ([release.yml][release]). | The repository cannot show that GitHub requires this gate. |

### Implement and Maintain Secure Environments for Software Development (PO.5)

| Task | Today | Open |
| --- | --- | --- |
| PO.5.1 | [build-release.yml][build-release] builds, rebuilds, compares and signs in four separate jobs, and the signing job has no checkout. [publish.yml][publish] uploads from an environment of its own. Semgrep runs without a network ([Security](security.md#semgrep-in-its-own-environment)). | The protection rules of the environments are settings on GitHub, which the repository cannot show. |
| PO.5.2 | A [development container][devcontainer] offers the tool versions of CI. | No text says how the computer of a maintainer has to be protected, and nothing checks it. |

## Protect Software (PS)

### Protect All Forms of Code from Unauthorized Access and Tampering (PS.1)

| Task | Today | Open |
| --- | --- | --- |
| PS.1.1 | Code, workflows and configuration are in one Git history. [allowed_signers][signers] names the keys that sign commits, and [check_secrets.py][secrets] refuses credentials in tracked files. | The history holds commits without a signature. Who may write to `main` is a setting on GitHub, which the repository cannot show. |

### Provide a Mechanism for Verifying Software Release Integrity (PS.2)

| Task | Today | Open |
| --- | --- | --- |
| PS.2.1 | A release carries `SHA256SUMS`. Releases after 1.0.0 will also carry a signed provenance for every file ([build-release.yml][build-release]) and a signature on the container image ([docker.yml][docker]). [Validation](validation.md) shows how to check both. | Release 1.0.0 does not carry this provenance file. Its own workflow had steps that sign and attest the two packages; this page has not checked their result. The release tags up to `v1.0.0` carry no signature. |

### Archive and Protect Each Software Release (PS.3)

| Task | Today | Open |
| --- | --- | --- |
| PS.3.1 | [release.yml][release] puts the files of a release on its page on GitHub. Releases after 1.0.0 will describe each file in an RO-Crate ([build_release_crate.py][release-crate]) and keep their own documentation ([docs.yml][docs-workflow]). | [.zenodo.json][zenodo] holds the metadata for an archive at Zenodo, and no archived release is named. No text says how long the files are kept. |
| PS.3.2 | [build-release.yml][build-release] makes a CycloneDX inventory (SBOM) of the installed wheel and the provenance of all files. [sbom.yml][sbom] inventories the optional extra and the editor extension on a pull request that changes them, or by hand. | The inventories of the extra and of the extension are no files of a release. |

## Produce Well-Secured Software (PW)

### Design Software to Meet Security Requirements and Mitigate Security Risks (PW.1)

| Task | Today | Open |
| --- | --- | --- |
| PW.1.1 | The [threat model](THREAT_MODEL.md) names trust boundaries, eight threats with their controls, and the residual risks. | It does not rate how likely or how harmful a threat is. |
| PW.1.2 | Residual risks stand in the threat model. [coverage-residuals.json][residuals] lists each guard that no test reaches, with a reason and a day of review. The [repository boundary](adr/0001-repository-boundary.md) is a recorded decision. | It is the only decision record in the repository. [GOVERNANCE.md][governance] keeps internal ones outside. |
| PW.1.3 | Signatures use the `cryptography` package ([trust.py][trust]). Publication uses an OIDC identity and no stored password ([publish.yml][publish]). Findings leave as [SARIF](sarif.md), which code-scanning services read. | The tool runs locally. It has no connection to a log management or an identity system. |

### Review the Software Design to Verify Compliance with Security Requirements and Risk Information (PW.2)

| Task | Today | Open |
| --- | --- | --- |
| PW.2.1 | Automated checks hold parts of the design: the order of the modules ([import_contracts.toml][import-contracts]), the graph and rights of the workflows ([check_ci_workflows.py][ci-guard]) and three rules with proofs about their model ([Formal verification](formal-verification.md)). | [GOVERNANCE.md][governance] names a second reader for signatures, permissions, sandboxing and wire formats only. No public record shows who read a design. |

### Reuse Existing, Well-Secured Software When Feasible Instead of Duplicating Functionality (PW.4)

| Task | Today | Open |
| --- | --- | --- |
| PW.4.1 | The package declares two runtime dependencies ([pyproject.toml][pyproject]) and locks them with hashes ([runtime.txt][runtime-lock]). [CONTRIBUTING.md][contributing] says what to look at before a new dependency comes in. A pull request gets a review of its new dependencies ([dependency-review.yml][dependency-review]). | The rule dates from December 2026. The dependencies that were there before have no written reason. |
| PW.4.2 | Modules such as those for trust and offline verification are the project's own. They pass the same gates as all others, and mutation testing covers them ([mutation_targets.toml][mutation-targets]). | Mutation testing covers the named modules and not the whole package. |
| PW.4.4 | [security.yml][security-workflow] audits every dependency lock on each push and pull request to `main` and every week. [test_repaired_releases.py][repaired] holds releases whose advisories no audit knows. Trivy scans the container image ([docker.yml][docker]). | No advisory of the extension's lock stands under a waiver at present, as the [register][waivers] shows. |

### Create Source Code by Adhering to Secure Coding Practices (PW.5)

| Task | Today | Open |
| --- | --- | --- |
| PW.5.1 | [pyproject.toml][pyproject] sets Ruff, strict MyPy and Bandit. [.semgrep.yml][semgrep] refuses a shell in a subprocess, `eval` and `exec`. [Security](security.md) says how input, processes and files are handled. | The rules come from these tools. No published standard for secure coding is named as their source. |

### Configure the Compilation, Interpreter, and Build Processes to Improve Executable Security (PW.6)

| Task | Today | Open |
| --- | --- | --- |
| PW.6.1 | The package is Python without compiled code of its own. One fuzzing build uses AddressSanitizer ([clusterfuzzlite.yml][clusterfuzzlite]). The Windows part of the editor extension is compiled from a [source with digests][koffi-source]. | The named compiler options of the Windows part make it reproducible. None is named that hinders an attack, and what its source sets by itself has not been examined. |
| PW.6.2 | Interpreter versions and build tools are pinned in the workflows and locks. A warning in a test is an error ([pyproject.toml][pyproject]). The container compiles its modules with checked hashes ([Dockerfile][dockerfile]). Two builds of a release have to agree byte for byte ([build-release.yml][build-release]). | No page tells an operator which interpreter options to use with `rigor`. |

### Review and/or Analyze Human-Readable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements (PW.7)

| Task | Today | Open |
| --- | --- | --- |
| PW.7.1 | [CONTRIBUTING.md][contributing] asks the maintainer to read the complete diff and names the changes that need a second reader. [VALIDATION.md][validation-matrix] names the analysis of every change. | [GOVERNANCE.md][governance] speaks of review tiers and does not describe them. |
| PW.7.2 | Bandit and Semgrep read `src` and `tools` ([security.yml][security-workflow]). CodeQL reads the Python code ([codeql.yml][codeql]). RigorFoundry audits itself ([code-scanning.yml][code-scanning]). | CodeQL does not read the TypeScript of the editor extension or the workflows. The repository keeps no record of a person's review. |

### Test Executable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements (PW.8)

| Task | Today | Open |
| --- | --- | --- |
| PW.8.1 | [CI testing](ci-testing.md), [Fuzzing](fuzzing.md) and [Validation](validation.md) say which kinds of test run: examples, properties, fuzzing, mutation, types at run time and other dependency versions. | No test by an outside party is recorded. |
| PW.8.2 | The tests run on three Python versions ([ci-tests.yml][ci-tests]), and coverage has a floor ([pyproject.toml][pyproject]). Fuzzing runs on each change and every week ([fuzz.yml][fuzz]). A counterexample of a property test becomes a named test before its repair is accepted. | The fuzz targets reach four parsers. Other parsers have examples and properties only. |

### Configure Software to Have Secure Settings by Default (PW.9)

| Task | Today | Open |
| --- | --- | --- |
| PW.9.1 | A scan does not change the audited repository. Native commands need `--allow-native-audits` and then run in a sandbox without a network ([Security](security.md)). The container runs as a user without root rights ([Dockerfile][dockerfile]). | No text calls these defaults a baseline or lists every setting that touches security. |
| PW.9.2 | The defaults are in the code. [Configuration](configuration.md) and [CLI](cli.md) describe the settings, and a new policy starts in observe mode ([First repository](getting-started.md)). | The settings stand on several pages. No page is written for an administrator. |

## Respond to Vulnerabilities (RV)

### Identify and Confirm Vulnerabilities on an Ongoing Basis (RV.1)

| Task | Today | Open |
| --- | --- | --- |
| RV.1.1 | [SECURITY.md][security-policy] names two private ways to report. The weekly run of [security.yml][security-workflow] reads the public advisories for every lock. A weekly run also asks the repository of every locked package ([upstream-advisories.yml][upstream-advisories]). | A package without a repository on GitHub is only named. An advisory on the website of a project is found only when somebody reads it. |
| RV.1.2 | CodeQL, fuzzing and mutation testing run every week without a change ([codeql.yml][codeql], [fuzz.yml][fuzz], [mutation.yml][mutation]). | They read `main`. No schedule scans the files or the image of a published release again. |
| RV.1.3 | [SECURITY.md][security-policy] describes the supported versions and the coordinated disclosure. [SECURITY-INSIGHTS.yml][insights] says the same for machines. | No time is promised for an answer or a repair, and one person handles every report. |

### Assess, Prioritize, and Remediate Vulnerabilities (RV.2)

| Task | Today | Open |
| --- | --- | --- |
| RV.2.1 | An entry in the [advisory register][advisories] needs CVSS v3.1 and v4.0 and the decision of CISA's SSVC table. [build_release_csaf.py][csaf] refuses a wrong one. | The register is empty, so no vulnerability has gone through it yet. |
| RV.2.2 | A known vulnerability of a component without a reviewed analysis stops a release ([build_release_vex.py][vex]). Releases after 1.0.0 will publish each repaired vulnerability of RigorFoundry as a CSAF document. | No time limits by severity are set. No release has used these steps yet. |

### Analyze Vulnerabilities to Identify Their Root Causes (RV.3)

| Task | Today | Open |
| --- | --- | --- |
| RV.3.1 | The [changelog][changelog] describes a repaired fault and what changed. | No form or rule asks for the root cause of a vulnerability. |
| RV.3.2 | Nothing. | Root causes are not collected, so nobody can compare them over time. |
| RV.3.3 | Some repairs became rules that hold everywhere: [.semgrep.yml][semgrep], [test_repaired_releases.py][repaired], and the refusal of unknown fields in the records of the [strict parsers](validation.md). | The search for similar faults is no written step of a repair. |
| RV.3.4 | A failed hosted run is repaired before anything else is published ([CONTRIBUTING.md][contributing]). | No written step asks, after a vulnerability, which gate should have found it. |

[action-pins]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_action_pins.py
[advisories]: https://github.com/anulum/rigor-foundry/blob/main/.github/security-advisories.json
[build-release]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/build-release.yml
[capture]: https://github.com/anulum/rigor-foundry/blob/main/tools/capture_release_facts.py
[changelog]: https://github.com/anulum/rigor-foundry/blob/main/CHANGELOG.md
[ci]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/ci.yml
[ci-guard]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_ci_workflows.py
[ci-inventory]: https://github.com/anulum/rigor-foundry/blob/main/.github/ci-workflows.json
[ci-quality]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/ci-quality.yml
[ci-tests]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/ci-tests.yml
[clusterfuzzlite]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/clusterfuzzlite.yml
[code-scanning]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/code-scanning.yml
[codeowners]: https://github.com/anulum/rigor-foundry/blob/main/.github/CODEOWNERS
[codeql]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/codeql.yml
[contributing]: https://github.com/anulum/rigor-foundry/blob/main/CONTRIBUTING.md
[csaf]: https://github.com/anulum/rigor-foundry/blob/main/tools/build_release_csaf.py
[dependabot]: https://github.com/anulum/rigor-foundry/blob/main/.github/dependabot.yml
[dependency-review]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/dependency-review.yml
[devcontainer]: https://github.com/anulum/rigor-foundry/blob/main/.devcontainer/devcontainer.json
[docker]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/docker.yml
[dockerfile]: https://github.com/anulum/rigor-foundry/blob/main/Dockerfile
[docs-workflow]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/docs.yml
[editor-package]: https://github.com/anulum/rigor-foundry/blob/main/editors/vscode/package.json
[fuzz]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/fuzz.yml
[governance]: https://github.com/anulum/rigor-foundry/blob/main/GOVERNANCE.md
[hardening]: https://github.com/anulum/rigor-foundry/blob/main/tools/workflow_hardening.py
[import-contracts]: https://github.com/anulum/rigor-foundry/blob/main/tools/import_contracts.toml
[insights]: https://github.com/anulum/rigor-foundry/blob/main/SECURITY-INSIGHTS.yml
[issue-9]: https://github.com/anulum/RIGOR-FOUNDRY/issues/9
[koffi-source]: https://github.com/anulum/rigor-foundry/blob/main/editors/vscode/native/koffi-source.json
[lint-pins]: https://github.com/anulum/rigor-foundry/blob/main/tools/lint_executables.py
[maintainers]: https://github.com/anulum/rigor-foundry/blob/main/MAINTAINERS.md
[mutation]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/mutation.yml
[mutation-targets]: https://github.com/anulum/rigor-foundry/blob/main/tools/mutation_targets.toml
[publish]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/publish.yml
[pyproject]: https://github.com/anulum/rigor-foundry/blob/main/pyproject.toml
[release]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/release.yml
[release-crate]: https://github.com/anulum/rigor-foundry/blob/main/tools/build_release_crate.py
[repaired]: https://github.com/anulum/rigor-foundry/blob/main/tests/test_repaired_releases.py
[residuals]: https://github.com/anulum/rigor-foundry/blob/main/coverage-residuals.json
[runtime-lock]: https://github.com/anulum/rigor-foundry/blob/main/requirements/runtime.txt
[sbom]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/sbom.yml
[secrets]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_secrets.py
[security-policy]: https://github.com/anulum/rigor-foundry/blob/main/SECURITY.md
[security-workflow]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/security.yml
[semgrep]: https://github.com/anulum/rigor-foundry/blob/main/.semgrep.yml
[signers]: https://github.com/anulum/rigor-foundry/blob/main/.github/allowed_signers
[trust]: https://github.com/anulum/rigor-foundry/blob/main/src/rigor_foundry/trust.py
[upstream-advisories]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/upstream-advisories.yml
[validation-matrix]: https://github.com/anulum/rigor-foundry/blob/main/VALIDATION.md
[vex]: https://github.com/anulum/rigor-foundry/blob/main/tools/build_release_vex.py
[waivers]: https://github.com/anulum/rigor-foundry/blob/main/.github/dependency-waivers.json
[zenodo]: https://github.com/anulum/rigor-foundry/blob/main/.zenodo.json
