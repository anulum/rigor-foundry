<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — the project beside the FAIR principles for research software
-->

# FAIR4RS principles map

This page sets RigorFoundry beside the FAIR Principles for Research Software (FAIR4RS):
findable, accessible, interoperable and reusable. It is a working record of what is there and
what is missing. It is **not** a certification, an attestation, or a claim of compliance, and
nobody outside the project has reviewed it.

| Source | Edition (verified at source on 2026-12-28) |
| --- | --- |
| Chue Hong, N. P., et al., FAIR Principles for Research Software (FAIR4RS Principles) | Version 1.0, 24 May 2022, CC BY 4.0 ([doi.org](https://doi.org/10.15497/RDA00068)) |

RigorFoundry audits repositories of every kind and is not made for one field of research.
The principles are a measure here of how well somebody can find it, obtain it and build on
it. The source calls them aspirational and sets no levels.

## How to read the map

- Each line is one of the 17 numbered principles. The second column names its subject in our
  words; the wording stands in the publication.
- **Today** says what the branch `main` holds, with the file that shows it.
- **Open** says what is missing or what the repository cannot show.
- The newest release is 1.0.0. Where a line says what "releases after 1.0.0" will do, the
  workflow is in place and no release has used it yet.

## Findable

| Principle | Subject | Today | Open |
| --- | --- | --- | --- |
| F1. | A unique and lasting identifier | The package has one name in the [Python Package Index][pypi], `pkg:pypi/rigor-foundry`. | The project has no DOI or other identifier that is made to outlast its host. |
| F1.1. | Identifiers of the parts | Every rule and every command has a name of its own ([rule catalogue](rule-catalogue.md), [CLI](cli.md)). The stable names of the Python package stay within a major version ([Public API stability](api-stability.md)). | These names are unique inside RigorFoundry and not outside it. |
| F1.2. | Identifiers of the versions | Each release has a version number and a tag. A release after 1.0.0 will carry a lifecycle document that joins it to the versions before it ([build_release_cle.py][cle]). | A version has no DOI. |
| F2. | Rich metadata | [CITATION.cff][citation], [codemeta.json][codemeta], [.zenodo.json][zenodo] and [pyproject.toml][pyproject] describe the project for machines. [check_metadata.py][metadata-guard] refuses a version, licence or address that differs between them. | `codemeta.json` follows CodeMeta 2.0, and the newest edition is 4.0. It names no programming language and no dependency. |
| F3. | The metadata name the software | `CITATION.cff` and `codemeta.json` hold the address of the repository. | `.zenodo.json` does not hold it. Without a lasting identifier (F1) no file can name one. |
| F4. | The metadata can be searched | GitHub reads `CITATION.cff`, and the package index shows the fields of `pyproject.toml`. | No registry of research software lists the project. |

## Accessible

| Principle | Subject | Today | Open |
| --- | --- | --- | --- |
| A1. | The identifier leads to the software | `pip` installs the package by its name over HTTPS. Git reads the source over HTTPS, and a container registry serves the image ([Validation](validation.md)). | A release does not lead to an archive outside GitHub and the package index. |
| A1.1. | An open and free protocol | HTTPS and Git are open, and free tools exist for both. | Nothing is known to be missing. |
| A1.2. | Sign-in where it is needed | Nobody has to sign in to read or install the software. | A report of a fault needs an account at GitHub or a message to the address in [SECURITY.md][security-policy]. |
| A2. | The metadata outlast the software | Nothing. | The metadata stand in the repository and at the package index, together with the software. `.zenodo.json` is ready for an archive, and no archived release is named. |

## Interoperable

| Principle | Subject | Today | Open |
| --- | --- | --- | --- |
| I1. | Data in the formats of the community | Findings leave as [SARIF](sarif.md) and control results as [OSCAL](compliance-maps.md). Signed statements use in-toto and DSSE ([Attempt statements](attempt-statements.md)), and the inventory of a release is CycloneDX. | The report, the policy and the other records have a format of RigorFoundry. The pages describe it in words, and no JSON Schema is published for it. |
| I2. | References to other things | [cwe_mapping.json][cwe] joins rules to entries of CWE and names the edition and the digest of the list it was made from. The [compliance maps](compliance-maps.md) name each standard with its edition and address. | Not every rule has such an entry. |

## Reusable

| Principle | Subject | Today | Open |
| --- | --- | --- | --- |
| R1. | Many accurate attributes | Keywords stand in every metadata file, and `pyproject.toml` has classifiers. A page of its own describes each part ([Architecture](architecture.md)). | The classifier still says "Pre-Alpha", which does not fit a stable release. The keywords of `pyproject.toml` and `CITATION.cff` differ. |
| R1.1. | A clear licence | [LICENSE][licence] holds the text of Apache-2.0. Some modules have the second licence that the [README][readme] names. The header of a file or [REUSE.toml][reuse] says which one the file has, with an identifier of SPDX. | `.zenodo.json` names Apache-2.0 alone. |
| R1.2. | Where the software comes from | The Git history and the [changelog][changelog] say what changed, and [CONTRIBUTORS.md][contributors] who works on it. A release after 1.0.0 will carry a signed provenance for every file ([build-release.yml][build-release]). | The history holds commits without a signature. |
| R2. | References to other software | [runtime.txt][runtime-lock] names every package that the program needs without its extras, with version and digests. A release carries a CycloneDX inventory of them ([Validation](validation.md)). | The metadata files of F2 do not name the dependencies, apart from `pyproject.toml`. |
| R3. | Standards of the community | The project ships as a wheel and as a source archive. Ruff and strict MyPy check the source ([pyproject.toml][pyproject]), and [check_accessibility.py][accessibility] checks the built documentation against WCAG 2.2 A and AA. | No community of research software has reviewed it. |

How the project is developed is the subject of the
[NIST SSDF practice map](ssdf-practice-map.md).

[accessibility]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_accessibility.py
[build-release]: https://github.com/anulum/rigor-foundry/blob/main/.github/workflows/build-release.yml
[changelog]: https://github.com/anulum/rigor-foundry/blob/main/CHANGELOG.md
[citation]: https://github.com/anulum/rigor-foundry/blob/main/CITATION.cff
[cle]: https://github.com/anulum/rigor-foundry/blob/main/tools/build_release_cle.py
[codemeta]: https://github.com/anulum/rigor-foundry/blob/main/codemeta.json
[contributors]: https://github.com/anulum/rigor-foundry/blob/main/CONTRIBUTORS.md
[cwe]: https://github.com/anulum/rigor-foundry/blob/main/src/rigor_foundry/cwe_mapping.json
[licence]: https://github.com/anulum/rigor-foundry/blob/main/LICENSE
[metadata-guard]: https://github.com/anulum/rigor-foundry/blob/main/tools/check_metadata.py
[pypi]: https://pypi.org/project/rigor-foundry/
[pyproject]: https://github.com/anulum/rigor-foundry/blob/main/pyproject.toml
[readme]: https://github.com/anulum/rigor-foundry/blob/main/README.md
[reuse]: https://github.com/anulum/rigor-foundry/blob/main/REUSE.toml
[runtime-lock]: https://github.com/anulum/rigor-foundry/blob/main/requirements/runtime.txt
[security-policy]: https://github.com/anulum/rigor-foundry/blob/main/SECURITY.md
[zenodo]: https://github.com/anulum/rigor-foundry/blob/main/.zenodo.json
