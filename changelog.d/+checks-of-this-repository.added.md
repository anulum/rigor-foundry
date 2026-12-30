<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- New checks hold this repository to more rules, in CI, in the local preflight and partly as commit
  hooks. `CONTRIBUTING.md` and `docs/validation.md` describe them.
  - **Code:** basedpyright reads the types beside MyPy. deptry compares the imports with the declared
    packages, import-linter holds five contracts about the direction of imports, and Vulture's
    findings need a reason each. A function has a cyclomatic complexity of at most 10; the older
    functions above it have their own ceilings, which may only fall. pydoclint compares the
    docstrings with the signatures in the same way.
  - **Text:** Typos and British English, every link of the Markdown pages, and the form of every
    YAML, Markdown and TOML file.
  - **Programs beside the package:** ShellCheck, Hadolint and Actionlint read every script,
    container definition and workflow.
  - **Records:** every dependency lock is compared with its input files. The decisions about large
    files and about code without coverage are compared with the files as they are.
  - A warning in a test is an error, unless the test says that it expects it.
- `python -m tools.preflight` runs every static check of the hosted quality job, read from its
  workflow. A hosted command without a decision stops it.
- CI divides the tests of each interpreter by the durations that the last successful run on `main`
  recorded, and joins the coverage of all parts before it judges it.
- A dependency review runs on every pull request and refuses a new dependency with a known
  vulnerability. Every workflow job first hardens its runner.
- `SECURITY-INSIGHTS.yml` states the facts about the security of the project in the form of OpenSSF
  Security Insights 2.2.0. A test holds each value to a file of the repository.
- `codemeta.json` describes the software in CodeMeta 4.0, with the supported Python versions, the
  direct dependencies and the places for documentation and reports. A check holds its version,
  licence and repository to `pyproject.toml`.
- [The threat model](https://github.com/anulum/rigor-foundry/blob/main/docs/THREAT_MODEL.md) names
  the assets, the trust boundaries, the control that answers each threat and the risks that stay.
- `MAINTAINERS.md` names the maintainer, and `docs/llms.txt` lists every page of the documentation
  for language models.
