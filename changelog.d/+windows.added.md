<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The package runs on Windows x64: the first setup, the scan, the review records, the gate and
  SARIF. Release 1.0.0 ended there at its start, because it needed the POSIX module `fcntl`.
  - What needs the Linux sandbox or a POSIX file lock is refused there with a message: native
    adapters, the execution of an import and the durable records for the Cyber Resilience Act.
  - CI runs the tests of the Windows parts on Python 3.11, 3.12 and 3.13.
- The VS Code extension has a package for Windows x64 beside the one for Linux. It holds every
  process that a scan starts and ends all of them with the scan. The packages come from a
  verified build, as [the page on the extension](https://github.com/anulum/rigor-foundry/blob/main/docs/vscode-integration.md) says.
