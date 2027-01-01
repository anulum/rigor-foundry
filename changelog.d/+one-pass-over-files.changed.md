<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor scan` reads and parses each Python file once. Before, every rule family that reads
  Python parsed it again, up to ten times. The report is the same, byte for byte. On this
  repository the scan needs a fifth of the processor time that it needed before.
- A warning of the Python parser about a scanned file, such as an invalid escape, appears once
  in a scan and no longer once for each rule family.
- `rigor_foundry.python_output.print_lines` takes the `SyntaxNodes` of a file instead of its
  tree, and `rigor_foundry.python_architecture_observations.observe_python_architecture` takes
  the shared `SourceFile` instead of the tracked file.
