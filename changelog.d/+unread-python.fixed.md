<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- A Python source file that the running interpreter does not parse is reported as
  `GV002-unscanned-tracked-code`, at the line that the parser names. Only tests had such a
  candidate (`TA009`); for every other file the scan said nothing, although no rule had read it.
- One file can no longer end the scan of a repository: code that is nested too deeply for the
  parser is such a candidate too, and a chain of some hundred calls or some hundred `elif`
  branches is read by every rule. On Python 3.11 it no longer depends on the calls around the
  parser whether such a file is read.
- The rule pack is `rigor-foundry/1.34.0`. It also holds the extended `SN002` of this release.
