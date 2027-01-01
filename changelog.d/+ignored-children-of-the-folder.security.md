<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2027 Miroslav Šotek. All rights reserved.
© Code 2020–2027 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- The development tools of the VS Code extension use glob 15.0.21, which ends
  GHSA-wrmj-w8jm-xw4g (low): with `includeChildMatches: false` a match of the start folder itself
  left its children in the result, or dropped matches outside it. None of these tools sets that
  option. Neither the extension nor the Python package contains glob.
