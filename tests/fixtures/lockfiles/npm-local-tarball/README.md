<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Apache License 2.0; see LICENSE. -->
<!-- © Concepts 1996–2026 Miroslav Šotek. All rights reserved. -->
<!-- © Code 2020–2026 Miroslav Šotek. All rights reserved. -->
<!-- ORCID: 0009-0009-3560-0851 -->
<!-- Contact: www.anulum.li | protoscience@anulum.li -->
<!-- RigorFoundry — npm local tarball fixtures -->

# npm local tarball fixtures

Node 22.23.3 and npm 11.21.3 produced these project-owned examples offline
with lifecycle scripts disabled. Run the [fixture generator](../generate-npm-local-tarball.sh)
with a new output directory, the pinned Node executable and the pinned
npm CLI script. Two full generation runs produced identical files.

The lockfile gzip members preserve npm's JSON for package-lock versions 1,
2 and 3 and a shrinkwrap with a resolved path and no version field.
In each consumer directory, the original archive is reachable at
`../tarballs/local example.tgz`. The v2 lock records its SHA-512 integrity
in both entry tables.

| Archive | SHA-256 |
| --- | --- |
| `original.tgz` | `56bd9440eeadf9e1fb2389143d2f9334bdd3a6f6d4fe3eaaa9b3ff0799012493` |
| `rebuilt.tgz` | `786a31b0b9c6e74a3c34125043ed429d9e86be859dbe5f5927b87042e3d3baff` |

The rebuilt archive is an ordinary npm pack of the same package with
different source bytes. Tests use each archive as opaque bytes.
