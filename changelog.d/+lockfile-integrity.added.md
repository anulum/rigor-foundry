<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased change
-->

- `rigor scan` and the new command `rigor lockfile-integrity` (provisional) read every tracked
  lockfile and say how the content of each entry is pinned: by a digest, by a full commit, by a
  path inside the repository, or not at all.
  - They read the lockfiles of npm (versions 1 to 3), Yarn 1 and later, pnpm, Cargo (v1 to v4), Go
    with its workspaces, Poetry, Pipenv and PEP 751 `pylock.toml`. Each kind is read as its own
    tool reads it, and the test files come from real releases of these tools.
  - Missing, weak and malformed digests, moving references to a repository, another origin than the
    declared registry, and paths out of the repository become candidates (`SC004` to `SC010`,
    `SC012`). A lockfile that cannot be read is refused by name (`SC003`) and never looks clean.
  - `SC011` compares the manifest that a Poetry or Pipenv lockfile records with the tracked one, and
    `SC013` compares the files of local npm and Python archives with their digests.
  - The rules are in maturity probation. [Their page](https://github.com/anulum/rigor-foundry/blob/main/docs/lockfile-integrity-rules.md) states every
    limit.
