#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Repository policy scan in an isolated process
set -euo pipefail

# systemd can leave out an isolation that it cannot set up, without a word. So the scan looks
# for itself before it reads a file: the only interface is lo, and the workspace is read-only.
interfaces=$(sed -n '3,$s/^ *\([^:]*\):.*/\1/p' /proc/self/net/dev)
if [[ "$interfaces" != lo ]]; then
    printf '%s\n' 'The policy scan has a network. Start it as docs/security.md says.' >&2
    exit 2
fi
if [[ -w . ]]; then
    printf '%s\n' 'The policy scan can write to the workspace. Start it as docs/security.md says.' >&2
    exit 2
fi
exec bash "${BASH_SOURCE[0]%/*}/run_semgrep.sh" scan --error --metrics off --config .semgrep.yml src tools
