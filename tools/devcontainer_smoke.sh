#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — set the development container up on the committed files and use it

# Reads the variables and the setup command from devcontainer.json, so what an editor runs is
# what runs here. The files come from the current commit; nothing of the host is mounted.
set -euo pipefail

image="${1:?usage: devcontainer_smoke.sh IMAGE}"
configuration=.devcontainer/devcontainer.json
python="$(jq --exit-status --raw-output .containerEnv.PYTHON "${configuration}")"
setup="$(jq --exit-status --raw-output .postCreateCommand "${configuration}")"

git archive --format=tar HEAD | docker run --rm --interactive --env "PYTHON=${python}" "${image}" \
  bash -euo pipefail -c "
    mkdir ~/work && cd ~/work && tar --extract
    ${setup}
    make lint typecheck
    \"\$PYTHON\" -m rigor_foundry --version
  "
