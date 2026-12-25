# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — workflows of a release for the tests
"""Write the workflows of a release that is built, signed and called in one repository."""

from __future__ import annotations

PIN = "a" * 40
EXACT = "      id-token: write\n      attestations: write\n      contents: read\n"
EXTENDED = EXACT + "      actions: read\n      artifact-metadata: write\n"

BUILD_RELEASE = f"""on:
  workflow_call:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{PIN}
      - run: python -m build && cd dist && sha256sum -- * > ../SHA256SUMS
      - uses: actions/upload-artifact@{PIN}
        with:
          name: dist
          path: dist/
  sign:
    needs: build
    runs-on: ubuntu-24.04
    permissions:
{EXACT}    steps:
      - uses: step-security/harden-runner@{PIN}
        with:
          egress-policy: audit
      - uses: actions/download-artifact@{PIN}
        with:
          name: dist
          path: dist
      - name: Compare the files with their list
        working-directory: dist
        run: sha256sum --check --strict SHA256SUMS
      - id: provenance
        uses: actions/attest@{PIN}
        with:
          subject-checksums: dist/SHA256SUMS
      - env:
          BUNDLE: ${{{{ steps.provenance.outputs.bundle-path }}}}
        run: |
          mkdir -p bundle
          cp "$BUNDLE" "bundle/demo-${{GITHUB_REF_NAME}}.sigstore.json"
      - uses: actions/upload-artifact@{PIN}
        with:
          name: bundle
          path: bundle/
"""
"""A build workflow of the released repository that holds every condition."""


def changed(*edits: tuple[str, str], text: str = BUILD_RELEASE) -> str:
    """Return a workflow with texts replaced, each of which it holds exactly once."""
    for old, new in edits:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    return text
