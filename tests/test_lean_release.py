# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the pin of the Lean release
"""Hold the pin of the Lean release to the version that the proofs name."""

from __future__ import annotations

import pytest

from tools._repository import ROOT
from tools.lean_release import LEAN_SHA256, LEAN_URL, LEAN_VERSION, main


def test_the_command_prints_the_pinned_address_and_digest(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Each field is one line, for a substitution in the shell."""
    assert (main(["url"]), capsys.readouterr().out) == (0, LEAN_URL + "\n")
    assert (main(["sha256"]), capsys.readouterr().out) == (0, LEAN_SHA256 + "\n")
    assert len(bytes.fromhex(LEAN_SHA256)) == 32


def test_an_unknown_field_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    """The command refuses a field that the pin does not define."""
    with pytest.raises(SystemExit, match="2"):
        main(["md5"])
    assert "invalid choice: 'md5'" in capsys.readouterr().err


def test_elan_and_the_workflow_use_the_same_release() -> None:
    """The file that elan reads names the version whose archive is pinned."""
    named = (ROOT / "formal" / "lean" / "lean-toolchain").read_text(encoding="utf-8")
    assert named == f"leanprover/lean4:v{LEAN_VERSION}\n"
    assert LEAN_URL.count(LEAN_VERSION) == 2
