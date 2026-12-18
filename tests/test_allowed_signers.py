# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — committed commit signers

"""Check the committed allowed signers with ssh-keygen's own verification.

The file must name exactly the owner's workstation key, valid until the switch, and
the Synapse-issued shared key, valid from its issue. A real signature made with the
shared key over a fixed message is verified against the committed file, inside and
outside the key's validity window, so the file is checked as git checks a commit.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SIGNERS = ROOT / ".github" / "allowed_signers"
MESSAGE = b"RigorFoundry allowed signers fixture\n"
# Made once with `ssh-keygen -Y sign -n git` and the shared key rigor-foundry-git-2026-12-18.
SHARED_KEY_SIGNATURE = """\
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgDzSkvGZBWm/M8bZAuo/J4SMecQ
MyjphHfJPmPmsMjxEAAAADZ2l0AAAAAAAAAAZzaGE1MTIAAABTAAAAC3NzaC1lZDI1NTE5
AAAAQIDYnrTu6WWEF0hyfJqlZ0HtKZVR+r6xdY1F0O5tfUFY+ujujx3mLDO6xWWvzRnTA0
/ul7Ee4dwYN/fPzxRU1wc=
-----END SSH SIGNATURE-----
"""
EXPECTED = {
    "ANULUM-WORKSTATION": (
        'namespaces="git",valid-before="20261218155345Z"',
        "SHA256:3Z8QgNRoRzoJ8J+doiSLkdO4DHPlbBpb8K5c1EdX5Hs",
    ),
    "RIGOR-FOUNDRY": (
        'namespaces="git",valid-after="20261218152614Z"',
        "SHA256:CgCoGvl8VVuv7EiolR476h4H8Aoklq4UoZ3pBNRS680",
    ),
}


def _verify(
    principal: str, tmp_path: Path, verify_time: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Verify the fixed shared-key signature against the committed signers.

    Parameters
    ----------
    principal : str
        The signer identity to verify as.
    tmp_path : Path
        Owned directory for the signature file.
    verify_time : str | None
        A UTC time to verify at, or None for now.

    Returns
    -------
    subprocess.CompletedProcess[str]
        ssh-keygen's result.
    """
    signature = tmp_path / "message.sig"
    signature.write_text(SHARED_KEY_SIGNATURE, encoding="ascii")
    command = ["ssh-keygen", "-Y", "verify", "-f", str(SIGNERS), "-I", principal]
    command += ["-n", "git", "-s", str(signature)]
    if verify_time is not None:
        command.append(f"-Overify-time={verify_time}")
    return subprocess.run(
        command, input=MESSAGE.decode("ascii"), capture_output=True, text=True, check=False
    )


def test_the_file_names_exactly_the_two_signers_and_their_windows() -> None:
    """Each principal carries its pinned options and its pinned key fingerprint."""
    found: dict[str, tuple[str, str]] = {}
    for line in SIGNERS.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        principal, options, key_type, key = line.split(" ")
        assert key_type == "ssh-ed25519"
        fingerprint = subprocess.run(
            ["ssh-keygen", "-lf", "-"],
            input=f"{key_type} {key}\n",
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()[1]
        assert principal not in found
        found[principal] = (options, fingerprint)
    assert found == EXPECTED


def test_a_shared_key_signature_verifies_as_rigor_foundry(tmp_path: Path) -> None:
    """The committed file accepts a real shared-key signature for its principal only.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the signature file.
    """
    accepted = _verify("RIGOR-FOUNDRY", tmp_path)
    assert accepted.returncode == 0, accepted.stderr
    assert 'Good "git" signature for RIGOR-FOUNDRY' in accepted.stdout
    assert EXPECTED["RIGOR-FOUNDRY"][1] in accepted.stdout
    refused = _verify("ANULUM-WORKSTATION", tmp_path)
    assert refused.returncode != 0


@pytest.mark.parametrize(
    ("verify_time", "valid"),
    [("20261218152500Z", False), ("20261218152700Z", True), ("20271218000000Z", True)],
)
def test_the_shared_key_is_valid_only_from_its_issue(
    tmp_path: Path, verify_time: str, valid: bool
) -> None:
    """A signature dated before the shared key was issued is refused.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the signature file.
    verify_time : str
        The UTC time the signature is checked at.
    valid : bool
        Whether the key is valid then.
    """
    result = _verify("RIGOR-FOUNDRY", tmp_path, verify_time)
    assert (result.returncode == 0) is valid, result.stderr
