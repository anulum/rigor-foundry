# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the private keys of an operator
"""Load real private keys, and refuse every file that is not a private, stable and plain key."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from hang_guard import HANG_GUARD_SECONDS
from test_conformance_signing import pem

from rigor_foundry.operator_keys import (
    MAX_PRIVATE_KEY_BYTES,
    load_ed25519_private_key,
    load_ml_dsa_65_private_key,
)

Private = Ed25519PrivateKey | MLDSA65PrivateKey
Load = Callable[..., Private]
KINDS = pytest.mark.parametrize(
    ("load", "generate", "name"),
    [
        (load_ed25519_private_key, Ed25519PrivateKey.generate, "Ed25519"),
        (load_ml_dsa_65_private_key, MLDSA65PrivateKey.generate, "ML-DSA-65"),
    ],
    ids=["Ed25519", "ML-DSA-65"],
)


@KINDS
def test_a_private_file_gives_its_key(
    tmp_path: Path, load: Load, generate: Callable[[], Private], name: str
) -> None:
    """The loaded key is the written one, and a file of the other kind is refused.

    Parameters
    ----------
    tmp_path : Path
        Where the key files are.
    load : Load
        The function for this kind of key.
    generate : Callable[[], Private]
        Makes a key of this kind.
    name : str
        The name of the kind in a refusal.
    """
    key = generate()
    path = pem(key, tmp_path / "key.pem")
    assert load(path, label="key").private_bytes_raw() == key.private_bytes_raw()
    path.chmod(0o400)
    assert load(path, label="key").private_bytes_raw() == key.private_bytes_raw()
    other = Ed25519PrivateKey if name == "ML-DSA-65" else MLDSA65PrivateKey
    with pytest.raises(ValueError, match=f"^key must be {name}$"):
        load(pem(other.generate(), tmp_path / "other.pem"), label="key")


@KINDS
@pytest.mark.parametrize("mode", [0o640, 0o620, 0o610, 0o604, 0o602, 0o601])
def test_a_key_that_others_can_reach_is_refused(
    tmp_path: Path, load: Load, generate: Callable[[], Private], name: str, mode: int
) -> None:
    """One permission of the group or of others is enough, whatever the file holds.

    Parameters
    ----------
    tmp_path : Path
        Where the key file is.
    load : Load
        The function for this kind of key.
    generate : Callable[[], Private]
        Makes a key of this kind.
    name : str
        The name of the kind, which the refusal does not need.
    mode : int
        The permissions of the file.
    """
    path = pem(generate(), tmp_path / f"{name}.pem")
    path.chmod(mode)
    with pytest.raises(ValueError, match=r"^key must not grant group or other permissions$"):
        load(path, label="key")


@KINDS
def test_a_file_that_is_no_plain_key_is_refused(
    tmp_path: Path, load: Load, generate: Callable[[], Private], name: str
) -> None:
    """An encrypted key, a broken one, another text and a file that is too large give no key.

    Parameters
    ----------
    tmp_path : Path
        Where the files are.
    load : Load
        The function for this kind of key.
    generate : Callable[[], Private]
        Makes a key of this kind.
    name : str
        The name of the kind in a refusal.
    """
    path = tmp_path / "file.pem"
    encrypt = ("genpkey", "-algorithm", "ed25519", "-aes256", "-pass", "stdin", "-out", str(path))
    subprocess.run(
        ["/usr/bin/openssl", *encrypt], input=b"word\n", check=True, timeout=HANG_GUARD_SECONDS
    )
    path.chmod(0o600)
    assert path.read_bytes().startswith(b"-----BEGIN ENCRYPTED ")
    words = f"^key must be unencrypted {name} PEM$"
    with pytest.raises(ValueError, match=words):
        load(path, label="key")
    pem(generate(), path)
    path.write_bytes(path.read_bytes()[:-60])
    with pytest.raises(ValueError, match=words):
        load(path, label="key")
    path.write_bytes(b" " * MAX_PRIVATE_KEY_BYTES)
    with pytest.raises(ValueError, match=words):
        load(path, label="key")
    path.write_bytes(b" " * (MAX_PRIVATE_KEY_BYTES + 1))
    assert MAX_PRIVATE_KEY_BYTES == 16_384
    with pytest.raises(ValueError, match="key exceeds the 16384-byte import limit"):
        load(path, label="key")


def test_a_key_file_that_changes_while_it_is_loaded_is_refused(tmp_path: Path) -> None:
    """The time of the file changes after the first look and before the program opens it."""
    path = pem(Ed25519PrivateKey.generate(), tmp_path / "key.pem")
    program = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "from rigor_foundry.operator_keys import load_ed25519_private_key\n"
        "path = Path(sys.argv[1])\n"
        "def change(event, arguments):\n"
        "    if event == 'open' and str(arguments[0]).endswith('key.pem'):\n"
        "        os.utime(path, (1, 1))\n"
        "load_ed25519_private_key(path, label='key')\n"
        "sys.addaudithook(change)\n"
        "try:\n"
        "    load_ed25519_private_key(path, label='key')\n"
        "except ValueError as error:\n"
        "    print(error)\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", program, str(path)],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert (completed.returncode, completed.stderr) == (0, "")
    assert completed.stdout == "key changed while being loaded\n"
