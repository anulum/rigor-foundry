# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — operator-supplied private keys
"""Load one operator-supplied private key from a bounded, stable, private PEM file.

RigorFoundry never generates, stores or retains signing keys. A command that signs
reads the operator's key file once, checks that no other user can read or write it
and that it did not change while it was read, and keeps the key only in memory.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Final

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from .cra_sbom import read_import_file

MAX_PRIVATE_KEY_BYTES: Final = 16_384


def _identity(status: os.stat_result) -> tuple[int, ...]:
    """Return the fields that change when a file is replaced or rewritten."""
    return (
        status.st_dev,
        status.st_ino,
        status.st_mode,
        status.st_nlink,
        status.st_size,
        status.st_mtime_ns,
        status.st_ctime_ns,
    )


def _load_private_key(path: Path, *, label: str, key_name: str) -> PrivateKeyTypes:
    """Load one unencrypted PEM private key from a private, stable, bounded file."""
    absolute = Path(os.path.abspath(path))
    if os.name != "posix":
        raise RuntimeError(f"{label} is read only where its permissions can be checked")
    before = absolute.stat(follow_symlinks=False)
    if stat.S_IMODE(before.st_mode) & (stat.S_IRWXG | stat.S_IRWXO):
        raise ValueError(f"{label} must not grant group or other permissions")
    payload, _digest = read_import_file(absolute, maximum_bytes=MAX_PRIVATE_KEY_BYTES, label=label)
    if _identity(before) != _identity(absolute.stat(follow_symlinks=False)):
        raise ValueError(f"{label} changed while being loaded")
    try:
        return load_pem_private_key(payload, password=None)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be unencrypted {key_name} PEM") from exc


def load_ed25519_private_key(path: Path, *, label: str) -> Ed25519PrivateKey:
    """Load one operator-supplied Ed25519 private key.

    Parameters
    ----------
    path : pathlib.Path
        The operator's unencrypted PEM key file. It must grant no group or
        other permissions, which only a POSIX system states.
    label : str
        The key's name in refusal messages.

    Returns
    -------
    Ed25519PrivateKey
        The key, held only in memory.

    Raises
    ------
    ValueError
        If the file grants group or other permissions, exceeds the size bound,
        changes while it is read, is not an unencrypted PEM private key, or holds
        another kind of key.
    """
    key = _load_private_key(path, label=label, key_name="Ed25519")
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{label} must be Ed25519")
    return key


def load_ml_dsa_65_private_key(path: Path, *, label: str) -> MLDSA65PrivateKey:
    """Load one operator-supplied ML-DSA-65 private key.

    Parameters
    ----------
    path : pathlib.Path
        The operator's unencrypted PKCS #8 PEM key file. It must grant no group
        or other permissions, which only a POSIX system states.
    label : str
        The key's name in refusal messages.

    Returns
    -------
    MLDSA65PrivateKey
        The key, held only in memory.

    Raises
    ------
    ValueError
        If the file grants group or other permissions, exceeds the size bound,
        changes while it is read, is not an unencrypted PEM private key, or holds
        another kind of key.
    """
    key = _load_private_key(path, label=label, key_name="ML-DSA-65")
    if not isinstance(key, MLDSA65PrivateKey):
        raise ValueError(f"{label} must be ML-DSA-65")
    return key
