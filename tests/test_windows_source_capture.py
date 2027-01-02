# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — source files read and hashed on every system
"""Read and hash real source files on every system.

Windows opens a file through other calls than Linux and macOS. The name of this module
puts it into the native profile, so the same tests run on all three.
"""

from __future__ import annotations

import hashlib
import os
import tracemalloc
from pathlib import Path
from typing import Final

import pytest

from rigor_foundry.source_capture import (
    MAX_SOURCE_BYTES,
    SourceFolders,
    hash_source_file,
    read_source,
    read_source_payload,
)
from rigor_foundry.stable_reads import StableReadError

PAYLOAD: Final = b'{"version":"2.4.1"}'
NOT_REGULAR: Final = "symbolic.json" if os.name == "nt" else "folder"
"""What the system opens before the reader refuses it; the other one it does not open."""


@pytest.mark.parametrize("payload", [b"", b"x" * 65_536])
def test_bounded_source_reads_retain_empty_and_limit_sized_payloads(
    tmp_path: Path, payload: bytes
) -> None:
    """Equal read and buffer ceilings retain the full successful byte domain."""
    source = tmp_path / "source.bin"
    source.write_bytes(payload)
    assert read_source_payload(source, maximum_bytes=65_536) == payload


def test_files_of_several_folders_come_through_one_reader(tmp_path: Path) -> None:
    """Each file gives the same as alone, and one that is too large is refused."""
    names = ("one/first", "one/second", "two/first", "one/first")
    for name in names:
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_bytes(name.encode())
    with SourceFolders() as folders:
        for name in names:
            read = read_source(tmp_path / name, maximum_bytes=10, folders=folders)
            assert read == read_source(tmp_path / name, maximum_bytes=10)
            assert read.payload == name.encode()
        with pytest.raises(ValueError, match="exceeds the configured byte limit"):
            read_source(tmp_path / "one/second", maximum_bytes=9, folders=folders)
    (tmp_path / "one").rename(tmp_path / "three")


@pytest.mark.parametrize("size", [0, 65_536, MAX_SOURCE_BYTES + 1])
def test_a_file_is_hashed_up_to_its_own_limit(tmp_path: Path, size: int) -> None:
    """The limit of a hash includes its last byte and may exceed that of a payload.

    The content is never held: a file of 32 MiB takes less than 4 MiB of memory.

    Parameters
    ----------
    tmp_path : Path
        Holds the file.
    size : int
        The size of the file.
    """
    source = tmp_path / "source.bin"
    source.write_bytes(b"x" * size)
    expected = hashlib.sha256(b"x" * size).hexdigest()
    tracemalloc.start()
    try:
        assert hash_source_file(source, maximum_bytes=max(1, size)) == expected
        assert tracemalloc.get_traced_memory()[1] < 4 * 1024**2
    finally:
        tracemalloc.stop()
    source.write_bytes(b"x" * (max(1, size) + 1))
    with pytest.raises(ValueError, match="source file exceeds the byte limit"):
        hash_source_file(source, maximum_bytes=max(1, size))


def test_the_limit_of_a_read_and_of_a_hash_is_checked(tmp_path: Path) -> None:
    """A limit below one refuses, and a payload has a greatest limit.

    Parameters
    ----------
    tmp_path : Path
        Holds the file.
    """
    source = tmp_path / "source.json"
    source.write_bytes(PAYLOAD)
    assert read_source_payload(source, maximum_bytes=len(PAYLOAD)) == PAYLOAD
    with pytest.raises(ValueError, match="source payload exceeds the configured byte limit"):
        read_source_payload(source, maximum_bytes=len(PAYLOAD) - 1)
    with pytest.raises(ValueError, match="source payload maximum_bytes must be an integer >= 1"):
        read_source_payload(source, maximum_bytes=0)
    with pytest.raises(ValueError, match=f"maximum_bytes must be <= {MAX_SOURCE_BYTES}"):
        read_source_payload(source, maximum_bytes=MAX_SOURCE_BYTES + 1)
    with pytest.raises(ValueError, match="source file maximum_bytes must be an integer >= 1"):
        hash_source_file(source, maximum_bytes=0)


def test_only_one_real_file_with_one_link_is_taken(tmp_path: Path) -> None:
    """A second hard link, a symbolic link, a folder and an absent file refuse.

    Parameters
    ----------
    tmp_path : Path
        Holds the file and its links.
    """
    source = tmp_path / "source.json"
    source.write_bytes(PAYLOAD)
    alias = tmp_path / "alias.json"
    os.link(source, alias)
    (tmp_path / "symbolic.json").symlink_to(source.name)
    (tmp_path / "folder").mkdir()
    refused = dict.fromkeys(("symbolic.json", "folder", "missing"), "inaccessible")
    refused |= {source.name: "multiple-links", NOT_REGULAR: "not-regular-file"}
    for name, reason in refused.items():
        for take in (read_source_payload, hash_source_file):
            with pytest.raises(StableReadError) as raised:
                take(tmp_path / name, maximum_bytes=len(PAYLOAD))
            assert raised.value.reason == reason, name
    alias.unlink()
    assert (
        hash_source_file(source, maximum_bytes=len(PAYLOAD)) == hashlib.sha256(PAYLOAD).hexdigest()
    )
