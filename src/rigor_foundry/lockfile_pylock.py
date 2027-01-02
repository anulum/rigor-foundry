# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — PEP 751 pylock.toml classification
"""Classify every package of a PEP 751 ``pylock.toml``.

The standard is ``pylock-toml.rst`` (packaging.python.org); pip 25.1 and 26.3, uv 0.13.10, PDM
2.29.7 and Pipenv 2026.12.1 wrote the fixtures here. ``lock-version`` must be the string ``"1.0"``,
and ``created-by`` is required. Each ``[[packages]]`` table is an entry at its header line, keyed
``name`` or ``name@version``, with ``#2``, ``#3`` … for a repeat. Markers and groups are not read.

A package names one source: ``vcs``, ``directory``, ``archive``, or ``sdist`` with ``wheels``.
Two sources refuse the file, as an installer must refuse them; none is an unknown form.

- ``sdist`` and ``wheels`` pin only when every listed file has an accepted hash: the installer
  picks one file per platform, so a file without one weakens some install.
- ``archive`` pins by its hashes. Its ``path`` decides when given, as the standard says, read
  from the lock file's directory; a ``file:`` URL alone names one machine's absolute path, so it
  escapes the repository, and its hashes are still read.
- ``directory`` is local, and escapes outside the repository.
- ``vcs`` pins by a 40- or 64-hex ``commit-id``; a ``vcs.path`` checkout is local.

A hash table's keys are ``hashlib`` names. Accepted: ``sha256``, ``sha384``, ``sha512``,
``sha3_256``, ``sha3_384``, ``sha3_512``, ``blake2b`` (64 bytes) and ``blake2s`` (32 bytes), each
as lowercase hex of its fixed length. ``md5`` and ``sha1`` are weak, anywhere in the table. Any
other name, ``sha224``, ``sha3_224`` and the ``shake`` names included, is malformed and noted.

The origin is the ``index`` host when given, otherwise the file URL's host; a file host other
than the index host is noted, with no finding. A repository scan compares declared local archive
hashes against its inventory. ``[tool.*]``, ``size``, ``upload-time`` and
``attestation-identities`` are not read.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Final

from .lockfile_archive import ArchiveCheck, LocalArchiveDigests, unverified_archive_notes
from .lockfile_digests import (
    DIGEST_BYTES,
    DigestReading,
    combine_readings,
    missing_digest,
    read_hex_digest,
)
from .lockfile_forms import (
    artifact_entry,
    local_entry,
    path_escapes,
    unknown_entry,
    url_parts,
    vcs_entry,
)
from .lockfile_model import EntryFinding, LockedEntry, LockfileRefusal
from .lockfile_toml import load_document, tables, text_field
from .toml_documents import parse_toml

LOCK_VERSION: Final = "1.0"
_WEAK: Final = frozenset({"md5", "sha1"})
_SOURCES: Final = ("vcs", "directory", "archive")
# A line shaped like an array-of-tables header, and one shaped like a key assignment. Each key is
# then read by the TOML parser, so a quoted or escaped spelling of "packages" counts as the same name.
_TABLE_ARRAY: Final = re.compile(
    r"^[ \t]*\[\[(?P<key>[^\n]*?)\]\][ \t]*(?:#[^\n]*)?$", re.MULTILINE
)
_ASSIGNMENT: Final = re.compile(r"^[ \t]*(?P<key>[^=\n\[]+?)[ \t]*=", re.MULTILINE)
_TABLE_LINE: Final = re.compile(r"^[ \t]*\[", re.MULTILINE)
# A hash name a note can carry: printable ASCII without whitespace, as every hashlib name is.
_HASH_NAME: Final = re.compile(r"[!-~]+")


@dataclass(frozen=True)
class PylockLockfile:
    """One classified ``pylock.toml``.

    Parameters
    ----------
    entries : tuple[LockedEntry, ...]
        The entries, ordered by line, then key.
    """

    entries: tuple[LockedEntry, ...]


@dataclass(frozen=True)
class _Hashes:
    """The reading of one ``hashes`` table, and what any one hash in it adds."""

    reading: DigestReading
    findings: frozenset[EntryFinding]
    unrecognised: frozenset[str]


def _hashes(value: object) -> _Hashes:
    """Read one ``hashes`` table by its ``hashlib`` names."""
    if not isinstance(value, dict):
        return _Hashes(DigestReading(algorithms=(), malformed_tokens=1), frozenset(), frozenset())
    if not value:
        return _Hashes(missing_digest(), frozenset(), frozenset())
    readings = []
    unrecognised = set()
    weak = False
    for algorithm, digest in value.items():
        if not _HASH_NAME.fullmatch(algorithm):
            raise LockfileRefusal("unparseable")
        if algorithm not in DIGEST_BYTES or not isinstance(digest, str):
            if algorithm not in DIGEST_BYTES:
                unrecognised.add(algorithm)
            readings.append(DigestReading(algorithms=(), malformed_tokens=1))
            continue
        reading = read_hex_digest(algorithm, digest)
        weak = weak or (algorithm in _WEAK and not reading.malformed_tokens)
        readings.append(reading)
    findings: frozenset[EntryFinding] = frozenset({"weak-digest"}) if weak else frozenset()
    return _Hashes(combine_readings(readings), findings, frozenset(unrecognised))


def _host(url: str | None) -> str | None:
    """Return a URL's host, or ``None``."""
    return None if url is None else url_parts(url).hostname


def _is_file_url(url: str) -> bool:
    """Return whether a URL names a local file by its absolute path."""
    return url_parts(url).scheme.lower() == "file"


def _files(package: dict[str, object]) -> list[dict[str, object]]:
    """Return the ``sdist`` and every wheel of a package, refusing a malformed listing."""
    files: list[dict[str, object]] = []
    sdist = package.get("sdist")
    if sdist is not None:
        if not isinstance(sdist, dict):
            raise LockfileRefusal("unparseable")
        files.append(sdist)
    if "wheels" in package:
        files.extend(tables(package["wheels"]))
    return files


def _notes(
    hashes: list[_Hashes], extra: tuple[tuple[str, str], ...] = ()
) -> tuple[tuple[str, str], ...]:
    """Return the notes of an artifact entry, ordered by name."""
    unrecognised = sorted(set().union(*(item.unrecognised for item in hashes)))
    named = (("unrecognised_algorithm", " ".join(unrecognised)),) if unrecognised else ()
    return tuple(sorted((*extra, *named)))


def _local_archive_check(
    archives: LocalArchiveDigests | None, lock_dir: str, path: str, hashes: object
) -> ArchiveCheck:
    """Compare the declared hashes of one path when an inventory is available."""
    if archives is None or not isinstance(hashes, dict):
        return ArchiveCheck()
    return archives.check(
        lock_dir,
        path,
        (
            (algorithm, digest)
            for algorithm, digest in hashes.items()
            if isinstance(algorithm, str) and isinstance(digest, str)
        ),
    )


def _file_entry(
    key: str,
    line: int,
    package: dict[str, object],
    lock_dir: str,
    archives: LocalArchiveDigests | None,
) -> LockedEntry:
    """Classify an ``sdist`` and its wheels: pinned only when every file has an accepted hash.

    Each file's own findings count, so one file without an accepted hash leaves the entry
    unpinned even beside files that have one. A file is local by its ``path``, read from the lock
    file's directory, and a ``file:`` URL alone escapes, as for an archive.
    """
    files = _files(package)
    if not files:
        raise LockfileRefusal("unparseable")
    index = text_field(package, "index")
    findings: set[EntryFinding] = set()
    hashes = []
    unavailable: set[str] = set()
    hosts: set[str] = set()
    local = False
    for item in files:
        read = _hashes(item.get("hashes"))
        hashes.append(read)
        findings.update(read.findings, read.reading.findings)
        url, path = text_field(item, "url"), text_field(item, "path")
        if path is None and url is None:
            raise LockfileRefusal("unparseable")
        if path is not None or (url is not None and _is_file_url(url)):
            local = True
            if path is None or path_escapes(lock_dir, path):
                findings.add("path-escape")
            else:
                check = _local_archive_check(archives, lock_dir, path, item.get("hashes"))
                unavailable.update(check.unverified)
                if check.mismatch:
                    findings.add("digest-mismatch")
        else:
            host = _host(url)
            if host is not None:
                hosts.add(host)
    if index is not None:
        origin = _host(index)
    elif local:
        origin = "local"
    else:
        origin = min(hosts, default=None)
    other = sorted(host for host in hosts if host != origin) if index is not None else []
    extra = (("file_host", " ".join(other)),) if other else ()
    reading = combine_readings(read.reading for read in hashes)
    notes = _notes(hashes, (*extra, *unverified_archive_notes(unavailable)))
    return artifact_entry(key, line, reading, origin, findings, notes=notes)


def _archive_entry(
    key: str,
    line: int,
    archive: dict[str, object],
    lock_dir: str,
    archives: LocalArchiveDigests | None,
) -> LockedEntry:
    """Classify an ``archive``: its ``path`` decides, and a ``file:`` URL alone escapes."""
    read = _hashes(archive.get("hashes"))
    findings: set[EntryFinding] = set(read.findings)
    url, path = text_field(archive, "url"), text_field(archive, "path")
    extra: tuple[tuple[str, str], ...] = ()
    if path is not None:
        origin: str | None = "local"
        if path_escapes(lock_dir, path):
            findings.add("path-escape")
        else:
            check = _local_archive_check(archives, lock_dir, path, archive.get("hashes"))
            extra = unverified_archive_notes(check.unverified)
            if check.mismatch:
                findings.add("digest-mismatch")
        if url is not None and _is_file_url(url):
            extra = (*extra, ("file_url", url))
    elif url is None:
        raise LockfileRefusal("unparseable")
    elif _is_file_url(url):
        origin = "local"
        findings.add("path-escape")
    else:
        origin = _host(url)
    return artifact_entry(key, line, read.reading, origin, findings, notes=_notes([read], extra))


def _vcs_entry(key: str, line: int, vcs: dict[str, object], lock_dir: str) -> LockedEntry:
    """Classify a ``vcs`` source by its full commit; a local checkout is local."""
    url, path = text_field(vcs, "url"), text_field(vcs, "path")
    commit = text_field(vcs, "commit-id") or ""
    revision = text_field(vcs, "requested-revision")
    notes = (("requested_revision", revision),) if revision else ()
    if path is not None:
        return local_entry(key, line, lock_dir, path, notes=notes)
    if url is None:
        raise LockfileRefusal("unparseable")
    # The commit replaces any fragment the URL carries, such as pip's #egg=, so that it is read.
    base = url.partition("#")[0]
    return vcs_entry(key, line, f"{base}#{commit}", DigestReading((), 0), notes=notes)


def _directory_entry(
    key: str, line: int, directory: dict[str, object], lock_dir: str
) -> LockedEntry:
    """Classify a ``directory`` source: local, or escaping the repository."""
    path = text_field(directory, "path")
    if path is None:
        raise LockfileRefusal("unparseable")
    editable = directory.get("editable")
    notes = (("editable", "true" if editable else "false"),) if isinstance(editable, bool) else ()
    return local_entry(key, line, lock_dir, path, notes=notes)


def _classify(
    key: str,
    line: int,
    package: dict[str, object],
    lock_dir: str,
    archives: LocalArchiveDigests | None,
) -> LockedEntry:
    """Classify one package by its one source."""
    named = [source for source in _SOURCES if source in package]
    files = "sdist" in package or "wheels" in package
    if len(named) + files > 1:
        raise LockfileRefusal("conflicting-entries")
    if files:
        return _file_entry(key, line, package, lock_dir, archives)
    if not named:
        return unknown_entry(key, line)
    source = package[named[0]]
    if not isinstance(source, dict):
        raise LockfileRefusal("unparseable")
    if named[0] == "vcs":
        return _vcs_entry(key, line, source, lock_dir)
    if named[0] == "directory":
        return _directory_entry(key, line, source, lock_dir)
    return _archive_entry(key, line, source, lock_dir, archives)


def _names_packages(snippet: str, parsed: object) -> bool:
    """Return whether a one-line TOML snippet parses to ``parsed``, the ``packages`` key."""
    try:
        return parse_toml(snippet) == parsed
    except ValueError:
        return False


def _lines(text: str, count: int) -> list[int]:
    """Return each package's line: its ``[[packages]]`` header, or the inline array's line.

    Every header-shaped line that names ``packages``, in any TOML spelling, is counted, so a header
    inside a multi-line string leaves the count unequal and the file is refused. Without headers,
    exactly one ``packages =`` line must stand before the first table.
    """
    headers = [
        text.count("\n", 0, match.start()) + 1
        for match in _TABLE_ARRAY.finditer(text)
        if _names_packages(f"[[{match['key']}]]\n", {"packages": [{}]})
    ]
    if len(headers) == count:
        return headers
    if headers:
        raise LockfileRefusal("unparseable")
    first_table = _TABLE_LINE.search(text)
    top = text if first_table is None else text[: first_table.start()]
    inline = [
        match
        for match in _ASSIGNMENT.finditer(top)
        if _names_packages(f"{match['key']} = 0\n", {"packages": 0})
    ]
    if len(inline) != 1:
        raise LockfileRefusal("unparseable")
    return [text.count("\n", 0, inline[0].start()) + 1] * count


def _keys(packages: list[dict[str, object]]) -> list[str]:
    """Return ``name`` or ``name@version``, with ``#n`` for the n-th listing of one key."""
    seen: Counter[str] = Counter()
    keys = []
    for package in packages:
        name = text_field(package, "name")
        if not name:
            raise LockfileRefusal("unparseable")
        version = text_field(package, "version")
        base = name if version is None else f"{name}@{version}"
        seen[base] += 1
        keys.append(base if seen[base] == 1 else f"{base}#{seen[base]}")
    return keys


def classify_pylock_lockfile(
    text: str, lock_dir: str, *, archives: LocalArchiveDigests | None = None
) -> PylockLockfile:
    """Classify every package of one ``pylock.toml``.

    Parameters
    ----------
    text : str
        The lock file's text.
    lock_dir : str
        The repository-relative POSIX directory holding it; ``""`` for the root.
    archives : LocalArchiveDigests | None
        The optional comparison against the scan's tracked archive bytes.

    Returns
    -------
    PylockLockfile
        The entries, ordered by line, then key.

    Raises
    ------
    LockfileRefusal
        ``missing-version`` or ``unsupported-version`` for ``lock-version``, ``unparseable`` for
        a missing ``created-by`` or a malformed table, and ``conflicting-entries`` for a package
        with two sources.
    """
    document = load_document(text)
    if "lock-version" not in document:
        raise LockfileRefusal("missing-version")
    if document["lock-version"] != LOCK_VERSION:
        raise LockfileRefusal("unsupported-version")
    if not isinstance(document.get("created-by"), str):
        raise LockfileRefusal("unparseable")
    packages = tables(document.get("packages", []))
    lines = _lines(text, len(packages))
    entries = [
        _classify(key, line, package, lock_dir, archives)
        for key, line, package in zip(_keys(packages), lines, packages, strict=True)
    ]
    return PylockLockfile(tuple(sorted(entries, key=lambda entry: (entry.line, entry.key))))
