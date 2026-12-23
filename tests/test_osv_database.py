# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — offline OSV database snapshot tests
"""Exercise strict manifest parsing and no-follow database projection."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from rigor_foundry.osv_database import (
    MAX_OSV_ARCHIVE_BYTES,
    MAX_OSV_UNCOMPRESSED_BYTES,
    MAX_OSV_ZIP_ENTRIES,
    OSVDatabaseArchive,
    OSVDatabaseInvalid,
    OSVDatabaseManifest,
    OSVDatabaseUnavailable,
    materialise_osv_database,
)


def _archive(*, name: str = "OSV-TEST.json", payload: bytes | None = None) -> bytes:
    """Return one deterministic ZIP archive containing an OSV-shaped record."""
    body = (
        payload
        or json.dumps(
            {
                "id": "OSV-TEST-1",
                "modified": "2026-07-19T00:00:00Z",
                "published": "2026-07-19T00:00:00Z",
                "affected": [],
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
    )
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo(name, date_time=(2026, 7, 19, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, body)
    return output.getvalue()


def _archive_of(names: list[str]) -> bytes:
    """Return a stored ZIP archive with one small JSON member per name."""
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in names:
            archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 7, 19, 0, 0, 0)), b"{}")
    return output.getvalue()


def _crowded_archive(count: int) -> bytes:
    """Return a real archive with ``count`` small JSON members."""
    return _archive_of([f"OSV-{index}.json" for index in range(count)])


def _declaring(payload: bytes, size: int) -> bytes:
    """Return the archive with every central directory entry declaring ``size`` bytes.

    Only the uncompressed-size field of each central directory header (offset 24
    from the header's signature) changes, so the archive still opens and lists its
    members, as a crafted archive from a hostile mirror would.
    """
    edited = bytearray(payload)
    start = 0
    while (start := edited.find(b"PK\x01\x02", start)) != -1:
        edited[start + 24 : start + 28] = size.to_bytes(4, "little")
        start += 4
    return bytes(edited)


def _manifest(payload: bytes, ecosystem: str = "PyPI") -> OSVDatabaseManifest:
    """Build one exact single-archive manifest."""
    return OSVDatabaseManifest.build(
        (
            OSVDatabaseArchive(
                ecosystem=ecosystem,
                archive_sha256=hashlib.sha256(payload).hexdigest(),
                archive_bytes=len(payload),
            ),
        )
    )


def _write_source(
    root: Path, ecosystem: str, payload: bytes, *, folder: str = "osv-scalibr"
) -> Path:
    """Write the official OSV cache layout under one private test root."""
    source = root / "source"
    archive = source / folder / ecosystem / "all.zip"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(payload)
    return source


@pytest.mark.parametrize("folder", ["osv-scalibr", "osv-scanner"])
def test_manifest_round_trip_and_verified_projection(tmp_path: Path, folder: str) -> None:
    """Exact archive bytes produce a read-only projected database and stable digest.

    Parameters
    ----------
    tmp_path : Path
        Private folder for the cache and the projection.
    folder : str
        The cache folder of OSV-Scanner from 2.5 on, and the one of earlier releases.
    """
    payload = _archive()
    manifest = _manifest(payload)
    encoded = json.dumps(manifest.to_dict(), sort_keys=True).encode()

    parsed = OSVDatabaseManifest.from_bytes(encoded)
    source = _write_source(tmp_path, "PyPI", payload, folder=folder)
    destination = tmp_path / "destination"

    assert materialise_osv_database(parsed, source, destination) == manifest.database_digest
    for name in ("osv-scalibr", "osv-scanner"):
        projected = destination / name / "PyPI" / "all.zip"
        assert projected.read_bytes() == payload
        assert projected.stat().st_mode & 0o222 == 0


def test_the_current_cache_folder_wins_and_never_falls_back(tmp_path: Path) -> None:
    """A wrong archive in the current folder is refused although the earlier one would fit."""
    payload = _archive()
    source = _write_source(tmp_path, "PyPI", payload, folder="osv-scanner")
    _write_source(tmp_path, "PyPI", payload + b"changed")
    with pytest.raises(OSVDatabaseInvalid, match="does not match manifest: osv-scalibr/"):
        materialise_osv_database(_manifest(payload), source, tmp_path / "changed-output")

    current = source / "osv-scalibr"
    shutil.rmtree(current)
    for target in ("osv-scanner", "absent"):
        current.symlink_to(target, target_is_directory=True)
        with pytest.raises(OSVDatabaseUnavailable, match="unavailable: osv-scalibr/"):
            materialise_osv_database(_manifest(payload), source, tmp_path / "linked-output")
        current.unlink()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"implicit": True}, "fields do not match"),
        ({"schema_version": "9.0"}, "schema version"),
        ({"database_digest": "0" * 64}, "digest does not match"),
    ],
)
def test_manifest_parser_rejects_changed_fields(change: dict[str, object], message: str) -> None:
    """Imported manifests cannot add fields, change schemas, or rewrite identity."""
    document = {**_manifest(_archive()).to_dict(), **change}
    with pytest.raises(ValueError, match=message):
        OSVDatabaseManifest.from_bytes(json.dumps(document).encode())


def test_manifest_bounds_order_and_strict_json_are_fail_closed() -> None:
    """Unsafe ecosystems, duplicate order, empty sets, and ambiguous JSON fail."""
    payload = _archive()
    valid = OSVDatabaseArchive("PyPI", hashlib.sha256(payload).hexdigest(), len(payload))
    with pytest.raises(OSVDatabaseInvalid, match="archive count"):
        OSVDatabaseManifest.build(())
    with pytest.raises(OSVDatabaseInvalid, match="sorted and unique"):
        OSVDatabaseManifest.build((valid, valid))
    for document, message in (
        (b'{"schema_version":"1.0","schema_version":"1.0"}', "duplicate"),
        (b'{"schema_version":NaN}', "non-finite"),
        (b"\xff", "strict UTF-8"),
        (b"[]", "must be an object"),
    ):
        with pytest.raises(ValueError, match=message):
            OSVDatabaseManifest.from_bytes(document)

    manifest_document = _manifest(payload).to_dict()
    archives = manifest_document["archives"]
    assert isinstance(archives, list) and isinstance(archives[0], dict)
    archives[0]["ecosystem"] = "../PyPI"
    manifest_document["database_digest"] = "0" * 64
    with pytest.raises(OSVDatabaseInvalid, match="unsafe"):
        OSVDatabaseManifest.from_bytes(json.dumps(manifest_document).encode())


def test_manifest_archive_and_aggregate_bounds_are_fail_closed() -> None:
    """Archive fields, digests, per-file sizes, and aggregate sizes are bounded."""
    payload = _archive()
    archive = OSVDatabaseArchive("PyPI", hashlib.sha256(payload).hexdigest(), len(payload))
    for changed, message in (
        ({**archive.to_dict(), "extra": True}, "fields do not match"),
        ({**archive.to_dict(), "archive_sha256": "A" * 64}, "lowercase SHA-256"),
        ({**archive.to_dict(), "archive_bytes": MAX_OSV_ARCHIVE_BYTES + 1}, "profile bound"),
    ):
        with pytest.raises(OSVDatabaseInvalid, match=message):
            OSVDatabaseArchive.from_dict(changed, 0)

    oversized = tuple(
        OSVDatabaseArchive(
            ecosystem=f"Ecosystem{index}",
            archive_sha256="0" * 64,
            archive_bytes=MAX_OSV_ARCHIVE_BYTES,
        )
        for index in range(5)
    )
    with pytest.raises(OSVDatabaseInvalid, match="aggregate byte bound"):
        OSVDatabaseManifest.build(oversized)
    with pytest.raises(OSVDatabaseInvalid, match="unsafe"):
        OSVDatabaseManifest.build(
            (
                OSVDatabaseArchive(
                    ecosystem="../unsafe",
                    archive_sha256="0" * 64,
                    archive_bytes=1,
                ),
            )
        )

    document = _manifest(payload).to_dict()
    document["archives"] = "not-an-array"
    with pytest.raises(OSVDatabaseInvalid, match="must be an array"):
        OSVDatabaseManifest.from_bytes(json.dumps(document).encode())


def test_projection_rejects_missing_changed_and_linked_archives(tmp_path: Path) -> None:
    """Missing bytes, content mutation, and hard-link aliases cannot enter evidence."""
    payload = _archive()
    manifest = _manifest(payload)
    absent = tmp_path / "absent"
    absent.mkdir()
    with pytest.raises(OSVDatabaseUnavailable, match="archive is unavailable: osv-scalibr/"):
        materialise_osv_database(manifest, absent, tmp_path / "missing-output")

    source = _write_source(tmp_path, "PyPI", payload + b"changed")
    with pytest.raises(OSVDatabaseInvalid, match="does not match manifest"):
        materialise_osv_database(manifest, source, tmp_path / "changed-output")

    archive = source / "osv-scalibr" / "PyPI" / "all.zip"
    archive.write_bytes(payload)
    alias = archive.with_name("alias.zip")
    os.link(archive, alias)
    with pytest.raises(OSVDatabaseUnavailable, match="archive is unavailable"):
        materialise_osv_database(manifest, source, tmp_path / "linked-output")


@pytest.mark.parametrize(
    "name",
    ["../escape.json", "/absolute.json", "folder\\escape.json", "plain.txt", "folder/"],
)
def test_projection_rejects_unsafe_or_non_advisory_zip_members(tmp_path: Path, name: str) -> None:
    """Archive traversal, non-JSON members, and directories are never projected."""
    payload = _archive(name=name)
    source = _write_source(tmp_path, "PyPI", payload)
    with pytest.raises(OSVDatabaseInvalid, match="member is unsafe"):
        materialise_osv_database(_manifest(payload), source, tmp_path / "output")


def test_projection_rejects_malformed_empty_and_oversized_zip_data(tmp_path: Path) -> None:
    """Malformed, empty, over-count, tiny, and over-expanded archives fail closed."""
    empty = io.BytesIO()
    with zipfile.ZipFile(empty, "w"):
        pass
    for payload, message in (
        (b"not-a-zip", "archive is invalid"),
        (empty.getvalue(), "entry count"),
    ):
        source = _write_source(tmp_path / hashlib.sha256(payload).hexdigest(), "PyPI", payload)
        with pytest.raises(OSVDatabaseInvalid, match=message):
            materialise_osv_database(_manifest(payload), source, tmp_path / "invalid-output")

    tiny = _archive(payload=b"x")
    source = _write_source(tmp_path / "tiny", "PyPI", tiny)
    with pytest.raises(OSVDatabaseInvalid, match="member is unsafe"):
        materialise_osv_database(_manifest(tiny), source, tmp_path / "tiny-output")

    crowded = _crowded_archive(MAX_OSV_ZIP_ENTRIES + 1)
    source = _write_source(tmp_path / "count", "PyPI", crowded)
    with pytest.raises(OSVDatabaseInvalid, match="entry count"):
        materialise_osv_database(_manifest(crowded), source, tmp_path / "count-output")

    # A hostile archive: its central directory declares two members of just over
    # 2 GiB each, more than 4 GiB together, while it holds a few bytes. The bound
    # is judged on the declared sizes, before anything is inflated.
    declared = 2**31 + 1
    assert 2 * declared > MAX_OSV_UNCOMPRESSED_BYTES
    hostile = _declaring(_archive_of(["a.json", "b.json"]), declared)
    assert [item.file_size for item in zipfile.ZipFile(io.BytesIO(hostile)).infolist()] == [
        declared,
        declared,
    ]
    source = _write_source(tmp_path / "expanded", "PyPI", hostile)
    with pytest.raises(OSVDatabaseInvalid, match="expands beyond"):
        materialise_osv_database(_manifest(hostile), source, tmp_path / "expanded-output")


def test_projection_refuses_a_real_archive_over_its_byte_bound(tmp_path: Path) -> None:
    """An archive one byte over its bound is refused before any projection is made.

    The cached archive is extended in place to ``MAX_OSV_ARCHIVE_BYTES + 1``
    bytes as a sparse file, so the real reader streams it without holding it
    and reports that it exceeds the bound.
    """
    payload = _archive()
    source = _write_source(tmp_path, "PyPI", payload)
    with (source / "osv-scalibr" / "PyPI" / "all.zip").open("r+b") as handle:
        handle.truncate(MAX_OSV_ARCHIVE_BYTES + 1)
    output = tmp_path / "oversized-output"
    with pytest.raises(OSVDatabaseInvalid, match="exceeds its byte bound"):
        materialise_osv_database(_manifest(payload), source, output)
    assert not output.exists()


# Projects one verified snapshot with the kernel's file-size limit below the
# archive, so the projection write fails with EFBIG; SIGXFSZ is ignored and the
# limit is lifted again before the child reports.
_PROJECT_UNDER_FILE_SIZE_LIMIT = """
import resource
import signal
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[3])
from test_osv_database import _archive, _manifest

from rigor_foundry.osv_database import materialise_osv_database

signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
resource.setrlimit(resource.RLIMIT_FSIZE, (16, hard))
try:
    materialise_osv_database(_manifest(_archive()), Path(sys.argv[1]), Path(sys.argv[2]))
    outcome = "projected"
except OSError as exc:
    outcome = f"{type(exc).__name__}|{exc.errno}"
finally:
    resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
print(outcome)
"""


def test_projection_write_failure_removes_the_partial_projection(tmp_path: Path) -> None:
    """A projection write the kernel refuses leaves no partial projection behind.

    The projection runs in a child whose file-size limit (16 bytes) is below the
    verified archive, so the real write fails with ``EFBIG`` after the
    projection's directories exist, and the real cleanup removes them.
    """
    source = _write_source(tmp_path, "PyPI", _archive())
    output = tmp_path / "write-output"
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            _PROJECT_UNDER_FILE_SIZE_LIMIT,
            str(source),
            str(output),
            str(Path(__file__).parent),
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == f"OSError|{errno.EFBIG}"
    assert not output.exists()


def test_projection_requires_an_absolute_cache_root(tmp_path: Path) -> None:
    """Relative cache roots cannot make execution depend on the caller's cwd."""
    with pytest.raises(OSVDatabaseInvalid, match="must be absolute"):
        materialise_osv_database(_manifest(_archive()), Path("relative"), tmp_path / "out")
    with pytest.raises(OSVDatabaseUnavailable, match="cache root is unavailable"):
        materialise_osv_database(
            _manifest(_archive()),
            tmp_path / "does-not-exist",
            tmp_path / "out",
        )
    payload = _archive()
    source = _write_source(tmp_path, "PyPI", payload)
    occupied = tmp_path / "occupied"
    occupied.mkdir()
    with pytest.raises(OSVDatabaseInvalid, match="destination already exists"):
        materialise_osv_database(_manifest(payload), source, occupied)
