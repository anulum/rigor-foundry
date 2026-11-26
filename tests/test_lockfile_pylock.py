# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — PEP 751 pylock.toml classification witnesses
"""Witness pylock.toml classification on the files pip, uv, PDM and Pipenv wrote.

See each pylock-* fixture's GENERATED_BY.txt. pip's and PDM's VCS files carry the recorded edit of
their run directory to /fixture, proven by the replay test below. Every failing case is one recorded
edit of a real file, written out in the test using it.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest
from lockfile_repository_support import fixture_text

from rigor_foundry.lockfile_forms import listed_hashes
from rigor_foundry.lockfile_model import LockedEntry, LockfileRefusal
from rigor_foundry.lockfile_pylock import PylockLockfile, classify_pylock_lockfile

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "lockfiles"
SHA256 = "a" * 64
IDNA = '[[packages]]\nname = "idna"\nversion = "3.4"\n'
HEAD = 'lock-version = "1.0"\ncreated-by = "pip"\n\n'


def _text(fixture: str) -> str:
    """Return one stored pylock.toml."""
    return fixture_text(FIXTURES / fixture / "pylock.toml.gz")


def _classify(text: str, lock_dir: str = "") -> PylockLockfile:
    """Classify one pylock.toml text."""
    return classify_pylock_lockfile(text, lock_dir)


def _summary(entry: LockedEntry) -> tuple[str, str, tuple[str, ...], str | None, dict[str, str]]:
    """Return what a witness compares of one entry."""
    return entry.key, entry.entry_class, entry.findings, entry.origin, dict(entry.notes)


def _one(text: str, lock_dir: str = "") -> LockedEntry:
    """Return the single entry of a one-package file."""
    [entry] = _classify(text, lock_dir).entries
    return entry


def _wheel(hashes: str, extra: str = "") -> str:
    """Return a one-package file with one wheel carrying the given ``hashes`` table body."""
    return (
        f"{HEAD}{IDNA}{extra}\n[[packages.wheels]]\n"
        'url = "https://files.pythonhosted.org/idna-3.4-py3-none-any.whl"\n'
        f"hashes = {{ {hashes} }}\n"
    )


Summary = tuple[str, str, tuple[str, ...], str | None, dict[str, str]]
PIP: list[Summary] = [
    ("attrs", "artifact-pinned", (), "files.pythonhosted.org", {}),
    ("idna@3.4", "artifact-pinned", (), "files.pythonhosted.org", {}),
    ("localpkg", "local", (), None, {}),
    ("six@1.16.0", "artifact-pinned", (), "files.pythonhosted.org", {}),
]
PYPI = {"file_host": "files.pythonhosted.org"}


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("pylock-pip-26.3", PIP),
        (
            "pylock-uv-0.13.10-compile",
            [
                ("attrs@22.1.0", "artifact-pinned", (), "files.pythonhosted.org", {}),
                ("idna@3.4", "artifact-pinned", (), "files.pythonhosted.org", {}),
                ("localpkg", "local", (), None, {}),
                ("six@1.16.0", "artifact-pinned", (), "files.pythonhosted.org", {}),
            ],
        ),
        (
            "pylock-uv-0.13.10-export",
            [
                ("attrs@22.1.0", "artifact-pinned", (), "files.pythonhosted.org", {}),
                ("idna@3.4", "artifact-pinned", (), "pypi.org", PYPI),
                ("localpkg", "local", (), None, {"editable": "false"}),
                ("six@1.16.0", "artifact-pinned", (), "pypi.org", PYPI),
            ],
        ),
        (
            "pylock-pdm-2.29.7",
            [
                ("attrs@22.1.0", "artifact-pinned", (), "files.pythonhosted.org", {}),
                ("idna@3.4", "artifact-pinned", (), "files.pythonhosted.org", {}),
                ("localpkg@0.1.0", "local", (), None, {"editable": "false"}),
                ("six@1.16.0", "artifact-pinned", (), "files.pythonhosted.org", {}),
            ],
        ),
        (
            "pylock-pipenv-2026.12.1",
            [
                ("attrs", "artifact-pinned", (), "files.pythonhosted.org", {}),
                ("idna@3.4", "artifact-pinned", (), "pypi.org", PYPI),
                ("localpkg", "local", (), None, {}),
                ("six@1.16.0", "artifact-pinned", (), "pypi.org", PYPI),
            ],
        ),
        (
            # pip writes a file: URL alone for a local file: one machine's absolute path (Q11).
            "pylock-pip-26.3-vcs",
            [
                ("gitlib", "commit-pinned", (), "127.0.0.1", {"requested_revision": "main"}),
                ("idna", "unpinned", ("path-escape",), "local", {}),
                ("toml", "unpinned", ("path-escape",), "local", {}),
            ],
        ),
        (
            # PDM writes path beside the URL: the path decides, and the URL is noted.
            "pylock-pdm-2.29.7-vcs",
            [
                ("gitlib@0.1.0", "commit-pinned", (), "127.0.0.1", {"requested_revision": "main"}),
                (
                    "idna@3.4",
                    "artifact-pinned",
                    (),
                    "local",
                    {"file_url": "file:///fixture/pdm-2.29.7-vcs/vendor/idna-3.4.tar.gz"},
                ),
                (
                    "toml@0.10.2",
                    "artifact-pinned",
                    (),
                    "local",
                    {
                        "file_url": "file:///fixture/pdm-2.29.7-vcs/vendor/"
                        "toml-0.10.2-py2.py3-none-any.whl"
                    },
                ),
            ],
        ),
        (
            # Pipenv's archive hashes are another distribution's: well-formed, so read as pinned.
            "pylock-pipenv-2026.12.1-vcs",
            [
                ("gitlib", "commit-pinned", (), "127.0.0.1", {}),
                ("idna", "artifact-pinned", (), "local", {}),
                ("toml", "artifact-pinned", (), "local", {}),
            ],
        ),
    ],
)
def test_every_real_writer_s_file_is_classified(
    fixture: str, expected: list[tuple[str, str, tuple[str, ...], str | None, dict[str, str]]]
) -> None:
    """The writers' own files: indexes, file hosts, directories, archives and VCS checkouts.

    Parameters
    ----------
    fixture : str
        The stored fixture.
    expected : list[tuple[str, str, tuple[str, ...], str | None, dict[str, str]]]
        Each entry's key, class, findings, origin and notes.
    """
    assert [_summary(entry) for entry in _classify(_text(fixture)).entries] == expected


@pytest.mark.parametrize("fixture", ["pylock-pip-26.3-vcs", "pylock-pdm-2.29.7-vcs"])
def test_the_recorded_run_directory_edit_replays_to_the_original_bytes(fixture: str) -> None:
    """Q12: the stored file is the original with exactly that one substitution, and nothing else.

    Parameters
    ----------
    fixture : str
        A fixture carrying the recorded edit.
    """
    record = (FIXTURES / fixture / "GENERATED_BY.txt").read_text(encoding="utf-8")
    original, stored = re.findall(r"^sha256 ([0-9a-f]{64}) pylock\.toml", record, re.MULTILINE)
    [substitution] = re.findall(r"every occurrence of '([^']+)' replaced by '/fixture'", record)
    data = _text(fixture).encode("utf-8")
    assert hashlib.sha256(data).hexdigest() == stored
    # The original bytes, rebuilt from the committed ones, are proven by their recorded digest.
    rebuilt = data.replace(b"/fixture", substitution.encode())
    assert hashlib.sha256(rebuilt).hexdigest() == original
    # Replaying the recorded substitution on them gives the committed bytes exactly.
    assert rebuilt.replace(substitution.encode(), b"/fixture") == data


def test_the_vcs_commit_is_the_daemon_s_main() -> None:
    """Every writer that locked the Git source recorded the commit the daemon served."""
    record = (FIXTURES / "pylock-pip-26.3-vcs" / "GENERATED_BY.txt").read_text(encoding="utf-8")
    assert "generate-pylock-vcs.sh" in record
    commits = {
        line.split('"')[1]
        for fixture in (
            "pylock-pip-26.3-vcs",
            "pylock-pdm-2.29.7-vcs",
            "pylock-pipenv-2026.12.1-vcs",
        )
        for line in _text(fixture).splitlines()
        if line.startswith("commit-id")
    }
    assert commits == {"53a62e75f52c1d70df6718268e21c8aa31e637a7"}
    uv = (FIXTURES / "pylock-uv-0.13.10-vcs" / "verdict.txt").read_text(encoding="utf-8")
    assert "exit status: 2" in uv and "Unsupported Git URL scheme `git:`" in uv


@pytest.mark.parametrize(
    ("hashes", "entry_class", "findings", "notes"),
    [
        (f'sha256 = "{SHA256}"', "artifact-pinned", (), {}),
        (f'sha3_256 = "{SHA256}"', "artifact-pinned", (), {}),
        (f'blake2b = "{"b" * 128}"', "artifact-pinned", (), {}),
        (f'blake2s = "{SHA256}"', "artifact-pinned", (), {}),
        (f'sha384 = "{"c" * 96}", sha3_512 = "{"d" * 128}"', "artifact-pinned", (), {}),
        # blake2b at 32 bytes is not its fixed hashlib length.
        (f'blake2b = "{SHA256}"', "unpinned", ("malformed-digest",), {}),
        (
            f'shake_128 = "{SHA256}"',
            "unpinned",
            ("malformed-digest",),
            {"unrecognised_algorithm": "shake_128"},
        ),
        (
            f'sha224 = "{"e" * 56}"',
            "unpinned",
            ("malformed-digest",),
            {"unrecognised_algorithm": "sha224"},
        ),
        (
            f'sha256 = "{SHA256}", sha3_224 = "{"e" * 56}"',
            "unpinned",
            ("malformed-digest",),
            {"unrecognised_algorithm": "sha3_224"},
        ),
        # A weak hash anywhere is a way in, beside an accepted one.
        (f'sha256 = "{SHA256}", md5 = "{"f" * 32}"', "unpinned", ("weak-digest",), {}),
        (f'sha1 = "{"f" * 40}"', "unpinned", ("weak-digest",), {}),
        ("", "unpinned", ("missing-digest",), {}),
        (f'sha256 = "{"A" * 64}"', "unpinned", ("malformed-digest",), {}),
        ("sha256 = 5", "unpinned", ("malformed-digest",), {}),
    ],
)
def test_hashes_are_read_by_their_hashlib_names(
    hashes: str, entry_class: str, findings: tuple[str, ...], notes: dict[str, str]
) -> None:
    """Q4: the standard's secure set is accepted at its fixed lengths, md5 and sha1 are weak.

    Parameters
    ----------
    hashes : str
        The body of the wheel's ``hashes`` table.
    entry_class : str
        The entry's class.
    findings : tuple[str, ...]
        Its findings.
    notes : dict[str, str]
        Its notes.
    """
    entry = _one(_wheel(hashes))
    assert (entry.entry_class, entry.findings, dict(entry.notes)) == (entry_class, findings, notes)


def test_the_extended_table_is_for_pylock_only() -> None:
    """Poetry's and Pipenv's hash lists keep their mirrored table: blake2b stays unrecognised."""
    read = listed_hashes([f"blake2b:{'b' * 128}"])
    assert (read.reading.malformed_tokens, dict(read.notes)) == (
        1,
        {"unrecognised_algorithm": "blake2b"},
    )


def test_every_file_of_a_package_needs_an_accepted_hash() -> None:
    """A sha1-only wheel beside a sha256 sdist leaves the package unpinned."""
    text = (
        f'{HEAD}{IDNA}sdist = {{ url = "https://files.pythonhosted.org/idna-3.4.tar.gz", '
        f'hashes = {{ sha256 = "{SHA256}" }} }}\n'
        'wheels = [{ url = "https://files.pythonhosted.org/idna-3.4-py3-none-any.whl", '
        f'hashes = {{ sha1 = "{"f" * 40}" }} }}]\n'
    )
    entry = _one(text)
    assert (entry.entry_class, entry.findings) == ("unpinned", ("weak-digest",))
    unhashed = text.replace(f'hashes = {{ sha1 = "{"f" * 40}" }}', "hashes = {}")
    entry = _one(unhashed)
    assert (entry.entry_class, entry.findings) == ("unpinned", ("missing-digest",))


@pytest.mark.parametrize(
    ("archive", "entry_class", "findings", "origin", "notes"),
    [
        ('{ url = "https://example.org/x.whl"', "artifact-pinned", (), "example.org", {}),
        ('{ path = "vendor/x.whl"', "artifact-pinned", (), "local", {}),
        ('{ path = "../../outside/x.whl"', "unpinned", ("path-escape",), "local", {}),
        ('{ path = "/abs/x.whl"', "unpinned", ("path-escape",), "local", {}),
        # A file: URL alone escapes, with or without a host (Q11).
        ('{ url = "file:///abs/x.whl"', "unpinned", ("path-escape",), "local", {}),
        ('{ url = "file://host/share/x.whl"', "unpinned", ("path-escape",), "local", {}),
        # The path decides beside any URL; only a file: URL is noted.
        (
            '{ path = "vendor/x.whl", url = "file:///abs/x.whl"',
            "artifact-pinned",
            (),
            "local",
            {"file_url": "file:///abs/x.whl"},
        ),
        (
            '{ path = "vendor/x.whl", url = "https://example.org/x.whl"',
            "artifact-pinned",
            (),
            "local",
            {},
        ),
    ],
)
def test_an_archive_is_decided_by_its_path_and_a_file_url_alone_escapes(
    archive: str,
    entry_class: str,
    findings: tuple[str, ...],
    origin: str | None,
    notes: dict[str, str],
) -> None:
    """Q4, Q7 and Q11 on one archive.

    Parameters
    ----------
    archive : str
        The archive table, without its hashes and closing brace.
    entry_class : str
        The entry's class.
    findings : tuple[str, ...]
        Its findings.
    origin : str | None
        Its origin.
    notes : dict[str, str]
        Its notes.
    """
    text = f'{HEAD}{IDNA}archive = {archive}, hashes = {{ sha256 = "{SHA256}" }} }}\n'
    entry = _one(text)
    assert (entry.entry_class, entry.findings, entry.origin, dict(entry.notes)) == (
        entry_class,
        findings,
        origin,
        notes,
    )


@pytest.mark.parametrize(
    ("wheels", "entry_class", "findings", "origin"),
    [
        ('[{ path = "vendor/x.whl"', "artifact-pinned", (), "local"),
        ('[{ path = "../../x.whl"', "unpinned", ("path-escape",), "local"),
        ('[{ url = "file:///abs/x.whl"', "unpinned", ("path-escape",), "local"),
    ],
)
def test_local_wheels_are_read_like_local_archives(
    wheels: str, entry_class: str, findings: tuple[str, ...], origin: str
) -> None:
    """A wheel by path is local, and escapes outside the repository or as a file: URL.

    Parameters
    ----------
    wheels : str
        The wheels array, without its hashes and closing brackets.
    entry_class : str
        The entry's class.
    findings : tuple[str, ...]
        Its findings.
    origin : str
        Its origin.
    """
    text = f'{HEAD}{IDNA}wheels = {wheels}, hashes = {{ sha256 = "{SHA256}" }} }}]\n'
    entry = _one(text)
    assert (entry.entry_class, entry.findings, entry.origin) == (entry_class, findings, origin)


def test_an_sdist_alone_and_a_url_without_a_host() -> None:
    """An sdist with no wheels pins by itself; a relative URL names no host, so no origin."""
    sdist = _one(
        f'{HEAD}{IDNA}sdist = {{ url = "https://files.pythonhosted.org/idna-3.4.tar.gz", '
        f'hashes = {{ sha256 = "{SHA256}" }} }}\n'
    )
    assert (sdist.entry_class, sdist.origin) == ("artifact-pinned", "files.pythonhosted.org")
    hostless = _one(
        f'{HEAD}{IDNA}wheels = [{{ url = "idna-3.4-py3-none-any.whl", hashes = {{ sha256 = "{SHA256}" }} }}]\n'
    )
    assert (hostless.entry_class, hostless.origin) == ("artifact-pinned", None)


def test_an_index_host_shared_by_the_files_is_not_noted() -> None:
    """The file host is noted only when it differs from the index host."""
    entry = _one(
        _wheel(f'sha256 = "{SHA256}"', 'index = "https://files.pythonhosted.org/simple"\n')
    )
    assert (entry.origin, dict(entry.notes)) == ("files.pythonhosted.org", {})


@pytest.mark.parametrize(
    ("vcs", "entry_class", "findings", "notes"),
    [
        (f'url = "https://example.org/r.git", commit-id = "{"1" * 64}"', "commit-pinned", (), {}),
        ('url = "https://example.org/r.git"', "unpinned", ("floating-ref",), {}),
        (
            'url = "https://example.org/r.git", commit-id = "abc1234", requested-revision = "v1"',
            "unpinned",
            ("floating-ref",),
            {"requested_revision": "v1"},
        ),
        # A fragment of the URL's own, such as pip's #egg=, does not hide the commit.
        (
            f'url = "https://example.org/r.git#egg=r", commit-id = "{"1" * 40}"',
            "commit-pinned",
            (),
            {},
        ),
        (f'path = "checkouts/r", commit-id = "{"1" * 40}"', "local", (), {}),
        (f'path = "../../r", commit-id = "{"1" * 40}"', "unpinned", ("path-escape",), {}),
    ],
)
def test_a_vcs_source_pins_by_its_full_commit_and_a_local_checkout_is_local(
    vcs: str, entry_class: str, findings: tuple[str, ...], notes: dict[str, str]
) -> None:
    """Q4 and Q6: a 40- or 64-hex commit-id pins; vcs.path is read under Q7's rules.

    Parameters
    ----------
    vcs : str
        The vcs table's body after ``type``.
    entry_class : str
        The entry's class.
    findings : tuple[str, ...]
        Its findings.
    notes : dict[str, str]
        Its notes.
    """
    entry = _one(f'{HEAD}[[packages]]\nname = "r"\nvcs = {{ type = "git", {vcs} }}\n')
    assert (entry.entry_class, entry.findings, dict(entry.notes)) == (entry_class, findings, notes)


def test_directories_and_repeats() -> None:
    """A directory outside escapes; a repeated package gets its ordinal; no source is unknown."""
    text = (
        f'{HEAD}[[packages]]\nname = "a"\ndirectory = {{ path = "../../outside" }}\n\n'
        '[[packages]]\nname = "b"\nversion = "1"\nmarker = "os_name == \'nt\'"\n'
        'directory = { path = "b", editable = true }\n\n'
        '[[packages]]\nname = "b"\nversion = "1"\nmarker = "os_name != \'nt\'"\n'
        'directory = { path = "b2" }\n\n[[packages]]\nname = "c"\n'
    )
    assert [_summary(entry) for entry in _classify(text).entries] == [
        ("a", "unpinned", ("path-escape",), None, {}),
        ("b@1", "local", (), None, {"editable": "true"}),
        ("b@1#2", "local", (), None, {}),
        ("c", "unclassified", ("unknown-form",), None, {}),
    ]
    assert [entry.line for entry in _classify(text).entries] == [4, 8, 14, 20]


def test_an_inline_packages_array_stands_at_its_line() -> None:
    """Without [[packages]] headers, every package stands at the line of the packages key."""
    text = f'{HEAD}packages = [{{ name = "a", directory = {{ path = "a" }} }}, {{ name = "b" }}]\n'
    assert [(entry.key, entry.line) for entry in _classify(text).entries] == [("a", 4), ("b", 4)]
    quoted = f'{HEAD}"packages" = [{{ name = "a", directory = {{ path = "a" }} }}]\n[tool.x]\npackages = 1\n'
    assert [(entry.key, entry.line) for entry in _classify(quoted).entries] == [("a", 4)]


def test_a_header_shaped_line_that_is_no_toml_key_is_not_counted() -> None:
    """A string line such as ``[[not a key]]`` names no table, so the real header still places."""
    text = f'{HEAD}note = """\n[[not a key]]\n"""\n\n[[packages]]\nname = "a"\ndirectory = {{ path = "a" }}\n'
    assert [(entry.key, entry.line) for entry in _classify(text).entries] == [("a", 8)]


def test_every_spelling_of_a_packages_header_places_its_package() -> None:
    """Bare, quoted, literal, spaced and escaped headers each stand at their own line."""
    text = (
        f'{HEAD}[[packages]]\nname = "a"\ndirectory = {{ path = "a" }}\n\n'
        '[["packages"]]\nname = "b"\ndirectory = { path = "b" }\n\n'
        '[[ \'packages\' ]] # literal\nname = "c"\ndirectory = { path = "c" }\n\n'
        '[["\\u0070ackages"]]\nname = "d"\ndirectory = { path = "d" }\n'
    )
    assert [(entry.key, entry.line) for entry in _classify(text).entries] == [
        ("a", 4),
        ("b", 8),
        ("c", 12),
        ("d", 16),
    ]


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ('created-by = "pip"\n', "missing-version"),
        ('lock-version = "1.1"\ncreated-by = "pip"\n', "unsupported-version"),
        ('lock-version = "2.0"\ncreated-by = "pip"\n', "unsupported-version"),
        ('lock-version = 1.0\ncreated-by = "pip"\n', "unsupported-version"),
        ('lock-version = "1.0"\n', "unparseable"),
        ("lock-version = \n", "unparseable"),
        (f'{HEAD}[[packages]]\nversion = "1"\n', "unparseable"),
        # Two sources in one package: an installer must refuse it.
        (
            f'{HEAD}[[packages]]\nname = "a"\ndirectory = {{ path = "a" }}\nvcs = {{ url = "u" }}\n',
            "conflicting-entries",
        ),
        (
            f'{HEAD}[[packages]]\nname = "a"\ndirectory = {{ path = "a" }}\nwheels = []\n',
            "conflicting-entries",
        ),
        # Malformed sources.
        (f'{HEAD}[[packages]]\nname = "a"\nsdist = "x"\n', "unparseable"),
        (f'{HEAD}[[packages]]\nname = "a"\nwheels = ["x"]\n', "unparseable"),
        (f'{HEAD}[[packages]]\nname = "a"\nwheels = []\n', "unparseable"),
        (f'{HEAD}[[packages]]\nname = "a"\nwheels = [{{ name = "x" }}]\n', "unparseable"),
        (f'{HEAD}[[packages]]\nname = "a"\narchive = {{ size = 1 }}\n', "unparseable"),
        (f'{HEAD}[[packages]]\nname = "a"\ndirectory = {{ editable = true }}\n', "unparseable"),
        (f'{HEAD}[[packages]]\nname = "a"\nvcs = {{ type = "git" }}\n', "unparseable"),
        (f'{HEAD}[[packages]]\nname = "a"\nvcs = "git"\n', "unparseable"),
        # A header the reader cannot place.
        (f'{HEAD}[[packages]]\nname = "a"\nnote = """\n[[packages]]\n"""\n', "unparseable"),
        # Also when a line inside a string looks like an inline packages array.
        (
            f'{HEAD}[[packages]]\nname = "a"\nnote = """\n[[packages]]\npackages = x\n"""\n',
            "unparseable",
        ),
        # A header inside a string beside a quoted real one is counted too, so it is refused.
        (
            f'{HEAD}note = """\n[[packages]]\n"""\n\n[["packages"]]\nname = "a"\n'
            'directory = { path = "a" }\n',
            "unparseable",
        ),
        # Headers that do not match the packages refuse the file, even when a string before the
        # first table holds one line that looks like an inline packages array.
        (
            f'{HEAD}note = """\npackages = 1\n"""\n\n[[packages]]\nname = "a"\n'
            'directory = { path = "a" }\nx = """\n[[packages]]\n"""\n',
            "unparseable",
        ),
        # Two inline packages lines before the first table: one of them is inside a string.
        (
            f'{HEAD}note = """\npackages = [\n"""\npackages = [{{ name = "a" }}]\n',
            "unparseable",
        ),
        # A URL that urllib cannot split refuses the file instead of ending the audit.
        (
            f'{HEAD}{IDNA}archive = {{ url = "http://[::1/x.whl", hashes = {{ sha256 = "{SHA256}" }} }}\n',
            "unparseable",
        ),
        (
            f'{HEAD}{IDNA}wheels = [{{ url = "http://[::1/x.whl", hashes = {{ sha256 = "{SHA256}" }} }}]\n',
            "unparseable",
        ),
        (_wheel(f'sha256 = "{SHA256}"', 'index = "https://[::1/simple"\n'), "unparseable"),
        (f'{HEAD}{IDNA}vcs = {{ type = "git", url = "http://[::1/r.git" }}\n', "unparseable"),
        # A hash name that a note cannot carry.
        (_wheel(f'"" = "ab", sha256 = "{SHA256}"'), "unparseable"),
        (_wheel(f'"sha 256" = "{SHA256}"'), "unparseable"),
        (_wheel(f'"sh\\u00e4256" = "{SHA256}"'), "unparseable"),
        (_wheel(f'"sha256\\u0007" = "{SHA256}"'), "unparseable"),
    ],
)
def test_files_an_installer_cannot_use_are_refused_by_name(text: str, reason: str) -> None:
    """Q2 and Q5: the version, created-by, and malformed or conflicting sources.

    Parameters
    ----------
    text : str
        A recorded edit of a pylock.toml.
    reason : str
        The refusal.
    """
    with pytest.raises(LockfileRefusal) as refused:
        _classify(text)
    assert refused.value.reason == reason
