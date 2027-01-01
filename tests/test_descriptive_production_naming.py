# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — descriptive production naming guard tests
"""Exercise naming enforcement through real Git-visible worktrees."""

from __future__ import annotations

import base64
import itertools
import json
import re
import string
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_descriptive_production_naming import descriptive_naming_errors

# A SHA-512 value in canonical form that contains a planning name. The pinned digests of the
# repository contain one or none by chance.
NAMED_DIGEST = "sha512-/" + "G" + "4/" + "A" * 82 + "=="


def _repository(root: Path) -> Path:
    """Initialise one real Git worktree for the public guard."""
    subprocess.run(
        ["git", "init", "--initial-branch=main", str(root)],
        check=True,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    return root


def _write(root: Path, relative: str, content: str) -> None:
    """Write one visible fixture file below a real worktree."""
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_guard(root: Path) -> subprocess.CompletedProcess[str]:
    """Run the public module entry point against one explicit Git worktree."""
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.check_descriptive_production_naming",
            "--root",
            str(root),
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


def test_real_guard_accepts_descriptive_names_standards_and_exact_severity_values(
    tmp_path: Path,
) -> None:
    """Descriptive owners, standards, rule IDs, and exact priorities remain valid."""
    root = _repository(tmp_path)
    priorities = ", ".join(f'"P{index}"' for index in range(5))
    _write(
        root,
        "src/component_evidence_store.py",
        f"SEVERITIES = ({priorities})\n"
        'RULE = "AS001-dynamic-code-execution"\n'
        'DIGEST = "SHA-256"\n',
    )
    documented_priorities = "P" + "0/P" + "1"
    warning_priority = "P" + "2"
    _write(
        root,
        "docs/sarif.md",
        f"Reviewed priorities {documented_priorities} map to SARIF error; "
        f"{warning_priority} maps to warning.\n",
    )

    assert descriptive_naming_errors(root) == []
    completed = _run_guard(root)
    assert completed.returncode == 0
    assert completed.stdout == "Descriptive naming guard passed\n"
    assert completed.stderr == ""


def test_real_guard_accepts_standard_ml_dsa_class_names_but_not_codes_beside_them(
    tmp_path: Path,
) -> None:
    """FIPS 204 parameter-set class names pass; a planted code on the same line does not."""
    root = _repository(tmp_path)
    module = "cryptography.hazmat.primitives.asymmetric.mldsa"
    _write(
        root,
        "src/hybrid_keys.py",
        f"from {module} import MLDSA44PublicKey, MLDSA65PrivateKey, MLDSA87PrivateKey\n",
    )
    assert descriptive_naming_errors(root) == []

    planted = "Release" + "D" + "12" + "Store"
    _write(root, "src/hybrid_keys.py", f"from {module} import MLDSA65PrivateKey as {planted}\n")
    assert descriptive_naming_errors(root) == [
        "src/hybrid_keys.py:1: coded camel-case identifier is public"
    ]
    lookalike = "X" + "MLDSA" + "65" + "Store"
    _write(root, "src/hybrid_keys.py", f"{lookalike} = None\n")
    assert descriptive_naming_errors(root) == [
        "src/hybrid_keys.py:1: coded camel-case identifier is public"
    ]


def test_real_guard_accepts_the_name_of_the_fair_principles_alone(tmp_path: Path) -> None:
    """The published short name passes; a longer word and a code beside it do not."""
    root = _repository(tmp_path)
    name = "FAIR" + "4" + "RS"
    _write(root, "docs/map.md", f"The {name} principles, version 1.0\n")
    assert descriptive_naming_errors(root) == []
    for other in (f"X{name}", f"{name}2", f"{name} Release" + "D" + "12" + "Store"):
        _write(root, "docs/map.md", f"The {other} principles\n")
        assert descriptive_naming_errors(root) == [
            "docs/map.md:1: coded camel-case identifier is public"
        ]


_CAMEL_CODE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]+[AGEMCDRP][0-9]{1,2}[A-Z][A-Za-z0-9]*")


def _planning_shaped_ed25519_key() -> bytes:
    """Return a real Ed25519 public key whose OpenSSH base64 spells a coded identifier.

    Returns
    -------
    bytes
        The OpenSSH wire encoding of the first such key from fixed private seeds.
    """
    for seed in range(256):
        key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32).public_key()
        line = key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
        blob = base64.b64decode(line.split(" ")[1])
        if _CAMEL_CODE.search(line.split(" ")[1]):
            return blob
    raise AssertionError("no fixed seed gives a planning-shaped key")


def test_real_guard_sets_aside_exact_ssh_keys_but_not_codes_or_lookalikes(
    tmp_path: Path,
) -> None:
    """An exact Ed25519 key passes; a planted code or a key-shaped lookalike does not.

    Parameters
    ----------
    tmp_path : Path
        Owned worktree.
    """
    root = _repository(tmp_path)
    blob = _planning_shaped_ed25519_key()
    key = base64.b64encode(blob).decode("ascii")
    _write(root, ".github/allowed_signers", f'SIGNER namespaces="git" ssh-ed25519 {key}\n')
    assert descriptive_naming_errors(root) == []

    planted = "Release" + "D" + "12" + "Store"
    _write(root, ".github/allowed_signers", f'{planted} namespaces="git" ssh-ed25519 {key}\n')
    finding = [".github/allowed_signers:1: coded camel-case identifier is public"]
    assert descriptive_naming_errors(root) == finding
    longer = base64.b64encode(blob + b"\x00\x00\x00").decode("ascii")
    other_type = base64.b64encode(blob[:4] + b"ssh-ed25518" + blob[15:]).decode("ascii")
    for lookalike in (longer, other_type, key[:8] + "=" + key[8:], key[:-1]):
        _write(root, ".github/allowed_signers", f"SIGNER ssh-ed25519 {lookalike}\n")
        assert descriptive_naming_errors(root) == finding, lookalike


def _code_shaped_value(length: int) -> str:
    """Return base64 of ``length`` bytes that spells a coded identifier inside."""
    text = "abcdefghR" + "12" + "Store" + "a" * (4 * (length // 3) - 16)
    text += ("", "AA==", "AAA=")[length % 3]
    assert len(base64.b64decode(text, validate=True)) == length
    return text


@pytest.mark.parametrize("quote", ['"', '\\"'])
def test_real_guard_sets_aside_exact_keys_and_signatures_but_not_lookalikes(
    tmp_path: Path, quote: str
) -> None:
    """A quoted key or signature passes; another length or a code beside it does not."""
    root = _repository(tmp_path)
    for length in (32, 64, 1952, 3309, 1984, 3373):
        _write(root, "vectors.json", f"{quote}{_code_shaped_value(length)}{quote}\n")
        assert descriptive_naming_errors(root) == [], length

    planted = "Release" + "D" + "12" + "Store"
    key = _code_shaped_value(1952)
    for value in (
        f"{quote}{planted}{quote}: {quote}{key}{quote}",
        f"{quote}{_code_shaped_value(1955)}{quote}",
        f"{quote}{_code_shaped_value(3312)}{quote}",
        f"{quote}{key[:-1]}{quote}",
        f"{quote}x {key}{quote}",
    ):
        _write(root, "vectors.json", f"{value}\n")
        assert descriptive_naming_errors(root) == [
            "vectors.json:1: coded camel-case identifier is public"
        ], value[:20]


def test_real_guard_reads_the_payload_of_an_envelope_as_text(tmp_path: Path) -> None:
    """A code hidden in the payload is found, one that base64 spells by chance is not."""
    root = _repository(tmp_path)
    texts = ("name " + "".join(end) for end in itertools.product(string.ascii_letters, repeat=4))
    text = next(
        value
        for value in texts
        if _CAMEL_CODE.search(base64.b64encode(value.encode("ascii")).decode("ascii"))
    )
    planted = '{"name": "' + "Release" + "D" + "12" + 'Store"}'
    finding = ["envelope.json:1: coded camel-case identifier is public"]
    for content, expected in ((text, []), (planted, finding)):
        payload = base64.b64encode(content.encode()).decode("ascii")
        for line in (f'{{"payload": "{payload}"}}', f'"{{\\"payload\\":\\"{payload}\\"}}"'):
            _write(root, "envelope.json", line + "\n")
            assert descriptive_naming_errors(root) == expected, line
    not_text = _code_shaped_value(33)
    for value in (not_text, not_text[:-1]):
        _write(root, "envelope.json", f'{{"payload": "{value}"}}\n')
        assert descriptive_naming_errors(root) == finding, value


def test_real_guard_rejects_codes_in_paths_identifiers_runtime_text_and_docs(
    tmp_path: Path,
) -> None:
    """One scan covers path, symbol, runtime-message, and public-doc surfaces."""
    root = _repository(tmp_path)
    stage = "p" + "1"
    milestone = "G" + "4"
    _write(
        root,
        f"src/cra_{stage}_store.py",
        "class Cra" + stage.upper() + 'Store:\n    message = "CRA ' + stage.upper() + ' record"\n',
    )
    _write(root, "docs/roadmap.md", f"The {milestone} lane is public.\n")

    errors = descriptive_naming_errors(root)
    assert len(errors) >= 4
    assert any("production path" in error for error in errors)
    assert any("coded CRA identifier" in error for error in errors)
    assert any("CRA campaign stage" in error for error in errors)
    assert any("short campaign identifier" in error for error in errors)

    completed = _run_guard(root)
    assert completed.returncode == 1
    assert completed.stdout == (
        "Descriptive naming guard failed; finding details are redacted from process output.\n"
    )
    assert completed.stderr == ""
    assert stage not in completed.stdout
    assert milestone not in completed.stdout


def test_real_guard_rejects_queue_hierarchy_snake_case_and_priority_prose(
    tmp_path: Path,
) -> None:
    """Known queue forms and coded identifier segments fail without content disclosure."""
    root = _repository(tmp_path)
    queue = "BL" + "-19"
    hierarchy = "MOAT" + "-P2-A2"
    coded_constant = "MAX_" + "M" + "3_STATE"
    priority = "P" + "2"
    _write(
        root,
        "src/owners.py",
        f'{coded_constant} = 1\n# {queue}\n# priority {priority}\nNOTE = f"priority {priority}"\n',
    )
    _write(
        root,
        "src/invalid_literal.py",
        'MESSAGE = "\\x priority ' + priority + '"\n',
    )
    _write(root, "src/unparseable.py", "'''priority " + priority + "\n")
    _write(root, "docs/design.md", f"{hierarchy} enters {priority} next.\n")

    errors = descriptive_naming_errors(root)
    assert any("queue or workstream identifier" in error for error in errors)
    assert any("campaign hierarchy identifier" in error for error in errors)
    assert any("coded identifier segment" in error for error in errors)
    assert any("priority code appears in public prose" in error for error in errors)
    assert any("Python text could not be inspected" in error for error in errors)


def _every_kind_of_code() -> list[str]:
    """Return every short code, and each form of the longer ones, built from parts."""
    last = {"A": 16, "G": 8, "M": 7, "E": 5, "C": 2, "D": 2, "R": 2}
    short = [
        f"{letter}{number}"
        for letter, end in last.items()
        for number in range(letter != "A", end + 1)
    ]
    numbered = [f"{name}-{number}" for name in ("BL", "WS", "QWC") for number in (0, 7, 120)]
    queues = ["CO" + "1-A", "CO" + "-".join(("12", "AB", "2")), "K" + "1-D2", "K" + "12-D34"]
    hierarchy = ["MOAT" + "-A", "MOAT" + "-P2-A2"]
    stages = [
        f"{name}{between}{letter}{number}"
        for name in ("CRA", "cra", "Cra")
        for between in (" ", "-", "__", " _-")
        for letter in "Pp"
        for number in (0, 12)
    ]
    joined = ["crap" + "1", "CRA" + "p12", "cra_" + "p1_store", "cra-" + "P1x"]
    segments = [f"{letter}{number}_state" for letter in "AGEMCDRagemcdr" for number in (0, 12)]
    inner = [f"MAX_{segment}" for segment in segments]
    camel = [f"Lane{letter}{number}Store" for letter in "AGEMCDRP" for number in (0, 12)]
    return [
        *short, *numbered, *queues, *hierarchy, *stages, *joined, *segments, *inner, *camel
    ]  # fmt: skip


def test_each_kind_of_code_is_found_alone_in_a_long_text(tmp_path: Path) -> None:
    """The guard reads only lines that can hold a code, and leaves out none of them."""
    root = _repository(tmp_path)
    codes = _every_kind_of_code()
    around = "A plain line.\n" * 3
    for number, code in enumerate(codes):
        _write(root, f"data/{number}.toml", f"{around}# see {code}\r\n{around}")
    errors = descriptive_naming_errors(root)
    named = {re.match(r"data/(\d+)\.toml:4: ", error) for error in errors}
    assert None not in named
    missed = set(range(len(codes))) - {int(one[1]) for one in named if one is not None}
    assert [codes[number] for number in sorted(missed)] == []


@pytest.mark.parametrize(
    "written",
    [
        "P{}",
        "P\\x3{}",
        "P\\6{}",
        "P\\u003{}",
        "P\\\n{}",
        "\\x50{}",
        "\\120{}",
        "\\u0050{}",
        "\\U00000050{}",
        "\\N{{LATIN CAPITAL LETTER P}}{}",
    ],
)
@pytest.mark.parametrize("ending", ["\n", "\r"], ids=["lines", "a bare carriage return"])
def test_a_priority_code_is_found_however_python_writes_it(
    tmp_path: Path, written: str, ending: str
) -> None:
    """The slow reading is left out only where no such code can be.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    written : str
        The code in the source, with a place for its digit.
    ending : str
        Stands in a comment after the text.
    """
    root = _repository(tmp_path)
    source = f'NOTE = "priority {written.format(1)} is next"\n# end{ending}'
    (root / "notes.py").write_text(source, encoding="utf-8", newline="")
    errors = descriptive_naming_errors(root)
    assert errors == ["notes.py:1: priority code appears in prose"]


def test_python_that_does_not_parse_is_refused_without_any_code(tmp_path: Path) -> None:
    """A text that nobody could read has not passed."""
    root = _repository(tmp_path)
    _write(root, "broken.py", "'''without an end\n")
    _write(root, "plain.py", "VALUE = 1\n")
    assert descriptive_naming_errors(root) == ["broken.py:1: Python text could not be inspected"]


def test_real_guard_ignores_private_ignored_state_binary_and_generated_lock_content(
    tmp_path: Path,
) -> None:
    """Private coordination and non-authored content stay outside the naming surface."""
    root = _repository(tmp_path)
    _write(root, ".gitignore", "docs/internal/\n.coverage.*\n")
    _write(root, "docs/internal/TODO.md", "G" + "8 remains private.\n")
    _write(root, ".coordination/session.md", "G" + "8 remains private.\n")
    _write(root, ".coverage.worker.M" + "4", "generated\n")
    _write(root, "asset.bin", "safe\n")
    (root / "asset.bin").write_bytes(b"\x00" + b"G" + b"4\n")
    _write(
        root,
        "editors/vscode/package-lock.json",
        '{"integrity":"' + "M" + '4"}\n',
    )

    assert descriptive_naming_errors(root) == []


def test_local_private_task_registry_rejects_an_unrecognised_future_code(
    tmp_path: Path,
) -> None:
    """A private TODO heading extends the local guard beyond built-in code families."""
    root = _repository(tmp_path)
    _write(root, ".gitignore", "docs/internal/\n")
    future_code = "ZX" + "-47"
    _write(
        root,
        "docs/internal/TODO.md",
        "- [ ] **" + future_code + " — future private owner.**\n",
    )
    _write(root, "docs/design.md", f"The {future_code} owner is public.\n")
    _write(root, f"src/{future_code.lower()}_owner.py", "VALUE = 1\n")

    errors = descriptive_naming_errors(root)
    assert any("private task registry identifier is public" in error for error in errors)
    assert any("private task registry identifier appears in a path" in error for error in errors)


def test_repository_has_no_public_internal_planning_identifier() -> None:
    """The complete current Git-visible owner surface passes its production guard."""
    assert descriptive_naming_errors() == []


def test_real_guard_accepts_the_exact_native_dependency_integrity(tmp_path: Path) -> None:
    """A dependency digest is opaque data, also where it reads like a planning name."""
    root = _repository(tmp_path)
    source = ROOT / "editors/vscode/native/koffi-source.json"
    _write(root, "native-source.json", source.read_text(encoding="utf-8"))
    _write(root, "other-source.json", json.dumps({"integrity": NAMED_DIGEST}))
    assert descriptive_naming_errors(root) == []
    completed = _run_guard(root)
    assert completed.returncode == 0
    assert completed.stdout == "Descriptive naming guard passed\n"
    assert completed.stderr == ""


@pytest.mark.parametrize(
    "change",
    [
        "invalid-json",
        "array",
        "other-field",
        "wrong-algorithm",
        "invalid-base64",
        "wrong-length",
        "noncanonical-padding",
        "authored-sibling",
        "repeated-sibling",
        "duplicate-integrity",
    ],
)
def test_real_guard_retains_naming_checks_around_integrity_values(
    tmp_path: Path, change: str
) -> None:
    """Malformed digests and public planning prose still fail the API and CLI guards."""
    root = _repository(tmp_path)
    integrity = NAMED_DIGEST
    document: object = {"integrity": integrity}
    if change == "array":
        document = [document]
    elif change == "other-field":
        document = {"message": integrity}
    elif change == "wrong-algorithm":
        document = {"integrity": integrity.replace("sha512-", "sha256-")}
    elif change == "invalid-base64":
        document = {"integrity": integrity + "!"}
    elif change == "wrong-length":
        document = {"integrity": integrity[:-6] + "=="}
    elif change == "noncanonical-padding":
        document = {"integrity": integrity[:-3] + "x=="}
    elif change == "authored-sibling":
        document = {"integrity": integrity, "description": "Public " + "G" + "4"}
    elif change == "repeated-sibling":
        document = {"integrity": integrity, "message": integrity}
    text = json.dumps(document)
    if change == "invalid-json":
        text += " trailing"
    elif change == "duplicate-integrity":
        text = (
            '{"integrity": '
            + json.dumps(integrity)
            + ', "integrity": '
            + json.dumps(integrity)
            + "}"
        )
    _write(root, "native-source.json", text)
    assert descriptive_naming_errors(root)
    completed = _run_guard(root)
    assert completed.returncode == 1
    assert "finding details are redacted" in completed.stdout
    assert completed.stderr == ""
