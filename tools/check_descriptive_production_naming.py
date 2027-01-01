# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — descriptive production naming guard
"""Reject internal planning identifiers from Git-visible production surfaces."""

from __future__ import annotations

import argparse
import ast
import base64
import io
import json
import re
import tokenize
from bisect import bisect_right
from collections.abc import Iterator, Sequence
from itertools import accumulate
from pathlib import Path
from typing import cast

from tools._repository import ROOT, read_text, redacted_guard_exit_code, visible_files

_PRIVATE_ROOTS = (Path(".coordination"), Path("docs/internal"))
_GENERATED_TEXT = {Path("editors/vscode/package-lock.json")}
_PROSE_SUFFIXES = {".md", ".rst", ".txt"}
_SEVERITY_REFERENCE_PATHS = {Path("docs/sarif.md")}
_SEVERITY_CODE = re.compile(r"(?<![A-Za-z0-9_.-])P[0-9](?![A-Za-z0-9_.-])")
_SVG_PATH_DATA = re.compile(r"\s+d=(?P<quote>[\"']).*?(?P=quote)", re.DOTALL)
_TASK_HEADING = re.compile(r"\*\*(?P<code>[^*\n]+?)\s+—")
_TASK_CODE = re.compile(r"[A-Z0-9][A-Z0-9 /_-]{0,63}")
_JSON_WHITESPACE = re.compile(r"[ \t\n\r]*")

_PLANNING_PATTERNS = (
    (
        "short campaign identifier",
        re.compile(
            r"(?<![A-Za-z0-9_.-])"
            r"(?:A(?:[0-9]|1[0-6])|G[1-8]|M[1-7]|E[1-5]|C[12]|D[12]|R[12])"
            r"(?![A-Za-z0-9_.-])"
        ),
    ),
    (
        "queue or workstream identifier",
        re.compile(
            r"(?<![A-Za-z0-9_.-])"
            r"(?:BL-[0-9]+|WS-[0-9]+|QWC-[0-9]+|CO[0-9]+(?:-[A-Z0-9]+)+|"
            r"K[0-9]+-D[0-9]+)"
            r"(?![A-Za-z0-9_.-])"
        ),
    ),
    (
        "campaign hierarchy identifier",
        re.compile(r"(?<![A-Za-z0-9_.-])MOAT(?:-[A-Z0-9]+)+(?![A-Za-z0-9_.-])"),
    ),
    (
        "CRA campaign stage",
        re.compile(r"(?<![A-Za-z0-9_.-])CRA[ _-]+P[0-9]+(?![A-Za-z0-9_.-])", re.I),
    ),
    (
        "coded CRA identifier",
        re.compile(r"(?<![A-Za-z0-9])cra[_-]?p[0-9]+[A-Za-z0-9_]*", re.I),
    ),
    (
        "coded identifier segment",
        re.compile(
            r"(?<![A-Za-z0-9])(?:[A-Za-z][A-Za-z0-9]*_)*"
            r"[AGEMCDRagemcdr][0-9]{1,2}_[A-Za-z0-9_]+"
        ),
    ),
    (
        "coded camel-case identifier",
        re.compile(r"(?<![A-Za-z0-9])[A-Za-z]+[AGEMCDRP][0-9]{1,2}[A-Z][A-Za-z0-9]*"),
    ),
)


# FIPS 204 names its ML-DSA parameter sets 44, 65 and 87; the class names that carry
# them are standard identifiers, not planning codes.
_STANDARD_ALGORITHM_NAMES = re.compile(r"(?<![A-Za-z0-9])MLDSA(?:44|65|87)(?=[A-Z])")
# The FAIR principles for research software are published under this short name.
_FAIR_PRINCIPLES_NAME = re.compile(r"(?<![A-Za-z0-9])FAIR4RS(?![A-Za-z0-9])")
# An OpenSSH Ed25519 public key, as in the committed allowed signers: its base64 can
# spell a planning-code shape by chance, so only an exact key encoding is set aside.
_SSH_ED25519_KEY = re.compile(r"(?<![A-Za-z0-9+/=])ssh-ed25519 (?P<key>[A-Za-z0-9+/]+={0,2})")
_SSH_ED25519_HEADER = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
# A quoted value of exactly the length of a public key or a signature of Ed25519 (32 and
# 64 bytes), of ML-DSA-65 (1952 and 3309 bytes) or, in URL-safe base64, of both together.
_HYBRID_VALUE = re.compile(
    r'(?P<quote>\\?")(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{86}==|[A-Za-z0-9+/]{2603}='
    r"|[A-Za-z0-9+/]{4412}|[A-Za-z0-9_-]{2646}==|[A-Za-z0-9_-]{4498}==)(?P=quote)"
)
# The payload of a signed envelope is read as the text that it encodes.
_ENVELOPE_PAYLOAD = re.compile(
    r'(?P<name>\\?"payload\\?": ?)\\?"(?P<value>[A-Za-z0-9+/]+={0,2})\\?"'
)
# What every match of a pattern holds, and a search finds without looking behind each character.
# A text without it is not read with the pattern itself.
_HELD_BY_MATCHES: tuple[tuple[re.Pattern[str], tuple[re.Pattern[str], ...]], ...] = (
    (
        re.compile(r"[AGMECDRP][0-9]{1,2}(?![A-Za-z0-9_.-])"),
        (_PLANNING_PATTERNS[0][1], _SEVERITY_CODE),
    ),
    (re.compile(r"BL-[0-9]|WS-[0-9]|QWC-[0-9]|CO[0-9]|K[0-9]+-D"), (_PLANNING_PATTERNS[1][1],)),
    (re.compile(r"MOAT-"), (_PLANNING_PATTERNS[2][1],)),
    (re.compile(r"cra[ _-]*p[0-9]", re.I), (_PLANNING_PATTERNS[3][1], _PLANNING_PATTERNS[4][1])),
    (re.compile(r"[AGEMCDRagemcdr][0-9]{1,2}_"), (_PLANNING_PATTERNS[5][1],)),
    (re.compile(r"[AGEMCDRP][0-9]{1,2}[A-Z]"), (_PLANNING_PATTERNS[6][1],)),
    # The line of a payload is decoded before the planning patterns read it. What else is set
    # aside in a line, such as a public key, only takes codes away.
    (re.compile(r'"payload'), (_ENVELOPE_PAYLOAD,)),
)
# Every way to write a priority code in Python: the letter or its escape, then a digit, an escape
# or the end of a continued line.
_MAY_HOLD_SEVERITY = re.compile(r"P[0-9\\]|\\(?:x50|120|u0050|U00000050|N\{)")


def _is_private(path: Path) -> bool:
    """Return whether a path belongs to an allowed private coordination root."""
    return any(path == root or root in path.parents for root in _PRIVATE_ROOTS)


def _private_task_codes(root: Path) -> tuple[str, ...]:
    """Return task identifiers declared by the optional private TODO registry."""
    registry = root / "docs/internal/TODO.md"
    if not registry.exists():
        return ()
    text = registry.read_text(encoding="utf-8")
    codes = {
        match.group("code").strip()
        for match in _TASK_HEADING.finditer(text)
        if any(character.isdigit() for character in match.group("code"))
        and _TASK_CODE.fullmatch(match.group("code").strip())
    }
    return tuple(sorted(codes, key=lambda code: (-len(code), code)))


def _registry_pattern(
    codes: tuple[str, ...],
    *,
    path_boundary: bool = False,
) -> re.Pattern[str] | None:
    """Compile exact private task codes without exposing them in diagnostics."""
    if not codes:
        return None
    alternatives = "|".join(re.escape(code) for code in codes)
    boundary = "A-Za-z0-9" if path_boundary else "A-Za-z0-9_.-"
    return re.compile(
        rf"(?<![{boundary}])(?:{alternatives})(?![{boundary}])",
        re.I,
    )


def _path_errors(path: Path, registry_pattern: re.Pattern[str] | None) -> list[str]:
    """Return descriptive-naming failures encoded in one visible path."""
    rendered = path.as_posix()
    errors = [
        f"{rendered}: internal planning identifier appears in a production path"
        for _label, pattern in _PLANNING_PATTERNS
        if pattern.search(rendered)
    ]
    if registry_pattern is not None and registry_pattern.search(rendered):
        errors.append(f"{rendered}: private task registry identifier appears in a path")
    return errors


def _parses(text: str) -> bool:
    """Return whether Python can read a text."""
    try:
        ast.parse(text)
    except (SyntaxError, ValueError):
        return False
    return True


def _python_prose_errors(path: Path, text: str) -> list[str]:
    """Reject campaign-stage severity tokens in Python prose, not exact values.

    The tokeniser is slow, so a text without a way to write such a code only has to parse. One
    that does not parse is given to the tokeniser, which says whether it can be read.
    """
    if not _MAY_HOLD_SEVERITY.search(text) and _parses(text):
        return []
    errors: list[str] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for token in tokens:
            if token.type == tokenize.COMMENT:
                if _SEVERITY_CODE.search(token.string):
                    errors.append(
                        f"{path.as_posix()}:{token.start[0]}: priority code appears in prose"
                    )
                continue
            if token.type != tokenize.STRING:
                continue
            try:
                value = ast.literal_eval(token.string)
            except (SyntaxError, ValueError):
                value = token.string
            if not isinstance(value, str) or not _SEVERITY_CODE.search(value):
                continue
            if re.fullmatch(r"P[0-9]", value):
                continue
            errors.append(f"{path.as_posix()}:{token.start[0]}: priority code appears in prose")
    except (IndentationError, tokenize.TokenError) as exc:
        line = getattr(exc, "lineno", None) or 1
        errors.append(f"{path.as_posix()}:{line}: Python text could not be inspected")
    return errors


def _lines_to_read(
    text: str, registry_pattern: re.Pattern[str] | None
) -> Iterator[tuple[int, str]]:
    """Yield the number and the text of each line that can hold a failure.

    No pattern reaches over the end of a line, and none of their borders takes one for a part
    of a name. So a search of the whole text finds the lines that a search of each would find.
    """
    patterns = [
        pattern for held, several in _HELD_BY_MATCHES if held.search(text) for pattern in several
    ]
    if registry_pattern is not None:
        patterns.append(registry_pattern)
    found = {match.start() for pattern in patterns for match in pattern.finditer(text)}
    if not found:
        return
    lines = text.splitlines(keepends=True)
    starts = [*accumulate(map(len, lines), initial=0)]
    for number in sorted({bisect_right(starts, position) for position in found}):
        yield number, lines[number - 1].splitlines()[0]


def _content_errors(
    path: Path,
    text: str,
    registry_pattern: re.Pattern[str] | None,
) -> list[str]:
    """Return deterministic content failures for one project-authored text file."""
    errors: list[str] = []
    if path.suffix == ".json":
        text = _without_integrity_digest(text)
    if path.suffix == ".svg":
        text = _SVG_PATH_DATA.sub(' d=""', text)
    for line_number, raw_line in _lines_to_read(text, registry_pattern):
        line = _HYBRID_VALUE.sub('""', _with_plain_payloads(_without_ssh_public_keys(raw_line)))
        line = _STANDARD_ALGORITHM_NAMES.sub("MLDSA", line)
        line = _FAIR_PRINCIPLES_NAME.sub("FAIR", line)
        for label, pattern in _PLANNING_PATTERNS:
            if pattern.search(line):
                errors.append(f"{path.as_posix()}:{line_number}: {label} is public")
        if registry_pattern is not None and registry_pattern.search(line):
            errors.append(
                f"{path.as_posix()}:{line_number}: private task registry identifier is public"
            )
        if (
            path.suffix in _PROSE_SUFFIXES
            and path not in _SEVERITY_REFERENCE_PATHS
            and _SEVERITY_CODE.search(line)
        ):
            errors.append(
                f"{path.as_posix()}:{line_number}: priority code appears in public prose"
            )
    if path.suffix == ".py":
        errors.extend(_python_prose_errors(path, text))
    return errors


def _with_plain_payloads(line: str) -> str:
    """Write the payload of each signed envelope as the text that it encodes.

    Parameters
    ----------
    line : str
        One line of project-authored text.

    Returns
    -------
    str
        The line with every base64 payload decoded; one that is no text stays as it is.
    """

    def plain(match: re.Match[str]) -> str:
        try:
            text = base64.b64decode(match.group("value"), validate=True).decode("utf-8")
        except ValueError:
            return match.group(0)
        return match.group("name") + text

    return _ENVELOPE_PAYLOAD.sub(plain, line)


def _without_ssh_public_keys(line: str) -> str:
    """Exclude exact OpenSSH Ed25519 public keys while retaining the rest of the line.

    Parameters
    ----------
    line : str
        One line of project-authored text.

    Returns
    -------
    str
        The line with each exact key encoding removed after its ``ssh-ed25519`` type.
    """

    def blank(match: re.Match[str]) -> str:
        try:
            blob = base64.b64decode(match.group("key"), validate=True)
        except ValueError:
            return match.group(0)
        if len(blob) != len(_SSH_ED25519_HEADER) + 32 or not blob.startswith(_SSH_ED25519_HEADER):
            return match.group(0)
        return "ssh-ed25519 "

    return _SSH_ED25519_KEY.sub(blank, line)


def _without_integrity_digest(text: str) -> str:
    """Exclude a canonical SHA-512 integrity value while retaining authored JSON text."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return text
    if not isinstance(document, dict):
        return text
    value = document.get("integrity")
    if not isinstance(value, str) or not value.startswith("sha512-"):
        return text
    encoded = value.removeprefix("sha512-")
    try:
        digest = base64.b64decode(encoded, validate=True)
    except ValueError:
        return text
    if len(digest) != 64 or base64.b64encode(digest).decode("ascii") != encoded:
        return text
    decoder = json.JSONDecoder()
    cursor = text.index("{") + 1
    spans: list[tuple[int, int]] = []
    while True:
        key, cursor = decoder.raw_decode(text, _json_token_start(text, cursor))
        colon = _json_token_start(text, cursor)
        start = _json_token_start(text, colon + 1)
        _, end = decoder.raw_decode(text, start)
        if key == "integrity":
            spans.append((start, end))
        cursor = _json_token_start(text, end)
        if text[cursor] == "}":
            break
        cursor += 1
    if len(spans) != 1:
        return text
    start, end = spans[0]
    return text[:start] + '""' + text[end:]


def _json_token_start(text: str, position: int) -> int:
    """Skip whitespace at a token position in an already validated nonempty JSON object."""
    return cast("re.Match[str]", _JSON_WHITESPACE.match(text, position)).end()


def descriptive_naming_errors(root: Path = ROOT) -> list[str]:
    """Return internal planning identifiers exposed by Git-visible surfaces.

    Parameters
    ----------
    root:
        Git worktree whose cached and non-ignored untracked files are inspected.

    Returns
    -------
    list[str]
        Sorted path- and line-bound naming failures.
    """
    errors: list[str] = []
    task_codes = _private_task_codes(root)
    registry_pattern = _registry_pattern(task_codes)
    registry_path_pattern = _registry_pattern(task_codes, path_boundary=True)
    for path in visible_files(root):
        if _is_private(path):
            continue
        errors.extend(_path_errors(path, registry_path_pattern))
        if path in _GENERATED_TEXT:
            continue
        text = read_text(path, root)
        if text is not None:
            errors.extend(_content_errors(path, text, registry_pattern))
    return sorted(set(errors))


def main(argv: Sequence[str] | None = None) -> int:
    """Validate descriptive naming and return a redacted process exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args(argv)
    return redacted_guard_exit_code(
        "Descriptive naming guard",
        lambda: descriptive_naming_errors(arguments.root.resolve()),
    )


if __name__ == "__main__":
    raise SystemExit(main())
