# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Redaction-safe secret guard
"""Detect credentials and folders of a private machine without printing what was found.

A folder such as the home of a person says who works where. It belongs in no public file,
not even in the record of how a fixture was made. The homes that GitHub and a development
container give to everybody, and a home that stands for any, are no such folder.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from tools._repository import ROOT, read_text, redacted_guard_exit_code, visible_files

SKIPPED_PATHS = {Path(".gitleaks.toml"), Path("tools/check_secrets.py")}
RULES = {
    "private-key": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "credential-url": re.compile(r"[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@", re.IGNORECASE),
    "credential-assignment": re.compile(
        r"(?im)^[ \t]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|secret)"
        r"[ \t]*[:=][ \t]*[\"']?([^\s\"']{8,})"
    ),
    "machine-folder": re.compile(
        r"(?<![\w.$}-])(?:/(?:home|Users)/(?!(?:runner|user|vscode|x)\b)|/(?:media|mnt)/"
        r"|[A-Za-z]:\\+Users\\+)[\w.@-]+"
    ),
}
# What every match of a rule holds, and a search finds without looking behind each character.
# A text without it is not read with the rule itself.
_HELD_BY_MATCHES = {
    "aws-access-key": re.compile("AKIA|ASIA"),
    "credential-url": re.compile(r"://[^\s/:@]+:[^\s/@]+@"),
    "machine-folder": re.compile(r"/home/|/Users/|/media/|/mnt/|Users\\"),
}
REFERENCE_MARKERS = ("${{ secrets.", "${", "$ENV", "secret-provider", "example", "redacted")


def _path_fingerprint(path: Path) -> str:
    """Return a stable opaque identifier for a repository path."""
    return hashlib.sha256(path.as_posix().encode("utf-8")).hexdigest()


def secret_errors(root: Path = ROOT) -> list[str]:
    """Return rule identifiers and opaque locations, never values or raw paths."""
    errors: list[str] = []
    for path in visible_files(root):
        if path in SKIPPED_PATHS or path.parts[:2] == ("docs", "assets"):
            continue
        text = read_text(path, root)
        if text is None:
            continue
        for rule_id, pattern in RULES.items():
            held = _HELD_BY_MATCHES.get(rule_id)
            if held is not None and not held.search(text):
                continue
            for match in pattern.finditer(text):
                line_start = text.rfind("\n", 0, match.start()) + 1
                line_end = text.find("\n", match.end())
                line = text[line_start : None if line_end == -1 else line_end]
                if any(marker.lower() in line.lower() for marker in REFERENCE_MARKERS):
                    continue
                line_number = text.count("\n", 0, match.start()) + 1
                errors.append(f"path-sha256:{_path_fingerprint(path)}:{line_number}: {rule_id}")
    return errors


def main(root: Path = ROOT) -> int:
    """Scan visible files without emitting repository-derived finding data."""
    return redacted_guard_exit_code("Secret guard", lambda: secret_errors(root))


if __name__ == "__main__":
    raise SystemExit(main())
