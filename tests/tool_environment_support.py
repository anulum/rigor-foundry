# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — a virtual environment with one installed tool
"""Make a real virtual environment and install a small distribution as an installer does."""

from __future__ import annotations

import base64
import hashlib
import sys
import venv
from collections.abc import Mapping
from pathlib import Path

SCANNER_FILES = {"ordinantia/__init__.py": "", "ordinantia/scanner.py": "RULES = 3\n"}


def recorded(data: bytes) -> str:
    """Return a file's hash as a RECORD writes it."""
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
    return f"sha256={digest}"


def make_environment(prefix: Path) -> Path:
    """Create a virtual environment and return its installation folder.

    The interpreter is a copy, because everybody can write to the one of a hosted
    runner and the reader refuses such a program. ``bin/python`` is a link to it.
    """
    venv.EnvBuilder(symlinks=False).create(prefix)
    python = prefix / "bin" / "python"
    python.unlink()
    python.symlink_to(f"python{sys.version_info.major}.{sys.version_info.minor}")
    return next(prefix.glob("lib/python*/site-packages"))


def install(
    folder: Path,
    name: str = "ordinantia",
    version: str = "0.1.0",
    files: Mapping[str, str] = SCANNER_FILES,
    *,
    scripts: tuple[str, ...] = ("ordinantia",),
    metadata: Mapping[str, str] | None = None,
) -> Path:
    """Install one distribution and return its RECORD.

    ``files`` are recorded with their hashes. ``metadata`` adds files to the
    ``.dist-info`` folder, which an installer writes without a part in the wheel.
    """
    module = name.replace("-", "_")
    info = f"{module}-{version}.dist-info"
    points = "".join(f"{script} = {module}:main\n" for script in scripts)
    wheel = {
        **files,
        f"{info}/METADATA": f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n",
        f"{info}/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{info}/entry_points.txt": f"[console_scripts]\n{points}",
    }
    written = {
        f"{info}/INSTALLER": "test\n",
        **{f"{info}/{path}": text for path, text in (metadata or {}).items()},
        **{f"../../../bin/{script}": "#!/usr/bin/python\n" for script in scripts},
    }
    rows = []
    for path, text in {**wheel, **written}.items():
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        rows.append(f"{path},{recorded(text.encode())},{len(text.encode())}")
    record = folder / info / "RECORD"
    record.write_text("\n".join([*rows, f"{info}/RECORD,,"]) + "\n", encoding="utf-8")
    return record
