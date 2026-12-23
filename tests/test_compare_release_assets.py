# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — built distributions against served release assets
"""Compare files with release assets that a local server gives over real HTTPS.

The environment sets a proxy and a trusted certificate, so the unchanged addresses of
GitHub reach the local server.
"""

from __future__ import annotations

import hashlib
import os
import re
import ssl
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from tls_origin import issue_certificate
from trivy_installer_support import Response, release_transport

from tools.compare_release_assets import main

_ROOT = Path(__file__).resolve().parents[1]
_RELEASE = "/owner/project/releases/download/v1.2.3"
_FILES = {
    "project-1.2.3-py3-none-any.whl": bytes(range(256)) * 40,
    "project-1.2.3.tar.gz": b"source archive" * 100,
}
_REPORT = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in _FILES.items())


@pytest.fixture(scope="module")
def origin(tmp_path_factory: pytest.TempPathFactory) -> tuple[ssl.SSLContext, Path]:
    """Return a server's TLS context for ``github.com`` and the certificate to trust.

    Parameters
    ----------
    tmp_path_factory : pytest.TempPathFactory
        Source of the owned directory.

    Returns
    -------
    tuple[ssl.SSLContext, Path]
        The context and the certificate.
    """
    certificate, key = issue_certificate(
        tmp_path_factory.mktemp("release-tls"), dns_names=("github.com",)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    return context, certificate


@pytest.fixture
def dist(tmp_path: Path) -> Path:
    """Return a folder with the built files.

    Parameters
    ----------
    tmp_path : Path
        Owned directory of the test.

    Returns
    -------
    Path
        The folder.
    """
    folder = tmp_path / "dist"
    folder.mkdir()
    for name, data in _FILES.items():
        (folder / name).write_bytes(data)
    return folder


def _arguments(dist: Path) -> list[str]:
    """Return the arguments that compare the built files."""
    files = [str(dist / name) for name in _FILES]
    return ["--repository", "owner/project", "--tag", "v1.2.3", *files]


def test_equal_assets_are_named_with_their_digests(
    dist: Path, origin: tuple[ssl.SSLContext, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Every file asks for the asset of its own name, once."""
    served = {f"{_RELEASE}/{name}": Response(data) for name, data in _FILES.items()}
    with release_transport(origin, served) as requests:
        assert main(_arguments(dist)) == 0
    assert requests == list(served)
    assert capsys.readouterr() == (_REPORT, "")


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        pytest.param(
            Response(b"other content." * 100),
            "release asset project-1.2.3.tar.gz has other bytes than the built file",
            id="other bytes",
        ),
        pytest.param(
            Response(b"source archive" * 101),
            "release asset project-1.2.3.tar.gz exceeds its byte bound",
            id="longer",
        ),
        pytest.param(
            Response(b"", status=404),
            "cannot retrieve pinned release asset project-1.2.3.tar.gz",
            id="missing",
        ),
    ],
)
def test_one_different_asset_refuses_the_release(
    dist: Path,
    origin: tuple[ssl.SSLContext, Path],
    capsys: pytest.CaptureFixture[str],
    answer: Response,
    message: str,
) -> None:
    """No digest is printed, also not that of the equal file."""
    wheel, archive = _FILES
    served = {f"{_RELEASE}/{wheel}": Response(_FILES[wheel]), f"{_RELEASE}/{archive}": answer}
    with release_transport(origin, served):
        assert main(_arguments(dist)) == 1
    assert capsys.readouterr() == ("", f"release assets refused: {message}\n")


def test_a_file_that_was_not_built_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A pattern without a match reaches the program as a name and asks for nothing."""
    assert main(["--repository", "o/p", "--tag", "v1", str(tmp_path / "*.whl")]) == 1
    printed = capsys.readouterr()
    assert printed.out == ""
    assert printed.err.startswith("release assets refused: ")


def test_a_tag_is_one_part_of_the_address(
    dist: Path, origin: tuple[ssl.SSLContext, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """A slash in a tag is written as GitHub writes it."""
    name = "project-1.2.3.tar.gz"
    address = f"/owner/project/releases/download/package%2Fv1/{name}"
    arguments = ["--repository", "owner/project", "--tag", "package/v1", str(dist / name)]
    with release_transport(origin, {address: Response(_FILES[name])}) as requests:
        assert main(arguments) == 0
    assert requests == [address]
    assert capsys.readouterr().out.endswith(f"  {name}\n")


@pytest.mark.parametrize("same", [True, False])
def test_the_step_of_the_publication_ends_with_the_result(
    dist: Path, origin: tuple[ssl.SSLContext, Path], same: bool
) -> None:
    """The script that the workflow holds runs unchanged on the built files."""
    workflow = (_ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
    step = workflow.split("- name: Verify distributions match release assets\n")[1]
    script = re.split(r"^      - ", step.split("        run: |\n")[1], flags=re.MULTILINE)[0]
    served = {
        f"{_RELEASE}/{name}": Response(data if same else data[::-1])
        for name, data in _FILES.items()
    }
    with release_transport(origin, served):
        completed = subprocess.run(
            ["/bin/bash", "-c", script],
            cwd=dist.parent,
            env={
                **os.environ,
                "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
                "PYTHONPATH": str(_ROOT),
                "GITHUB_REPOSITORY": "owner/project",
                "RELEASE_TAG": "v1.2.3",
            },
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
            check=False,
        )
    assert (completed.returncode, completed.stdout) == ((0, _REPORT) if same else (1, ""))
