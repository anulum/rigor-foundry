# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what the tool installers do with the bytes of a download
"""Run the installers against their unchanged addresses, served over real HTTPS.

The environment sets a proxy and a trusted certificate, as a user does. The proxy ends the
tunnel at a local server, so the bytes are ours and only the pins can refuse them.
"""

from __future__ import annotations

import hashlib
import ssl
import stat
from collections.abc import Callable
from pathlib import Path

import pytest
from tls_origin import issue_certificate
from trivy_installer_support import Response, release_transport

from tools import (
    install_bubblewrap,
    install_buildx,
    install_codeql,
    install_cue,
    install_osv_scanner,
    install_typos,
)
from tools.pinned_download import PinnedAsset

_OTHER = b"not the pinned release\n"
_BUBBLEWRAP = (
    f"/ubuntu/pool/main/b/bubblewrap/{install_bubblewrap.BUBBLEWRAP_PACKAGE_NAME}",
    bytes(install_bubblewrap.BUBBLEWRAP_PACKAGE_BYTES),
)
_BUILDX = f"/docker/buildx/releases/download/v{install_buildx.BUILDX_VERSION}"
_CODEQL = f"/github/codeql-action/releases/download/codeql-bundle-v{install_codeql.CODEQL_VERSION}"
_CUE = f"/cue-lang/cue/releases/download/v{install_cue.CUE_VERSION}"
_OSV = f"/google/osv-scanner/releases/download/v{install_osv_scanner.OSV_SCANNER_VERSION}"
_TYPOS = f"/crate-ci/typos/releases/download/v{install_typos.TYPOS_VERSION}"


@pytest.fixture(scope="module")
def origin(tmp_path_factory: pytest.TempPathFactory) -> tuple[ssl.SSLContext, Path]:
    """Return a server's TLS context for the download hosts and the certificate to trust.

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
        tmp_path_factory.mktemp("installers-tls"), dns_names=("github.com", "security.ubuntu.com")
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    return context, certificate


@pytest.mark.parametrize(
    ("main", "served", "message"),
    [
        pytest.param(
            install_bubblewrap.main,
            (_BUBBLEWRAP,),
            "Bubblewrap package digest",
            id="bubblewrap",
        ),
        pytest.param(
            install_buildx.main,
            (
                (f"{_BUILDX}/{install_buildx.BUILDX_CHECKSUM_NAME}", _OTHER),
                (f"{_BUILDX}/{install_buildx.BUILDX_ASSET_NAME}", _OTHER),
            ),
            "Buildx checksum document digest",
            id="buildx",
        ),
        pytest.param(
            install_codeql.main,
            ((f"{_CODEQL}/{install_codeql.CODEQL_CHECKSUM_NAME}", _OTHER),),
            "CodeQL checksum document digest",
            id="codeql",
        ),
        pytest.param(
            install_cue.main,
            ((f"{_CUE}/{install_cue.CUE_ARCHIVE_NAME}", _OTHER),),
            "CUE archive digest",
            id="cue",
        ),
        pytest.param(
            install_osv_scanner.main,
            (
                (f"{_OSV}/{install_osv_scanner.OSV_SCANNER_CHECKSUM_NAME}", _OTHER),
                (f"{_OSV}/{install_osv_scanner.OSV_SCANNER_BINARY_NAME}", _OTHER),
            ),
            "OSV-Scanner checksum document digest",
            id="osv-scanner",
        ),
        pytest.param(
            install_typos.main,
            ((f"{_TYPOS}/{install_typos.TYPOS_ARCHIVE_NAME}", _OTHER),),
            "Typos archive digest",
            id="typos",
        ),
    ],
)
def test_an_installer_fetches_its_release_and_refuses_other_bytes(
    tmp_path: Path,
    origin: tuple[ssl.SSLContext, Path],
    main: Callable[[list[str]], int],
    served: tuple[tuple[str, bytes], ...],
    message: str,
) -> None:
    """The command asks for each release file once, and installs nothing it did not pin.

    Parameters
    ----------
    tmp_path : Path
        Owned directory of the destination.
    origin : tuple[ssl.SSLContext, Path]
        The server's TLS context and certificate.
    main : Callable[[list[str]], int]
        The installer's command.
    served : tuple[tuple[str, bytes], ...]
        The paths it has to ask for, in order, and the bytes it gets.
    message : str
        What the refusal names.
    """
    destination = tmp_path / "bin" / "tool"
    responses = {path: Response(body) for path, body in served}
    with (
        release_transport(origin, responses) as requests,
        pytest.raises(ValueError, match=message),
    ):
        main(["--destination", str(destination)])
    assert requests == [path for path, _body in served]
    assert list(tmp_path.iterdir()) == []


def test_the_codeql_bundle_is_streamed_verified_and_replaced(
    tmp_path: Path, origin: tuple[ssl.SSLContext, Path]
) -> None:
    """The bundle replaces the old file only with its pinned bytes, and leaves no other file.

    Parameters
    ----------
    tmp_path : Path
        Owned directory of the destination.
    origin : tuple[ssl.SSLContext, Path]
        The server's TLS context and certificate.
    """
    payload = bytes(range(256)) * 5000
    bundle = PinnedAsset(
        "small bundle", "https://github.com/small-bundle", len(payload), exact=True
    )
    digest = hashlib.sha256(payload).hexdigest()
    document = f"{install_codeql.CODEQL_BUNDLE_DIGEST}  {install_codeql.CODEQL_BUNDLE_NAME}\n"
    responses = {
        f"{_CODEQL}/{install_codeql.CODEQL_CHECKSUM_NAME}": Response(document.encode()),
        "/small-bundle": Response(payload),
    }
    destination = tmp_path / "bundle.tar.zst"
    destination.write_bytes(b"superseded bundle")
    with release_transport(origin, responses) as requests:
        with pytest.raises(ValueError, match="CodeQL bundle digest"):
            install_codeql.install_codeql_bundle(
                destination, bundle=bundle, bundle_digest="0" * 64
            )
        assert destination.read_bytes() == b"superseded bundle"
        assert list(tmp_path.iterdir()) == [destination]
        installed = install_codeql.install_codeql_bundle(
            destination, bundle=bundle, bundle_digest=digest
        )
    assert installed == destination.absolute()
    assert destination.read_bytes() == payload
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert list(tmp_path.iterdir()) == [destination]
    assert requests == [*responses, *responses]
