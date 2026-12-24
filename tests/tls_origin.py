# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — throwaway TLS certificates for local origins

"""Issue a throwaway self-signed certificate that only one test's processes trust.

A local HTTPS origin presents it, and the client processes trust it through their
own environment (``SSL_CERT_FILE``, ``CURL_CA_BUNDLE``), never through the host's
trust store. The certificate carries the key identifiers, key usages and server
authentication purpose that strict verification (Python 3.13 and later) requires.
"""

from __future__ import annotations

import contextlib
import datetime
import ipaddress
import os
import ssl
import threading
from collections.abc import Callable, Iterator, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def issue_certificate(
    directory: Path, *, dns_names: Sequence[str] = (), ip_addresses: Sequence[str] = ()
) -> tuple[Path, Path]:
    """Write a one-hour self-signed certificate and its key for the given names.

    Parameters
    ----------
    directory : Path
        Owned directory for the two PEM files.
    dns_names : Sequence[str]
        Host names the certificate is valid for.
    ip_addresses : Sequence[str]
        IP addresses the certificate is valid for.

    Returns
    -------
    tuple[Path, Path]
        The certificate, which is also the trust anchor, and the private key.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "RigorFoundry test origin")])
    public = key.public_key()
    now = datetime.datetime.now(datetime.UTC)
    names: list[x509.GeneralName] = [x509.DNSName(host) for host in dns_names]
    names += [x509.IPAddress(ipaddress.ip_address(address)) for address in ip_addresses]
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
        .sign(key, hashes.SHA256())
    )
    certificate_file = directory / "origin.pem"
    key_file = directory / "origin.key"
    certificate_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return certificate_file, key_file


@contextlib.contextmanager
def serve_https(
    certificate: tuple[Path, Path], respond: Callable[[BaseHTTPRequestHandler], None]
) -> Iterator[int]:
    """Run an HTTPS server on the loopback address that this process trusts until the end.

    The trust and the way around a proxy come from the process's environment, which is
    put back afterwards.

    Parameters
    ----------
    certificate : tuple[Path, Path]
        The server's certificate and key.
    respond : Callable[[BaseHTTPRequestHandler], None]
        What answers each GET request.

    Yields
    ------
    int
        The server's port.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(*certificate)

    class Handler(BaseHTTPRequestHandler):
        """Hand each request over TLS to ``respond``."""

        def setup(self) -> None:
            """Negotiate TLS on the accepted connection."""
            self.request = context.wrap_socket(self.request, server_side=True)
            super().setup()

        def finish(self) -> None:
            """Close the encrypted connection, which the server does not know."""
            super().finish()
            self.request.close()

        def do_GET(self) -> None:
            """Answer the request."""
            respond(self)

        def log_message(self, format: str, *args: object) -> None:
            """Keep the request lines out of the test's output.

            Parameters
            ----------
            format : str
                The message format the base class passes.
            *args : object
                Its arguments.
            """

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    # Closing the server waits for the threads of its requests only if they are no daemons.
    server.daemon_threads = False
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    before = dict(os.environ)
    os.environ.update({"SSL_CERT_FILE": str(certificate[0]), "no_proxy": "*", "NO_PROXY": "*"})
    worker.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        worker.join()
        # C code reads the environment without a lock, so it changes only while no thread runs.
        os.environ.clear()
        os.environ.update(before)
