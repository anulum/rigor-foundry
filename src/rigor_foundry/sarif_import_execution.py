# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one run of an import-only profile behind the attested write bound
"""Run an import-only profile through the audited profile path and collect its second output.

The run is the built-in JSON profile run, with one more argument and one more inherited
descriptor. Bubblewrap starts the sandbox and waits on a block descriptor; this process reads
the sandbox child's process id from Bubblewrap's info descriptor, confirms it is that child,
sets its soft and hard file-size limits one byte above the whole-file SARIF limit, and only
then lets the tool start. The tool's own writes, temporary files included, are
bounded while it runs, so an over-large output fails the run instead of being cut. A child
that cannot be confirmed and capped is ended before it starts the tool. The SARIF is read
only when the JSON evidence is complete, and the evidence is returned only with it.
"""

from __future__ import annotations

import json
import operator
import os
import select
import subprocess  # nosec B404
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final, final

from .adapter_profiles import AdapterProfileEvidence
from .adapters import _run_profile_adapter
from .git_provenance import GitTrustPolicy
from .policy_models import AdapterSpec
from .sarif_import_channel import SecondOutputChannel
from .sarif_import_document import MAX_SARIF_BYTES, SarifImportRefused
from .sarif_import_profile import ImportProfile

LAUNCH_VECTOR_VERSION: Final = "rigor-foundry-bwrap-v2"
CAP_METHOD: Final = "parent-prlimit"
FILE_SIZE_CAP: Final = MAX_SARIF_BYTES + 1
_INFO_LIMIT: Final = 4096


def _unconfirmed(detail: str) -> SarifImportRefused:
    """Return the refusal for a sandbox child that could not be confirmed and capped."""
    return SarifImportRefused("bound-unconfirmed", detail)


def _sandbox_child(info: bytes, bubblewrap: int) -> int:
    """Return the sandbox child that Bubblewrap's info names, once it is confirmed.

    Parameters
    ----------
    info : bytes
        Everything Bubblewrap wrote to its info descriptor before closing it.
    bubblewrap : int
        The process id of the Bubblewrap process this run started.

    Returns
    -------
    int
        The sandbox child's process id in this process's namespace.

    Raises
    ------
    SarifImportRefused
        With ``bound-unconfirmed`` unless the info is a JSON object naming an integer
        child and its process namespace, and that live child is this Bubblewrap's child
        and the first process of that namespace.
    """
    try:
        data = json.loads(info)
        child = operator.index(data["child-pid"])
        namespace = operator.index(data["pid-namespace"])
        status = Path(f"/proc/{child}/status").read_text(encoding="utf-8")
        observed_namespace = os.stat(f"/proc/{child}/ns/pid").st_ino
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise _unconfirmed("the sandbox info names no live sandbox child") from exc
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    # The info descriptor's only writer is the attested Bubblewrap this run started, which
    # names its own child, the first process of the namespace it reports. The one real
    # event this guards is outside the run: something kills the blocked child, and its
    # process id is reused before the status read. Only this check then stops the cap from
    # landing on a stranger. Nothing the run can arrange produces that, so this refusal
    # stays untested (CEO §8 note, f636 ruling on unit 1).
    if (
        fields.get("PPid", "").split() != [str(bubblewrap)]
        or fields.get("NSpid", "").split() != [str(child), "1"]
        or observed_namespace != namespace
    ):
        raise _unconfirmed("the sandbox info does not name this run's sandbox child")
    return child


@final
class SecondOutputRun:
    """The second-output hook of one import-profile run."""

    def __init__(self, profile: ImportProfile, channel: SecondOutputChannel) -> None:
        """Bind one profile and its channel for one run.

        Parameters
        ----------
        profile : ImportProfile
            The import-only profile.
        channel : SecondOutputChannel
            The open second-output channel.
        """
        self.profile = profile
        self.channel = channel
        self.evidence: AdapterProfileEvidence | None = None
        self.stdout = b""
        self.stderr = b""
        self.sarif: bytes | None = None
        self.sandbox_identity: str | None = None
        self._descriptors: dict[str, int] = {}

    def command_arguments(
        self, configuration_path: str, target_paths: tuple[str, ...]
    ) -> tuple[str, ...]:
        """Return the import profile's arguments, with relative targets and the channel path.

        Parameters
        ----------
        configuration_path : str
            The configuration path inside the sandbox.
        target_paths : tuple[str, ...]
            The workspace's relative targets.

        Returns
        -------
        tuple[str, ...]
            The tool's arguments.
        """
        return self.profile.command_arguments(configuration_path, target_paths, self.channel.path)

    def wrap(
        self, launch: tuple[str, ...], descriptors: tuple[int, ...], sandbox_identity: str
    ) -> tuple[tuple[str, ...], tuple[int, ...]]:
        """Make the sandbox report its child and wait for the bound, and pass the channel.

        Parameters
        ----------
        launch : tuple[str, ...]
            The unchanged Bubblewrap launch vector.
        descriptors : tuple[int, ...]
            The descriptors that launch inherits.
        sandbox_identity : str
            The identity digest of the attested Bubblewrap that runs the launch.

        Returns
        -------
        tuple[tuple[str, ...], tuple[int, ...]]
            The launch vector with Bubblewrap's info and block descriptors, and the
            descriptors it inherits.
        """
        self.sandbox_identity = sandbox_identity
        info_read, info_write = os.pipe()
        block_read, block_write = os.pipe()
        self._descriptors = {
            "info_read": info_read,
            "info_write": info_write,
            "block_read": block_read,
            "block_write": block_write,
        }
        options = ("--info-fd", str(info_write), "--block-fd", str(block_read))
        return (
            (launch[0], *options, *launch[1:]),
            (*descriptors, info_write, block_read, self.channel.descriptor),
        )

    def started(self, process: subprocess.Popen[bytes], deadline: float) -> None:
        """Bound the sandbox child before it starts the tool, then let it start.

        Bubblewrap starts the tool as soon as its block descriptor is written to or
        closed, so on any failure here the block descriptor stays open: the caller ends
        the process tree first, and only ``close`` then closes it.

        Parameters
        ----------
        process : subprocess.Popen[bytes]
            The Bubblewrap process the launch started.
        deadline : float
            The run's monotonic deadline.

        Raises
        ------
        SarifImportRefused
            With ``bound-unconfirmed`` if the child is not reported by the deadline, is
            not confirmed, or cannot be given the bound.
        """
        # Unix-only, so imported here: only a started Linux sandbox reaches this point,
        # and the module keeps importing on every platform.
        import resource

        for name in ("info_write", "block_read"):
            os.close(self._descriptors.pop(name))
        info_read, block_write = self._descriptors["info_read"], self._descriptors["block_write"]
        info = b""
        while True:
            ready, _, _ = select.select([info_read], [], [], max(deadline - time.monotonic(), 0))
            if not ready:
                raise _unconfirmed("the sandbox did not report its child before the deadline")
            chunk = os.read(info_read, _INFO_LIMIT - len(info))
            if not chunk:
                break
            info += chunk
        child = _sandbox_child(info, process.pid)
        try:
            resource.prlimit(child, resource.RLIMIT_FSIZE, (FILE_SIZE_CAP, FILE_SIZE_CAP))
        except OSError as exc:
            raise _unconfirmed("the sandbox child cannot be given the bound") from exc
        os.write(block_write, b"\n")
        os.close(self._descriptors.pop("block_write"))

    def close(self) -> None:
        """Close this run's remaining info and block descriptors; closing twice is harmless."""
        while self._descriptors:
            os.close(self._descriptors.popitem()[1])

    def complete(self, evidence: AdapterProfileEvidence, stdout: bytes, stderr: bytes) -> None:
        """Keep the run's evidence and output, and read the SARIF only after a complete run.

        Parameters
        ----------
        evidence : AdapterProfileEvidence
            The base JSON profile evidence.
        stdout : bytes
            The run's standard output.
        stderr : bytes
            The run's standard error.
        """
        self.evidence, self.stdout, self.stderr = evidence, stdout, stderr
        if evidence.complete:
            self.sarif = self.channel.read()


@dataclass(frozen=True)
class ImportRun:
    """The outcome of one complete import-profile run: its JSON evidence and both outputs."""

    profile: ImportProfile
    evidence: AdapterProfileEvidence
    stdout: bytes
    stderr: bytes
    sarif: bytes
    sandbox_identity: str
    tracked_content_digest: str

    @property
    def launch_vector(self) -> dict[str, object]:
        """Return the identity of the bounded launch that produced the outputs."""
        return {
            "version": LAUNCH_VECTOR_VERSION,
            "sandbox_identity": self.sandbox_identity,
            "file_size_cap": FILE_SIZE_CAP,
            "cap_method": CAP_METHOD,
        }


def run_import_profile(
    repository: Path,
    profile: ImportProfile,
    *,
    configuration_path: str,
    target_paths: tuple[str, ...],
    timeout_seconds: int,
    expected_tracked_content_digest: str,
    git_trust_policy: GitTrustPolicy | None = None,
) -> ImportRun:
    """Run one import-only profile on a repository's exact tracked content.

    Parameters
    ----------
    repository : Path
        The Git checkout to scan.
    profile : ImportProfile
        The import-only profile.
    configuration_path : str
        The tracked configuration file.
    target_paths : tuple[str, ...]
        The tracked targets.
    timeout_seconds : int
        The run's timeout.
    expected_tracked_content_digest : str
        The tracked content digest of the inventory the SARIF will be anchored against. The
        run refuses any other tracked content, so a checkout that moves between that
        inventory and the run cannot anchor another content's findings.
    git_trust_policy : GitTrustPolicy | None
        The Git trust contract for the tracked workspace.

    Returns
    -------
    ImportRun
        The complete run.

    Raises
    ------
    SarifImportRefused
        With ``incomplete-evidence`` unless the JSON run is complete, or ``bound-unconfirmed``
        if the sandbox child could not be confirmed and capped before the tool started.
    RuntimeError
        If the checkout's tracked content is not the expected content.
    """
    spec = AdapterSpec.from_dict(
        {
            "name": profile.name,
            "profile": profile.base.name,
            "configuration_path": configuration_path,
            "target_paths": list(target_paths),
            "timeout_seconds": timeout_seconds,
            "scope": "full",
            "working_directory": ".",
            "required": True,
        },
        0,
    )
    with SecondOutputChannel() as channel:
        run = SecondOutputRun(profile, channel)
        try:
            _run_profile_adapter(
                repository,
                spec,
                git_trust_policy=git_trust_policy,
                expected_tracked_content_digest=expected_tracked_content_digest,
                second_output=run,
            )
        finally:
            run.close()
    if run.evidence is None or run.sarif is None or run.sandbox_identity is None:
        raise SarifImportRefused("incomplete-evidence", "only a complete run has a second output")
    return ImportRun(
        profile,
        run.evidence,
        run.stdout,
        run.stderr,
        run.sarif,
        run.sandbox_identity,
        expected_tracked_content_digest,
    )
