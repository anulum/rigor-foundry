# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the command line of a gate tool
"""Say how a gate tool was called and which files held its rules.

Each option of a tool has one role. A command is written without what differs from run
to run, and the content of every rule file is named by its digest. An option without a
role is refused, so a new option cannot change a result unseen.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from .audit_primitives import AUDIT_DOMAINS
from .cra_sbom import read_import_file
from .git_provenance import GitRunner, GitTrustPolicy

OptionRole = Literal["rule", "file", "digest", "revision", "value", "flag"]
MAX_RULE_BYTES: Final = 64 * 1024 * 1024
_WRITTEN: Final[Mapping[OptionRole, str]] = {
    "rule": "{path}",
    "file": "{path}",
    "digest": "{digest}",
    "revision": "{revision}",
}


class CommandRefused(ValueError):
    """The command line is not one of the tool's gate runs."""


@dataclass(frozen=True)
class GateCall:
    """One gate run of a tool, read from its command line.

    Attributes
    ----------
    argv : tuple[str, ...]
        The command without what differs from run to run.
    rules : tuple[tuple[str, str], ...]
        The option's name and the SHA-256 of each rule file, sorted.
    given : tuple[tuple[str, str], ...]
        Every option with its value, as given and in that order.
    """

    argv: tuple[str, ...]
    rules: tuple[tuple[str, str], ...]
    given: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class GateTool:
    """What RIGOR knows of a tool that a control can require.

    Attributes
    ----------
    distribution : str
        The normalised name of the tool's Python distribution.
    script : str
        The start script of a gate run.
    subcommand : str
        The subcommand of a gate run.
    domains : tuple[str, ...]
        The audit domains the tool covers, sorted.
    options : Mapping[str, OptionRole]
        The role of every option of the subcommand.
    programs : Callable[[GateCall], dict[str, Path]]
        Finds the programs that such a run starts, by name.
    """

    distribution: str
    script: str
    subcommand: str
    domains: tuple[str, ...]
    options: Mapping[str, OptionRole]
    programs: Callable[[GateCall], dict[str, Path]]

    def read(self, argv: tuple[str, ...]) -> GateCall:
        """Read one command line of the tool.

        Parameters
        ----------
        argv : tuple[str, ...]
            The command line exactly as it was run.

        Returns
        -------
        GateCall
            The command, the rule files and the options.

        Raises
        ------
        CommandRefused
            When it is another command, an option is unknown or shortened, or a value is
            missing.
        """
        if len(argv) < 2 or (Path(argv[0]).name, argv[1]) != (self.script, self.subcommand):
            raise CommandRefused(f"the command is not {self.script} {self.subcommand}")
        given: list[tuple[str, str]] = []
        written: set[tuple[str, ...]] = set()
        rules: set[tuple[str, str]] = set()
        rest = list(argv[2:])
        while rest:
            name, joined, value = rest.pop(0).partition("=")
            role = self.options.get(name)
            if role is None:
                raise CommandRefused(f"{name} is not an option with a known role")
            if role == "flag":
                if joined:
                    raise CommandRefused(f"{name} takes no value")
                given.append((name, ""))
                written.add((name,))
                continue
            if not joined:
                if not rest or rest[0] in self.options:
                    raise CommandRefused(f"{name} has no value")
                value = rest.pop(0)
            given.append((name, value))
            written.add((name, _WRITTEN.get(role, value)))
            if role == "rule":
                data = read_import_file(Path(value), maximum_bytes=MAX_RULE_BYTES, label=name)[0]
                rules.add((name.removeprefix("--"), hashlib.sha256(data).hexdigest()))
        words = [word for pair in sorted(written) for word in pair]
        return GateCall(
            argv=(self.script, self.subcommand, *words),
            rules=tuple(sorted(rules)),
            given=tuple(given),
        )


def _rigor_programs(call: GateCall) -> dict[str, Path]:
    """Return Git, and the program that checks signatures when signers are given."""
    named = dict(call.given)
    limits = {
        parameter: named[option]
        for option, parameter in (
            ("--git-min-version", "minimum_version"),
            ("--git-max-version-exclusive", "maximum_version_exclusive"),
        )
        if option in named
    }
    runner = GitRunner(
        GitTrustPolicy(
            executable=named.get("--git-executable", "git"),
            trusted_roots=tuple(
                value for option, value in call.given if option == "--git-trust-root"
            ),
            **limits,
        )
    )
    programs = {"git": Path(runner.provenance.resolved_path)}
    if "--allowed-signers" in named:
        signer = runner.trusted_program("ssh-keygen")
        if signer is None:
            raise CommandRefused("the run names signers, but no trusted ssh-keygen exists")
        programs["ssh-keygen"] = signer
    return programs


_RIGOR_OPTIONS: Final[Mapping[str, OptionRole]] = {
    # The rules: what decides the result, whatever repository is judged.
    "--allowed-signers": "rule",
    "--callee-policy": "rule",
    "--decision-record": "rule",
    "--evidence-map": "rule",
    "--owner-decision": "rule",
    "--pack": "rule",
    "--practice-mapping": "rule",
    "--profile": "rule",
    "--registry": "rule",
    "--repository-profile": "rule",
    "--review-trust-policy": "rule",
    "--reviewer-roster": "rule",
    "--sigstore-root": "rule",
    "--standards-profile": "rule",
    "--trust-store": "rule",
    # What is judged, the evidence about it, and the result. The locks follow from the
    # statements, so a statement cannot hold their digest.
    "--adapter-locks": "file",
    "--control-assessment": "file",
    "--evidence-root": "file",
    "--generation-record": "file",
    "--gh-verification-record": "file",
    "--ordinantia-profile": "file",
    "--ordinantia-receipt": "file",
    "--out": "file",
    "--pr-base": "file",
    "--public-inventory": "file",
    "--publication-decision": "file",
    "--release-assets": "file",
    "--release-base": "file",
    "--release-bundle": "file",
    "--release-scope": "file",
    "--release-verification": "file",
    "--repository": "file",
    "--snapshot": "file",
    "--surface-inventory": "file",
    # The digest that a file must have.
    "--adapter-locks-sha256": "digest",
    "--callee-policy-sha256": "digest",
    "--evidence-map-sha256": "digest",
    "--generation-record-sha256": "digest",
    "--gh-verification-record-sha256": "digest",
    "--ordinantia-profile-sha256": "digest",
    "--ordinantia-receipt-sha256": "digest",
    "--pr-base-sha256": "digest",
    "--profile-sha256": "digest",
    "--public-inventory-sha256": "digest",
    "--publication-decision-sha256": "digest",
    "--registry-sha256": "digest",
    "--release-assets-sha256": "digest",
    "--release-base-sha256": "digest",
    "--release-scope-sha256": "digest",
    "--release-verification-sha256": "digest",
    "--review-trust-policy-digest": "digest",
    "--reviewer-roster-sha256": "digest",
    "--sigstore-root-sha256": "digest",
    "--surface-inventory-sha256": "digest",
    "--revision": "revision",
    # Kept as given.
    "--git-executable": "value",
    "--git-max-version-exclusive": "value",
    "--git-min-version": "value",
    "--git-trust-root": "value",
    "--kind": "value",
    "--name": "value",
    "--standards-profile-path": "value",
    "--dry-run": "flag",
}

# The domains of the controls that ask for either tool; none is about module size.
_CONTROL_DOMAINS: Final = tuple(sorted(set(AUDIT_DOMAINS) - {"godfile-responsibility"}))

GATE_TOOLS: Final[Mapping[str, GateTool]] = {
    "rigor-gate": GateTool(
        distribution="rigor-foundry",
        script="rigor",
        subcommand="standards-audit",
        domains=_CONTROL_DOMAINS,
        options=_RIGOR_OPTIONS,
        programs=_rigor_programs,
    ),
    "ordinantia-scanner": GateTool(
        distribution="ordinantia",
        script="ordinantia",
        subcommand="scan-evidence",
        domains=_CONTROL_DOMAINS,
        options={"--json": "flag", "--root": "file"},
        programs=lambda _call: {},
    ),
}
