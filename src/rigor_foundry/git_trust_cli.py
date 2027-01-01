# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Git trust options of the commands
"""The options that every command which starts Git shares."""

from __future__ import annotations

import argparse
from pathlib import Path

from .git_provenance import (
    DEFAULT_MAXIMUM_GIT_VERSION_EXCLUSIVE,
    DEFAULT_MINIMUM_GIT_VERSION,
    GitTrustPolicy,
)


def git_trust_policy(args: argparse.Namespace) -> GitTrustPolicy:
    """Build the explicit runtime trust policy shared by Git-using commands.

    Parameters
    ----------
    args : argparse.Namespace
        The arguments of a command with the options of ``add_git_trust_arguments``.

    Returns
    -------
    GitTrustPolicy
        The policy that the options state.

    Raises
    ------
    ValueError
        If an absolute executable comes without a trusted root.
    """
    roots = tuple(str(path) for path in args.git_trust_root)
    executable = str(args.git_executable)
    if Path(executable).is_absolute() and not roots:
        raise ValueError("an absolute --git-executable requires --git-trust-root")
    return GitTrustPolicy(
        executable=executable,
        trusted_roots=roots,
        minimum_version=str(args.git_min_version),
        maximum_version_exclusive=str(args.git_max_version_exclusive),
    )


def add_git_trust_arguments(parser: argparse.ArgumentParser) -> None:
    """Add portable, fail-closed Git provenance controls to one command.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        The parser of the command.
    """
    parser.add_argument(
        "--git-executable",
        default="git",
        help="Absolute executable or basename searched only below trusted roots.",
    )
    parser.add_argument(
        "--git-trust-root",
        action="append",
        default=[],
        help="Normalised absolute executable root; repeat to declare ordered roots.",
    )
    parser.add_argument("--git-min-version", default=DEFAULT_MINIMUM_GIT_VERSION)
    parser.add_argument(
        "--git-max-version-exclusive",
        default=DEFAULT_MAXIMUM_GIT_VERSION_EXCLUSIVE,
    )
