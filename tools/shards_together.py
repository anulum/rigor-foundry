# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — several partitions of the tests beside each other on one machine
"""Run the partitions that one hosted machine gets, one process for each, at the same time.

A hosted machine has four processors and a run of pytest uses one. Every partition stays a run
of its own, with its own folder, observations and coverage, so nothing else has to know which
machine it ran on. Each line of output begins with the number of its partition.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor

from tools.test_shard_evidence import require


def shards_of(machine: int, machines: int, together: int) -> list[int]:
    """Return the partitions of one machine out of ``machines * together``.

    Parameters
    ----------
    machine : int
        Zero-based number of the machine.
    machines : int
        How many machines share the work.
    together : int
        How many partitions each of them runs at the same time.

    Returns
    -------
    list[int]
        Their zero-based numbers. Neighbours go to different machines, because the plan gives
        the longest modules to the first partitions.
    """
    require(together > 0 and 0 <= machine < machines)
    return [machine + machines * turn for turn in range(together)]


def _follow(name: str, command: Sequence[str]) -> int:
    """Run one command, write each line under its name as it comes, and return its status."""
    with subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        encoding="utf-8",
        errors="replace",
    ) as running:
        for line in running.stdout or ():
            sys.stdout.write(f"[{name}] {line.rstrip()}\n")
            sys.stdout.flush()
    return running.returncode


def run_together(module: str, shards: Sequence[int], options: Sequence[str]) -> int:
    """Start the launcher once for each partition and wait until every one has ended.

    Parameters
    ----------
    module : str
        The launcher of one partition, as Python's ``-m`` names it.
    shards : Sequence[int]
        The partitions to run.
    options : Sequence[str]
        What every launcher gets besides its partition.

    Returns
    -------
    int
        Zero when every launcher ended with zero, otherwise the first other status in the order
        of the partitions. A failure ends none of the others, so one run shows all of them.
    """
    commands = {
        str(shard): [sys.executable, "-m", module, "--index", str(shard), *options]
        for shard in shards
    }
    with ThreadPoolExecutor(max_workers=len(commands)) as pool:
        statuses = list(pool.map(_follow, commands, commands.values()))
    return next((status for status in statuses if status != 0), 0)


def launch(
    description: str | None,
    module: str,
    run: Callable[[int, int, int | None], int],
    argv: Sequence[str] | None = None,
) -> int:
    """Read the arguments of a launcher and run its partition or those of one machine.

    Parameters
    ----------
    description : str | None
        What the launcher says about itself.
    module : str
        Its name for Python's ``-m``.
    run : Callable[[int, int, int | None], int]
        Runs one partition, given its number, the complete count and the seed of the order.
    argv : Sequence[str] | None, default=None
        The arguments, or ``None`` for those of the process.

    Returns
    -------
    int
        Zero when every partition passed, otherwise the status of one that did not.
    """
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--index", type=int, required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument(
        "--together",
        type=int,
        help="take index and count as those of a machine that runs so many partitions at once",
    )
    parser.add_argument("--random-order-seed", type=int)
    args = parser.parse_args(argv)
    if args.together is None:
        return run(args.index, args.count, args.random_order_seed)
    given = {
        "--count": args.count * args.together,
        "--random-order-seed": args.random_order_seed,
    }
    options = [
        word
        for name, number in given.items()
        if number is not None
        for word in (name, str(number))
    ]
    return run_together(module, shards_of(args.index, args.count, args.together), options)
