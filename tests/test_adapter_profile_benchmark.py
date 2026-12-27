# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — built-in adapter profile benchmark tests
"""Exercise the real benchmark, its stated uncertainty and its bounded input contract."""

from __future__ import annotations

import json
import math
import re
import subprocess
import sys
from pathlib import Path

import pytest

from benchmarks.adapter_profiles import type_a_uncertainty
from tools._repository import ROOT

GUM_TEMPERATURES = (
    *(96.90, 98.18, 98.25, 98.61, 99.03, 99.49, 99.56, 99.74, 99.89, 100.07),
    *(100.33, 100.42, 100.68, 100.95, 101.11, 101.20, 101.57, 101.84, 102.36, 102.72),
)
"""The 20 repeated observations of JCGM 100:2008, 4.4.3, Table 1."""


def _share_within(factor: float, degrees_of_freedom: int) -> float:
    """Return the exact share of Student's t-distribution between -factor and +factor.

    The finite sums are those of Abramowitz and Stegun, Handbook of Mathematical
    Functions, 26.7.3 for odd and 26.7.4 for even degrees of freedom.

    Parameters
    ----------
    factor : float
        The end of the interval.
    degrees_of_freedom : int
        The degrees of freedom of the distribution.

    Returns
    -------
    float
        The share, between 0 and 1.
    """
    angle = math.atan(factor / math.sqrt(degrees_of_freedom))
    odd = degrees_of_freedom % 2
    term = math.cos(angle) if odd else 1.0
    total = 0.0
    for step in range(2 + odd, degrees_of_freedom + 1, 2):
        total += term
        term *= math.cos(angle) ** 2 * (step - 1) / step
    share = math.sin(angle) * total
    return (angle + share) * 2 / math.pi if odd else share


def test_uncertainty_agrees_with_the_example_of_the_gum() -> None:
    """The mean, deviation and standard uncertainty are those that the GUM prints."""
    result = type_a_uncertainty(GUM_TEMPERATURES)

    assert result["observations"] == 20
    assert result["degrees_of_freedom"] == 19
    assert round(result["mean"], 3) == 100.145
    assert round(result["experimental_standard_deviation"], 3) == 1.489
    assert round(result["standard_uncertainty"], 3) == 0.333
    assert result["coverage_factor"] == 2.09
    assert result["level_of_confidence"] == 0.95


@pytest.mark.parametrize(
    ("durations", "expected"),
    [
        # The deviations are -1 and 1: s = sqrt(2 / 1), u = sqrt(2) / sqrt(2) = 1.
        ((1.0, 3.0), (2, 2.0, math.sqrt(2), 1.0, 1, 12.71, 12.71)),
        # The deviations are -2, 0 and 2: s = sqrt(8 / 2) = 2, u = 2 / sqrt(3).
        ((14.0, 10.0, 12.0), (3, 12.0, 2.0, 2 / math.sqrt(3), 2, 4.30, 8.6 / math.sqrt(3))),
        # In seconds, the scatter of a millisecond must not be rounded away.
        ((0.0001, 0.0003), (2, 0.0002, math.sqrt(2) / 1e4, 0.0001, 1, 12.71, 0.001271)),
        ((0.0, 0.0), (2, 0.0, 0.0, 0.0, 1, 12.71, 0.0)),
    ],
)
def test_uncertainty_agrees_with_a_calculation_by_hand(
    durations: tuple[float, ...], expected: tuple[float, ...]
) -> None:
    """Few observations get the wide factor of Student's t and not a factor of 2.

    Parameters
    ----------
    durations : tuple[float, ...]
        The observations.
    expected : tuple[float, ...]
        Their number, mean, deviation, standard uncertainty, degrees of freedom, coverage
        factor and expanded uncertainty.
    """
    result = type_a_uncertainty(durations)
    names = (
        "observations",
        "mean",
        "experimental_standard_deviation",
        "standard_uncertainty",
        "degrees_of_freedom",
        "coverage_factor",
        "expanded_uncertainty",
    )
    assert [result[name] for name in names] == pytest.approx(expected)


@pytest.mark.parametrize("observations", range(2, 21))
def test_coverage_factor_encloses_95_percent(observations: int) -> None:
    """Each factor is the exact one, rounded to the two decimal places of the table.

    Parameters
    ----------
    observations : int
        How many durations are evaluated.
    """
    result = type_a_uncertainty([float(value) for value in range(observations)])
    factor = result["coverage_factor"]
    below, above = (_share_within(factor + step, observations - 1) for step in (-0.005, 0.005))
    assert below < result["level_of_confidence"] < above


@pytest.mark.parametrize(
    ("durations", "message"),
    [
        ((), "needs 2 to 20 observations, not 0"),
        ((5.0,), "needs 2 to 20 observations, not 1"),
        ((5.0,) * 21, "needs 2 to 20 observations, not 21"),
        ((5.0, math.nan), "must be finite and not negative, not nan"),
        ((5.0, math.inf), "must be finite and not negative, not inf"),
        ((-0.5, 5.0), "must be finite and not negative, not -0.5"),
    ],
)
def test_uncertainty_refuses_what_it_cannot_evaluate(
    durations: tuple[float, ...], message: str
) -> None:
    """A single run is refused and never gets an uncertainty of 0.

    Parameters
    ----------
    durations : tuple[float, ...]
        The refused observations.
    message : str
        The reason that the error gives.
    """
    with pytest.raises(ValueError, match=re.escape(message)):
        type_a_uncertainty(durations)


def test_published_table_states_the_uncertainty_of_its_three_runs() -> None:
    """The minimum, median and maximum of three runs are all of them, so the mean follows."""
    page = (ROOT / "docs" / "adapter-profiles.md").read_text(encoding="utf-8")
    rows = re.findall(
        r"^\| [^|]+ \| ([\d.]+) ms \| ([\d.]+) ms \| ([\d.]+) ms \| (\d+) ± (\d+) ms \|$",
        page,
        re.MULTILINE,
    )
    assert len(rows) == 3
    for *runs, mean, expanded in rows:
        result = type_a_uncertainty([float(run) for run in runs])
        assert [round(result["mean"]), round(result["expanded_uncertainty"])] == [
            int(mean),
            int(expanded),
        ]


def test_profile_benchmark_executes_all_real_tools() -> None:
    """Two runs report complete OSV, Semgrep, and Trivy measurements and their uncertainty."""
    script = Path(__file__).parents[1] / "benchmarks" / "adapter_profiles.py"
    completed = subprocess.run(  # nosec B603
        (sys.executable, str(script), "--iterations", "2"),
        check=True,
        capture_output=True,
        text=True,
    )
    result = json.loads(completed.stdout)

    assert result["schema_version"] == "1.1"
    assert result["iterations_per_profile"] == 2
    scope = result["uncertainty_scope"]
    assert "JCGM 100:2008" in scope["method"]
    assert "other machines and other load" in scope["not_covered"]
    profiles = result["profiles"]
    assert isinstance(profiles, dict)
    assert set(profiles) == {
        "osv-lockfile-offline-json-v1",
        "semgrep-local-json-v1",
        "trivy-repository-json-v1",
    }
    for evidence in profiles.values():
        assert isinstance(evidence, dict)
        assert evidence["tool_version"]
        fastest, slowest = evidence["minimum_ms"], evidence["maximum_ms"]
        assert 0 < fastest <= evidence["median_ms"] <= slowest
        # Two runs are the fastest and the slowest, so each figure follows from these.
        assert evidence["mean_wall_time"] == {
            "unit": "ms",
            "observations": 2,
            "mean": pytest.approx((fastest + slowest) / 2, abs=0.002),
            "experimental_standard_deviation": pytest.approx(
                (slowest - fastest) / math.sqrt(2), abs=0.002
            ),
            "standard_uncertainty": pytest.approx((slowest - fastest) / 2, abs=0.002),
            "degrees_of_freedom": 1,
            "coverage_factor": 12.71,
            "level_of_confidence": 0.95,
            "expanded_uncertainty": pytest.approx(12.71 * (slowest - fastest) / 2, abs=0.02),
        }


def test_profile_benchmark_cli_explains_its_option() -> None:
    """The help names the option with its bounds."""
    script = Path(__file__).parents[1] / "benchmarks" / "adapter_profiles.py"
    completed = subprocess.run(  # nosec B603
        (sys.executable, str(script), "--help"),
        check=True,
        capture_output=True,
        text=True,
    )
    assert "runs of each profile, 2 to 20 (default: 3)" in completed.stdout


@pytest.mark.parametrize("iterations", ["0", "1", "21"])
def test_profile_benchmark_refuses_runs_without_an_uncertainty(iterations: str) -> None:
    """The script refuses a number of runs that states no uncertainty.

    Parameters
    ----------
    iterations : str
        The refused number of runs.
    """
    script = Path(__file__).parents[1] / "benchmarks" / "adapter_profiles.py"
    rejected = subprocess.run(  # nosec B603
        (sys.executable, str(script), "--iterations", iterations),
        check=False,
        capture_output=True,
        text=True,
    )
    assert rejected.returncode != 0
    assert "iterations must be between 2 and 20" in rejected.stderr
