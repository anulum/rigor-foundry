# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — scientific and numerical correctness scanner tests
"""Verify precise numerical-test candidates over real tracked repositories."""

from __future__ import annotations

import collections
import random
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.candidate_anchor import TrackedBlobAnchor
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.models import AuditPolicy, Candidate
from rigor_foundry.scanner import scan_repository
from rigor_foundry.scientific import scan_scientific


def test_public_scan_finds_exact_float_and_unseeded_stochastic_tests(tmp_path: Path) -> None:
    """Find anchored exact-float and unseeded-test candidates while preserving seeded alternatives."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text(
        "src/pkg/core.py",
        "# SPDX-License-" + "Identifier: Apache-2.0\nVALUE = 1\n",
    )
    repository.write_text(
        "tests/test_numeric.py",
        "import math\nimport random as rng\nimport numpy as np\n"
        "from random import uniform as draw\n\n"
        "def test_exact(value):\n"
        "    assert value == 0.3\n"
        "    assert value != -0.2\n\n"
        "def test_approx(value):\n"
        "    assert value == approx(0.3)\n"
        "    assert math.isclose(value, 0.3)\n"
        "    assert value == 3\n\n"
        "def test_random():\n"
        "    assert rng.random() >= 0.0\n"
        "    rng.seed(7)\n"
        "    assert rng.random() >= 0.0\n\n"
        "def test_numpy():\n"
        "    generator = np.random.default_rng()\n"
        "    assert generator is not None\n\n"
        "def test_imported():\n"
        "    assert draw(0, 1) >= 0\n\n"
        "def test_seeded():\n"
        "    rng.seed(7)\n"
        "    np.random.seed(seed=9)\n"
        "    assert rng.random() >= 0\n"
        "    assert np.random.normal() >= -100\n"
        "    assert rng.Random(3).random() >= 0\n"
        "    assert np.random.default_rng(4) is not None\n",
    )
    repository.write_policy(required_domains=frozenset({"scientific-numerical-correctness"}))
    repository.commit()

    report = scan_repository(repository.root)
    candidates = tuple(item for item in report.candidates if item.rule_id.startswith("SN"))
    assert collections.Counter(item.rule_id for item in candidates) == {
        "SN001-exact-float-equality-in-test": 1,
        "SN002-unseeded-stochastic-test": 3,
    }
    exact = candidates[0]
    assert exact.category == "scientific"
    assert exact.symbol == "test_exact"
    assert exact.confidence == "high"
    assert isinstance(exact.anchor, TrackedBlobAnchor)
    assert "occurrences=2" in exact.evidence
    assert Candidate.from_dict(exact.to_dict()) == exact
    assert not any(
        item.rule_id == "GV004-uncontrolled-required-domain"
        and item.symbol == "scientific-numerical-correctness"
        for item in report.candidates
    )


def test_scanner_requires_python_test_scope_and_parseable_text(tmp_path: Path) -> None:
    """Exclude non-test paths and reject unparseable or non-text sources from scientific candidates."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("src/pkg/module.py", "def helper(value):\n    return value == 0.5\n")
    repository.write_text("scripts/test_like.py", "def helper(value):\n    return value == 0.5\n")
    repository.write_text("tests/test_broken.py", "def test_value(:\n")
    repository.write_bytes("tests/test_binary.py", b"\xff\xfe")
    policy_path = repository.write_policy()
    repository.commit()
    assert (
        scan_scientific(load_git_inventory(repository.root), AuditPolicy.from_path(policy_path))
        == ()
    )


def test_import_aliases_seed_order_none_and_class_tests_are_bounded(tmp_path: Path) -> None:
    """Track random import aliases and reject absent, late or None seeds in actual test source."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text(
        "tests/test_aliases.py",
        "import os\nimport numpy\nimport numpy.random\nimport numpy.random as npr\n"
        "from pathlib import Path\n"
        "from numpy import array, random as numpy_random\n"
        "from numpy.random import Generator, default_rng, seed as np_seed\n"
        "from numpy.random import normal as sample\n"
        "from random import Random, SystemRandom, random, seed\n\n"
        "class TestNumbers:\n"
        "    def test_late_seed(self):\n"
        "        assert random() >= 0\n"
        "        seed(5)\n\n"
        "    async def test_none_seed(self):\n"
        "        seed(None)\n"
        "        assert random() >= 0\n\n"
        "    def test_auxiliary_version_is_not_seed(self):\n"
        "        seed(a=None, version=2)\n"
        "        assert random() >= 0\n\n"
        "    def test_positional_none_is_not_seed(self):\n"
        "        seed(None, 2)\n"
        "        assert random() >= 0\n\n"
        "    def test_version_only_is_not_seed(self):\n"
        "        seed(version=2)\n"
        "        assert random() >= 0\n\n"
        "def test_numpy_alias():\n"
        "    assert npr.normal() >= 0\n\n"
        "def test_imported_numpy():\n"
        "    assert sample() >= 0\n\n"
        "def test_constructors():\n"
        "    assert Random() is not None\n"
        "    assert npr.default_rng(seed=None) is not None\n\n"
        "def test_safe_constructors():\n"
        "    assert Random(3) is not None\n"
        "    assert npr.default_rng(3) is not None\n"
        "    assert default_rng(4) is not None\n"
        "    np_seed(4)\n"
        "    assert sample() >= 0\n"
        "    numpy.random.seed(5)\n"
        "    assert numpy.random.normal() >= 0\n"
        "    numpy_random.seed(6)\n"
        "    assert numpy_random.normal() >= 0\n",
    )
    policy_path = repository.write_policy()
    repository.commit()
    candidates = scan_scientific(
        load_git_inventory(repository.root), AuditPolicy.from_path(policy_path)
    )
    assert [item.symbol for item in candidates] == [
        "test_late_seed",
        "test_none_seed",
        "test_auxiliary_version_is_not_seed",
        "test_positional_none_is_not_seed",
        "test_version_only_is_not_seed",
        "test_numpy_alias",
        "test_imported_numpy",
        "test_constructors",
    ]
    assert all(item.rule_id == "SN002-unseeded-stochastic-test" for item in candidates)


@pytest.mark.parametrize(
    ("line", "call"),
    [
        ("import random", "random.random()"),
        ("import random as r", "r.random()"),
        ("from random import gauss", "gauss(0, 1)"),
        ("import numpy", "numpy.random.normal()"),
        ("import numpy as np", "np.random.normal()"),
        ("from numpy import random as r", "r.normal()"),
        ("import numpy.random", "numpy.random.normal()"),
        ("import numpy.random as r", "r.normal()"),
        ("from numpy.random import normal", "normal()"),
    ],
)
@pytest.mark.parametrize("place", ["file", "function", "both"])
def test_one_import_is_enough_wherever_it_stands(
    place: str, line: str, call: str, tmp_path: Path
) -> None:
    """An import counts alone, in the file or in the test, and beside one of the other place."""
    outer = {"file": line, "function": "import os", "both": "from random import uniform"}[place]
    inner = "pass" if place == "file" else line
    second = "uniform(1, 2)" if place == "both" else "True"
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text(
        "tests/test_import.py",
        f"{outer}\n\ndef test_draw():\n    {inner}\n    assert {call}\n    assert {second}\n\n"
        "def test_names_of_nothing():\n    assert x.normal() and y.random.gauss()\n",
    )
    policy_path = repository.write_policy()
    repository.commit()
    candidates = scan_scientific(
        load_git_inventory(repository.root), AuditPolicy.from_path(policy_path)
    )
    found = [(item.rule_id[:5], item.symbol, item.evidence.split("; ")[-1]) for item in candidates]
    draws = 2 if place == "both" else 1
    assert found == [("SN002", "test_draw", f"occurrences={draws}")]


# The names of numpy.random 2.2 that take from its shared generator; the tests have no NumPy.
_NUMPY_DRAWS = [
    "beta",
    "binomial",
    "bytes",
    "chisquare",
    "choice",
    "dirichlet",
    "exponential",
    "f",
    "gamma",
    "geometric",
    "gumbel",
    "hypergeometric",
    "laplace",
    "logistic",
    "lognormal",
    "logseries",
    "multinomial",
    "multivariate_normal",
    "negative_binomial",
    "noncentral_chisquare",
    "noncentral_f",
    "normal",
    "pareto",
    "permutation",
    "poisson",
    "power",
    "rand",
    "randint",
    "randn",
    "random",
    "random_integers",
    "random_sample",
    "ranf",
    "rayleigh",
    "sample",
    "shuffle",
    "standard_cauchy",
    "standard_exponential",
    "standard_gamma",
    "standard_normal",
    "standard_t",
    "triangular",
    "uniform",
    "vonmises",
    "wald",
    "weibull",
    "zipf",
]


def _unseeded(root: Path, source: str) -> list[int | None]:
    """Return the lines with an unseeded draw that the scan finds in one test file."""
    repository = GitRepository.create(root / "repository")
    repository.write_text("tests/test_draws.py", source)
    policy_path = repository.write_policy()
    repository.commit()
    found = scan_scientific(
        load_git_inventory(repository.root), AuditPolicy.from_path(policy_path)
    )
    return [item.anchor.line_start for item in found if item.rule_id.startswith("SN002")]


def test_every_function_that_draws_from_the_shared_generator_is_known(tmp_path: Path) -> None:
    """The list for ``random`` is what the running Python offers, without seed and state."""
    shared = getattr(random.seed, "__self__", None)
    assert isinstance(shared, random.Random)
    drawing = {
        name for name, value in vars(random).items() if getattr(value, "__self__", None) is shared
    } - {"seed", "getstate", "setstate"}
    assert len(drawing) >= 20
    calls = [f"random.{name}" for name in sorted(drawing)]
    calls += [f"numpy.random.{name}" for name in _NUMPY_DRAWS]
    source = "import random\nimport numpy\n" + "".join(
        f"def test_{number}(): assert {call}()\n" for number, call in enumerate(calls)
    )
    assert _unseeded(tmp_path, source) == list(range(3, 3 + len(calls)))


@pytest.mark.parametrize(
    ("line", "unseeded"),
    [
        ("numpy.random.RandomState()", True),
        ("numpy.random.RandomState(None)", True),
        ("numpy.random.RandomState(7)", False),
        ("numpy.random.RandomState(seed=7)", False),
        ("numpy.random.get_state()", False),
        ("random.getstate()", False),
        ("numpy.linalg.norm(1)", False),
        ("numpy.random.mtrand.normal()", False),
        ("other.random.normal()", False),
    ],
)
def test_a_generator_needs_a_seed_and_other_names_are_left_alone(
    line: str, unseeded: bool, tmp_path: Path
) -> None:
    """A generator of the older kind counts like the newer one."""
    source = f"import random\nimport numpy\ndef test_one():\n    assert {line}\n"
    assert _unseeded(tmp_path, source) == ([4] if unseeded else [])


def test_the_last_import_of_a_name_decides_which_seed_counts(tmp_path: Path) -> None:
    """A name taken from both modules belongs to the second, as it does for Python."""
    both = "from random import seed as python_seed, random\nfrom numpy.random import random\n"
    assert _unseeded(
        tmp_path, f"{both}def test_one():\n    python_seed(1)\n    assert random()\n"
    ) == [5]


def test_a_file_without_an_import_of_a_generator_has_no_draw(tmp_path: Path) -> None:
    """The names alone say nothing about where a function comes from."""
    source = "def test_one():\n    assert random() and normal() and np.random.normal()\n"
    assert _unseeded(tmp_path, source) == []
