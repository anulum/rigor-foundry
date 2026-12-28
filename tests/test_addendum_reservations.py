# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of what the generated documents leave open
"""A generated document says what it does not claim: a rehearsal and the open targets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from release_export_support import CLAIMS, Parts, Release, build_release

from rigor_foundry.addendum_g import generate
from rigor_foundry.conformance import STATEMENT
from rigor_foundry.release_export import export_release


@pytest.fixture
def staging(tmp_path: Path) -> tuple[Release, dict[str, Any]]:
    """Return a release before its first tag and the document that is exported for it.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.

    Returns
    -------
    tuple[Release, dict[str, Any]]
        The release, and the input of the generator as its file holds it.
    """
    waiting = {f"R{number:02d}": "pending" for number in range(1, 26)}
    cells = {"T02": "target", "T04": "target", **waiting}
    release = build_release(tmp_path / "demo", Parts(cells=cells))
    export = export_release(release.tree, release.files, claims_path=CLAIMS)
    return release, json.loads(json.dumps(export.document))


def _staged(release: Release, document: dict[str, Any]) -> dict[str, bytes]:
    """Return the six documents of the release."""
    return generate(release.tree.path, document, revision=release.tree.revision)


def test_the_document_says_whether_it_is_a_rehearsal(
    staging: tuple[Release, dict[str, Any]],
) -> None:
    """The statement repeats the document's word, and a document without it is refused."""
    release, document = staging
    for rehearsal in (False, True):
        document["rehearsal"] = rehearsal
        statement = json.loads(_staged(release, document)[STATEMENT])
        assert statement["predicate"]["rehearsal"] is rehearsal
    del document["rehearsal"]
    with pytest.raises(KeyError):
        _staged(release, document)


def test_the_targets_of_the_audit_reach_the_reader_by_name(
    staging: tuple[Release, dict[str, Any]],
) -> None:
    """The rows of the audit have codes; the published document names the standards."""
    release, document = staging
    named = {"OpenSSF Scorecard 10": "open", "SLSA level 3": "not applicable yet"}
    assert document["targets"] == named
    staged = _staged(release, document)
    assert json.loads(staged[STATEMENT])["predicate"]["targets"] == named
    listed = "- OpenSSF Scorecard 10: open\n- SLSA level 3: not applicable yet\n"
    assert listed in staged["COMPLIANCE.md"].decode()
    del document["targets"]
    with pytest.raises(KeyError):
        _staged(release, document)


@pytest.mark.parametrize(
    ("targets", "message"),
    [
        ({"[SLSA](https://example.invalid)": "open"}, "invalid release field"),
        ({"SLSA level 3": "reached"}, "open or not applicable yet"),
    ],
)
def test_a_target_is_a_plain_name_that_was_not_reached(
    staging: tuple[Release, dict[str, Any]], targets: dict[str, str], message: str
) -> None:
    """A link in a name is refused, and so is any other word about the target."""
    release, document = staging
    document["targets"] = targets
    with pytest.raises(ValueError, match=message):
        _staged(release, document)
