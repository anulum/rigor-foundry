# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — bounded SBOM schema tests
"""Exercise every bounded CycloneDX and SPDX schema decision through ``parse_sbom``."""

from __future__ import annotations

import json
from typing import cast

import pytest
from invalid_arguments import invalid_arguments
from test_cra_inventory import cyclonedx, spdx

from rigor_foundry.cra_inventory import SbomFormat
from rigor_foundry.cra_sbom import MAX_COMPONENTS, parse_sbom


def encoded(value: object) -> bytes:
    """Return deterministic JSON bytes for schema mutations."""
    return json.dumps(value, sort_keys=True).encode()


@pytest.mark.parametrize(
    ("document", "sbom_format", "message"),
    [
        (
            {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": {}},
            "cyclonedx-1.5",
            "must be an array",
        ),
        (
            {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []},
            "cyclonedx-1.5",
            "at least one",
        ),
        (
            {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 0, "components": [{}]},
            "cyclonedx-1.5",
            "integer",
        ),
        (
            {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": True, "components": [{}]},
            "cyclonedx-1.5",
            "integer",
        ),
        (
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"type": "unknown", "name": "a", "version": "1"}],
            },
            "cyclonedx-1.5",
            "type is unsupported",
        ),
        (
            {"spdxVersion": "SPDX-2.3", "dataLicense": "wrong", "SPDXID": "SPDXRef-DOCUMENT"},
            "spdx-2.3",
            "CC0-1.0",
        ),
        (
            {
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "name": "x",
                "documentNamespace": "n",
                "creationInfo": {"created": "now", "creators": []},
                "packages": [{}],
            },
            "spdx-2.3",
            "creators",
        ),
        (
            {
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "name": "x",
                "documentNamespace": "n",
                "creationInfo": {"created": "now", "creators": ["Tool: x"]},
                "packages": [{"SPDXID": "invalid", "name": "x", "versionInfo": "1"}],
            },
            "spdx-2.3",
            "unique SPDXRef",
        ),
    ],
)
def test_schema_profiles_reject_invalid_consumed_fields(
    document: object,
    sbom_format: str,
    message: str,
) -> None:
    """Invalid consumed fields cannot be hidden in otherwise valid JSON."""
    with pytest.raises(ValueError, match=message):
        parse_sbom(encoded(document), sbom_format)  # type: ignore[arg-type]


def test_cyclonedx_default_document_version_and_nonfinite_json() -> None:
    """The default document version is accepted while non-finite JSON is rejected."""
    document = json.loads(cyclonedx())
    document.pop("version")
    assert len(parse_sbom(encoded(document), "cyclonedx-1.5")) == 2
    with pytest.raises(ValueError, match="non-finite"):
        parse_sbom(b'{"value": NaN}', "cyclonedx-1.5")

    crypto = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "cryptographic-asset", "name": "key", "version": "1"}],
    }
    assert parse_sbom(encoded(crypto), "cyclonedx-1.6")[0].name == "key"
    crypto["specVersion"] = "1.5"
    with pytest.raises(ValueError, match="type is unsupported"):
        parse_sbom(encoded(crypto), "cyclonedx-1.5")


def test_spdx_external_reference_rules_and_duplicate_package_ids() -> None:
    """Non-purl references are ignored, while purl ambiguity and ID reuse fail."""
    document = json.loads(spdx())
    package = document["packages"][0]
    invalid_refs = json.loads(spdx())
    invalid_refs["packages"][0]["externalRefs"] = {}
    with pytest.raises(ValueError, match="externalRefs must be an array"):
        parse_sbom(encoded(invalid_refs), "spdx-2.3")
    package["externalRefs"].insert(
        0,
        {
            "referenceCategory": "SECURITY",
            "referenceType": "cpe23Type",
            "referenceLocator": "cpe:2.3:a:example:alpha:1:*:*:*:*:*:*:*",
        },
    )
    assert parse_sbom(encoded(document), "spdx-2.3")[0].purl == "pkg:pypi/alpha@1.0"

    package["externalRefs"][1]["referenceCategory"] = "SECURITY"
    with pytest.raises(ValueError, match="PACKAGE-MANAGER"):
        parse_sbom(encoded(document), "spdx-2.3")
    package["externalRefs"][1]["referenceCategory"] = "PACKAGE-MANAGER"
    package["externalRefs"].append(dict(package["externalRefs"][1]))
    with pytest.raises(ValueError, match="multiple purl"):
        parse_sbom(encoded(document), "spdx-2.3")

    duplicate = json.loads(spdx())
    duplicate["packages"].append(dict(duplicate["packages"][0]))
    with pytest.raises(ValueError, match="unique SPDXRef"):
        parse_sbom(encoded(duplicate), "spdx-2.3")


def test_component_and_format_bounds_are_enforced(pytestconfig: pytest.Config) -> None:
    """The public parser enforces its real item bound and closed format vocabulary."""
    document = json.loads(cyclonedx())
    # The count is checked before any component is read, so the bound holds for
    # an oversized SBOM whatever its entries say; one entry fewer reaches them.
    document["components"] = [{}] * (MAX_COMPONENTS + 1)
    with pytest.raises(ValueError, match="component limit"):
        parse_sbom(encoded(document), "cyclonedx-1.5")
    document["components"] = [{}] * MAX_COMPONENTS
    with pytest.raises(ValueError) as below:
        parse_sbom(encoded(document), "cyclonedx-1.5")
    assert "component limit" not in str(below.value)
    with (
        pytest.raises(ValueError, match="unsupported"),
        invalid_arguments(pytestconfig, "cra_sbom", "sbom_format", "sbom_format"),
    ):
        parse_sbom(b"{}", cast(SbomFormat, "unknown"))


def test_spdx_package_without_external_refs_has_no_purl() -> None:
    """Absence of an optional purl remains explicit instead of fabricated."""
    document = json.loads(spdx())
    document["packages"][0].pop("externalRefs")
    assert parse_sbom(encoded(document), "spdx-2.3")[0].purl is None


def test_spdx_top_level_packages_require_exact_document_relationships() -> None:
    """Flat packages are not top-level unless the document identifies them explicitly."""
    document = json.loads(spdx())
    document["packages"].append(
        {
            "SPDXID": "SPDXRef-Package-transitive",
            "name": "transitive",
            "versionInfo": "2.0",
        }
    )
    components = parse_sbom(encoded(document), "spdx-2.3")
    assert tuple(item.name for item in components) == ("alpha",)

    document.pop("documentDescribes")
    with pytest.raises(ValueError, match="identify top-level"):
        parse_sbom(encoded(document), "spdx-2.3")

    document["relationships"] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-alpha",
        }
    ]
    assert parse_sbom(encoded(document), "spdx-2.3")[0].name == "alpha"

    document["relationships"] = [
        {
            "spdxElementId": "SPDXRef-Package-alpha",
            "relationshipType": "DESCRIBED_BY",
            "relatedSpdxElement": "SPDXRef-DOCUMENT",
        }
    ]
    assert parse_sbom(encoded(document), "spdx-2.3")[0].name == "alpha"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"documentDescribes": []}, "non-empty array"),
        (
            {"documentDescribes": ["SPDXRef-Package-alpha", "SPDXRef-Package-alpha"]},
            "must be unique",
        ),
        ({"documentDescribes": ["SPDXRef-Missing"]}, "does not select"),
        ({"relationships": {}}, "relationships must be an array"),
    ],
)
def test_spdx_top_level_declarations_fail_closed(
    change: dict[str, object],
    message: str,
) -> None:
    """Empty, duplicate, unknown, and malformed root declarations are rejected."""
    document = {**json.loads(spdx()), **change}
    with pytest.raises(ValueError, match=message):
        parse_sbom(encoded(document), "spdx-2.3")


def test_spdx_root_declarations_must_agree_and_remain_unique() -> None:
    """Two root mechanisms cannot disagree or repeat one relationship identity."""
    document = json.loads(spdx())
    relationship = {
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": "SPDXRef-Package-alpha",
    }
    document["relationships"] = [relationship]
    assert parse_sbom(encoded(document), "spdx-2.3")[0].name == "alpha"

    document["relationships"] = [relationship, relationship]
    with pytest.raises(ValueError, match="relationships must be unique"):
        parse_sbom(encoded(document), "spdx-2.3")

    document["relationships"] = [{**relationship, "relatedSpdxElement": "SPDXRef-Package-other"}]
    with pytest.raises(ValueError, match="disagree"):
        parse_sbom(encoded(document), "spdx-2.3")


def test_non_describes_relationship_is_validated_but_not_treated_as_root() -> None:
    """Unrelated edges cannot accidentally promote a package into the top-level set."""
    document = json.loads(spdx())
    document["relationships"] = [
        {
            "spdxElementId": "SPDXRef-Package-alpha",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": "SPDXRef-Package-transitive",
        }
    ]
    assert parse_sbom(encoded(document), "spdx-2.3")[0].name == "alpha"
