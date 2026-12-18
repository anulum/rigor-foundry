# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — mandatory audit-domain coverage
"""Map mandatory quality domains to concrete portable and native controls."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from .candidate_anchor import CandidateAnchor
from .models import AUDIT_DOMAINS, AuditPolicy, Candidate
from .rule_guidance import RuleGuidance

# Fixed rule guidance, the single source for the candidates below and the rule catalogue.
RULE_GUIDANCE: Final[Mapping[str, RuleGuidance]] = MappingProxyType(
    {
        "GV003-undeclared-audit-domain": RuleGuidance(
            rationale="Repository-specific audit ownership is missing or ambiguous.",
            verification=(
                "Read the repository rules and risk model, then declare the domain "
                "required or justify not-applicable with repository-specific evidence."
            ),
        ),
        "GV004-uncontrolled-required-domain": RuleGuidance(
            rationale=(
                "A required quality domain cannot support a repository conformance claim "
                "without a portable rule or required native adapter."
            ),
            verification=(
                "Read the domain threat/risk model, wire a real time-bounded repository "
                "audit or justify not-applicable with repository-specific evidence; do "
                "not copy a control name that does not exercise this codebase."
            ),
        ),
    }
)

_POLICY_PATH = "rigor-foundry-policy.json"
_PORTABLE_CONTROLS = {
    "test-authenticity": "portable:test-authenticity",
    "architecture-and-wiring": "portable:architecture-and-wiring",
    "godfile-responsibility": "portable:godfile-responsibility",
    "ownership-and-maintenance": "portable:ownership-and-maintenance",
    "application-security": "portable:application-security",
    "reliability-and-concurrency": "portable:reliability-and-concurrency",
    "supply-chain": "portable:supply-chain",
    "packaging-deployment-iac": "portable:packaging-deployment-iac",
    "data-and-privacy": "portable:data-and-privacy",
    "documentation-claims-ip": "portable:documentation-claims-ip",
    "scientific-numerical-correctness": "portable:scientific-numerical-correctness",
    "operations-and-observability": "portable:operations-and-observability",
    "performance-and-reproducibility": "portable:performance-and-reproducibility",
    "api-abi-schema-compatibility": "portable:api-abi-schema-compatibility",
}


@dataclass(frozen=True)
class DomainCoverage:
    """Concrete evidence controls available for one declared audit domain."""

    domain: str
    applicability: str
    controls: tuple[str, ...]


def audit_domain_coverage(
    policy: AuditPolicy,
    *,
    attempted_adapters: frozenset[str] | None = None,
) -> tuple[DomainCoverage, ...]:
    """Return deterministic coverage for every declared mandatory domain.

    Parameters
    ----------
    policy : AuditPolicy
        Repository audit policy.
    attempted_adapters : frozenset[str] | None, default=None
        Optional exact adapter-name set attempted by one run. If omitted,
        configured required adapters are treated as available controls.

    Returns
    -------
    tuple[DomainCoverage, ...]
        One entry for every domain in the normative registry.

    """
    declared = {item.name: item for item in policy.audit_domains}
    coverage: list[DomainCoverage] = []
    for domain_name in AUDIT_DOMAINS:
        decision = declared.get(domain_name)
        if decision is None:
            coverage.append(DomainCoverage(domain_name, "undeclared", ()))
            continue
        controls: list[str] = []
        portable = _PORTABLE_CONTROLS.get(domain_name)
        if portable is not None and decision.applicability == "required":
            controls.append(portable)
        controls.extend(
            f"native:{adapter.name}"
            for adapter in policy.native_audits
            if adapter.required
            and domain_name in adapter.domains
            and (attempted_adapters is None or adapter.name in attempted_adapters)
        )
        coverage.append(
            DomainCoverage(
                domain=domain_name,
                applicability=decision.applicability,
                controls=tuple(sorted(controls)),
            )
        )
    return tuple(coverage)


def domain_governance_candidates(
    policy: AuditPolicy,
    policy_anchor: CandidateAnchor,
) -> tuple[Candidate, ...]:
    """Return candidates for missing applicability or evidence controls."""
    candidates: list[Candidate] = []
    for coverage in audit_domain_coverage(policy):
        if coverage.applicability == "undeclared":
            candidates.append(
                Candidate.build(
                    category="governance",
                    rule_id="GV003-undeclared-audit-domain",
                    anchor=policy_anchor,
                    symbol=coverage.domain,
                    evidence=f"mandatory audit domain is undeclared: {coverage.domain}",
                    confidence="high",
                    rationale=RULE_GUIDANCE["GV003-undeclared-audit-domain"].rationale,
                    verification=RULE_GUIDANCE["GV003-undeclared-audit-domain"].verification,
                )
            )
        elif coverage.applicability == "required" and not coverage.controls:
            candidates.append(
                Candidate.build(
                    category="governance",
                    rule_id="GV004-uncontrolled-required-domain",
                    anchor=policy_anchor,
                    symbol=coverage.domain,
                    evidence=(
                        f"required domain has no active evidence control: {coverage.domain}"
                    ),
                    confidence="high",
                    rationale=RULE_GUIDANCE["GV004-uncontrolled-required-domain"].rationale,
                    verification=RULE_GUIDANCE["GV004-uncontrolled-required-domain"].verification,
                )
            )
    return tuple(candidates)
