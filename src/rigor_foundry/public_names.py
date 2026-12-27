# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — where the public names of the package are defined
"""Load a public name of the package from the module that defines it.

The package takes ``__getattr__`` and ``__dir__`` from here (PEP 562). An import of one module
then loads that module and what it needs, and not every module with a public name.
"""

from __future__ import annotations

import sys
from importlib import import_module
from importlib.util import find_spec
from types import MappingProxyType
from typing import Final

_PACKAGE: Final = __name__.rpartition(".")[0]
_NAMES: Final[dict[str, tuple[str, ...]]] = {
    "campaign_identity": (
        "INFERENCE_IDENTITY_SCHEMA_VERSION",
        "MODEL_WITNESS_SCHEMA_VERSION",
        "InferenceIdentity",
        "ModelWitness",
        "collapse_model_witnesses",
    ),
    "campaign_inputs": (
        "campaign_input_divergence",
        "validate_campaign_input",
    ),
    "campaign_promotion": ("validate_promotion_campaign",),
    "candidate_anchor": (
        "ANCHOR_SCHEMA_VERSION",
        "CandidateAnchor",
        "RepositoryTreeAnchor",
        "TrackedBlobAnchor",
        "bounded_candidate_evidence",
        "candidate_anchor_errors",
    ),
    "cli": ("report_markdown",),
    "condition_language": ("ConditionExpression",),
    "control_assessment": (
        "ControlAssessment",
        "EvidenceReference",
    ),
    "coverage_residuals": (
        "COVERAGE_RESIDUAL_SCHEMA_VERSION",
        "CoverageResidual",
        "CoverageResidualManifest",
        "NegativeSearch",
        "coverage_residual_errors",
    ),
    "digest_dependencies": (
        "DIGEST_DEPENDENCIES",
        "DIGEST_DEPENDENCY_SCHEMA_VERSION",
        "DIGEST_NODES",
        "DigestDependency",
        "DigestNodeSpec",
        "digest_dependency_graph",
        "digest_dependency_graph_digest",
        "direct_dependents",
        "transitive_dependents",
        "validate_digest_dependency_graph",
    ),
    "effective_profile": (
        "AdapterLock",
        "EffectiveControl",
        "EffectiveProfileLock",
        "PackVerification",
        "PolicyContradiction",
        "ProfileResolution",
        "ResolvedVariable",
    ),
    "git_provenance": (
        "GitExecutableProvenance",
        "GitTrustPolicy",
    ),
    "ignored_inventory": (
        "IGNORED_INVENTORY_SCHEMA_VERSION",
        "IgnoredInventoryDeclaration",
        "IgnoredInventoryEvidence",
        "collect_ignored_inventory",
        "ignored_inventory_digest",
    ),
    "model_primitives": (
        "SecretReference",
        "VariableAssignment",
        "VariableConstraints",
        "VariableDefinition",
        "WorkEvidence",
    ),
    "models": (
        "AuditPolicy",
        "AuditReport",
        "Candidate",
        "ReviewRecord",
    ),
    "offline_verification": ("verify_evidence_bundle",),
    "offline_verification_models": (
        "AUDIT_REPORT_SIGNATURE_DOMAIN",
        "DETACHED_EVIDENCE_SIGNATURE_SCHEMA_VERSION",
        "MODEL_ALIAS_EVIDENCE_SCHEMA_VERSION",
        "MODEL_ALIASES_SIGNATURE_DOMAIN",
        "OFFLINE_VERIFICATION_SCHEMA_VERSION",
        "REVIEW_EVIDENCE_SCHEMA_VERSION",
        "DetachedEvidenceSignature",
        "EvidenceEntry",
        "ModelAliasEvidence",
        "ReviewEvidence",
        "VerificationBundle",
    ),
    "offline_verification_report": (
        "EvidenceVerificationResult",
        "OfflineVerificationReport",
    ),
    "profile_resolution": ("resolve_effective_profile",),
    "project_profile": (
        "ApplicabilityDecision",
        "ControlOverlay",
        "ExceptionWaiver",
        "PackSelection",
        "ProjectIntent",
        "ProjectProfile",
        "RequirementBinding",
    ),
    "remediation_plan": (
        "PlanApproval",
        "ProcedureStep",
        "RemediationLane",
        "RemediationPlan",
        "TargetGap",
    ),
    "report_diff": (
        "REPORT_DIFF_SCHEMA_VERSION",
        "CandidateAnchorChange",
        "CandidateAnchorMatch",
        "ReportDiff",
        "ReportDiffCompatibility",
        "compare_reports",
    ),
    "review": (
        "render_todo_entry",
        "review_errors",
        "review_templates",
        "validate_reviews",
    ),
    "review_attestation": ("ReviewerAttestation",),
    "rule_maturity": (
        "RULE_MATURITY_SCHEMA_VERSION",
        "RuleMaturityAssessment",
        "RuleMaturityPolicy",
        "RuleMaturityReport",
        "RuleReviewEvidence",
    ),
    "rule_maturity_manifest": (
        "MATURITY_CASE_MANIFEST_SCHEMA_VERSION",
        "evaluate_rule_maturity_manifest",
    ),
    "sandbox_provenance": (
        "BubblewrapCompatibilityPolicy",
        "BubblewrapProvenance",
    ),
    "sarif": (
        "SARIF_SCHEMA_URI",
        "SARIF_VERSION",
        "report_sarif",
    ),
    "scanner": ("scan_repository",),
    "source_capture": (
        "SOURCE_PROVENANCE_SCHEMA_VERSION",
        "SourceCapture",
        "SourceRetrievalPolicy",
        "read_source_payload",
    ),
    "source_provenance": (
        "ExternalSourceClaim",
        "SourceVerification",
        "source_provenance_to_json",
        "verify_external_source",
    ),
    "stable_contract": ("stable_contract_manifest",),
    "standard_pack": (
        "ControlDefinition",
        "EvidenceContract",
        "PackSignature",
        "RemediationContract",
        "StandardPack",
    ),
    "trust": (
        "ED25519_SIGNATURE_MESSAGE_VERSION",
        "REVIEW_ATTESTATION_SIGNATURE_DOMAIN",
        "STANDARD_PACK_SIGNATURE_DOMAIN",
        "TrustedPublicKey",
        "VerificationTrustStore",
        "ed25519_signature_message",
    ),
    "verification_policy": (
        "OFFLINE_TRUST_POLICY_SCHEMA_VERSION",
        "VERIFICATION_KEY_POLICY_SCHEMA_VERSION",
        "OfflineTrustPolicy",
        "VerificationKeyPolicy",
    ),
    "work_closure": ("WorkClosure",),
    "work_models": (
        "WorkEvent",
        "WorkRecord",
        "WorkTask",
    ),
}
PUBLIC_NAMES: Final = MappingProxyType(
    {name: module for module, names in _NAMES.items() for name in names}
)
"""The module of each public name, but for ``__version__``, which the package holds itself."""


def __getattr__(name: str) -> object:
    """Return a public name of the package, or one of its modules.

    Nothing is stored in the package: a write from here would be one that no reader of
    ``__init__`` sees. The interpreter itself binds each module it has loaded.

    Parameters
    ----------
    name : str
        The attribute that the package does not hold yet.

    Returns
    -------
    object
        The public object, or the module of this name.

    Raises
    ------
    AttributeError
        If the package has neither.
    """
    if name in PUBLIC_NAMES:
        return getattr(import_module(f"{_PACKAGE}.{PUBLIC_NAMES[name]}"), name)
    if name.isidentifier() and not name.startswith("_"):
        module = f"{_PACKAGE}.{name}"
        if find_spec(module) is not None:
            return import_module(module)
    raise AttributeError(f"module {_PACKAGE!r} has no attribute {name!r}", name=name)


def __dir__() -> list[str]:
    """Return the names that the package holds and the public ones that it can load."""
    return sorted({*vars(sys.modules[_PACKAGE]), *PUBLIC_NAMES})
