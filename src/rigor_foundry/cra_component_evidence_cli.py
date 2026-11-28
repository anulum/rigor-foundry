# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — CRA component-evidence command workflow
"""Wire imported SBOM inventories and exact OSV awareness into the offline CLI."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import cast

from .cra_component_evidence_store import CraComponentEvidenceStore
from .cra_inventory import (
    SBOM_FORMATS,
    ComponentInventory,
    InventoryDriftEvidence,
    RepositoryBinding,
    SbomFormat,
    SourceToolEvidence,
)
from .cra_oci_inventory import OCI_SBOM_FORMAT
from .cra_osv import import_osv_awareness
from .cra_protocol import json_text
from .cra_sbom import MAX_SBOM_BYTES, parse_sbom_source, read_import_file
from .git_inventory import load_git_inventory
from .model_primitives import require_digest
from .render_output import display_text, escape_json_document


def _source_tool(value: str, evidence_ref: str) -> SourceToolEvidence:
    """Parse one explicit NAME@VERSION declaration without guessing a version."""
    name, separator, version = value.rpartition("@")
    if not separator or not name or not version:
        raise ValueError("--source-tool must use NAME@VERSION")
    return SourceToolEvidence.build(name=name, version=version, evidence_ref=evidence_ref)


def _sbom_import(args: argparse.Namespace) -> int:
    """Import exact SBOM bytes into one append-only component inventory."""
    store = CraComponentEvidenceStore.open(args.root)
    store.base.current_registration(args.product_key)
    payload, digest = read_import_file(
        args.file,
        maximum_bytes=MAX_SBOM_BYTES,
        label="SBOM",
    )
    sbom_format = cast(SbomFormat, args.format)
    expected_statement = args.statement_sha256
    expected_manifest = args.image_manifest_sha256
    if sbom_format == OCI_SBOM_FORMAT:
        if digest != require_digest(expected_statement, "--statement-sha256"):
            raise ValueError("OCI SPDX statement SHA-256 does not match its bytes")
        expected_manifest = require_digest(expected_manifest, "--image-manifest-sha256")
    elif expected_statement is not None or expected_manifest is not None:
        raise ValueError("OCI SHA-256 arguments require --format spdx-2.3-oci")
    components, oci_image = parse_sbom_source(payload, sbom_format)
    if oci_image is not None and oci_image.manifest_sha256 != expected_manifest:
        raise ValueError("OCI SPDX image subject does not match the expected manifest SHA-256")
    inventory = ComponentInventory.build(
        product_key=args.product_key,
        sbom_format=sbom_format,
        sbom_sha256=digest,
        source_tool=_source_tool(args.source_tool, args.source_evidence),
        captured_at=args.captured_at,
        top_level_components=components,
        covers_top_level_only=args.coverage == "top-level-only",
        tree_binding=RepositoryBinding.from_inventory(load_git_inventory(args.root)),
        oci_image=oci_image,
    )
    path = store.append_inventory(inventory, payload.decode("utf-8"))
    print(
        f"stored imported component inventory {inventory.inventory_digest} at {display_text(str(path))}"
    )
    return 0


def _sbom_status(args: argparse.Namespace) -> int:
    """Persist and print one exact current repository drift observation."""
    store = CraComponentEvidenceStore.open(args.root)
    inventory = store.current_inventory(args.product_key)
    drift = InventoryDriftEvidence.build(
        inventory,
        RepositoryBinding.from_inventory(load_git_inventory(args.root)),
        observed_at=args.observed_at,
    )
    store.append_drift(drift)
    print(
        escape_json_document(
            json_text({"inventory": inventory.to_dict(), "drift": drift.to_dict()})
        ),
        end="",
    )
    return 1 if drift.drifted else 0


def add_osv_register_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the all-or-none exact OSV evidence bundle to ``vuln-register``."""
    parser.add_argument("--osv-adapter-result", type=Path)
    parser.add_argument("--osv-output", type=Path)
    parser.add_argument("--osv-id")
    parser.add_argument("--osv-package")
    parser.add_argument("--osv-imported-at")


def bind_osv_awareness(
    args: argparse.Namespace,
    *,
    recorded_at: str,
) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Return explicit awareness fields, importing OSV evidence when requested."""
    values = (
        args.osv_adapter_result,
        args.osv_output,
        args.osv_id,
        args.osv_package,
    )
    if not any(value is not None for value in values):
        if args.aware_evidence is None:
            raise ValueError("--aware-evidence or a complete OSV evidence bundle is required")
        return args.aware_evidence, tuple(args.external_id), tuple(args.component)
    if not all(value is not None for value in values):
        raise ValueError("all OSV evidence options must be supplied together")
    if args.aware_evidence is not None:
        raise ValueError("--aware-evidence and the OSV evidence bundle are mutually exclusive")
    if args.track != "vulnerability":
        raise ValueError("OSV awareness evidence is valid only for the vulnerability track")
    imported = import_osv_awareness(
        adapter_result_path=cast(Path, args.osv_adapter_result),
        output_path=cast(Path, args.osv_output),
        external_id=cast(str, args.osv_id),
        package_name=cast(str, args.osv_package),
        imported_at=args.osv_imported_at or recorded_at,
    )
    CraComponentEvidenceStore.open(args.root).append_osv_awareness(imported)
    evidence = imported.evidence
    external_ids = tuple(dict.fromkeys((*args.external_id, evidence.external_id)))
    components = tuple(dict.fromkeys((*args.component, evidence.component_ref)))
    return f"osv-awareness:{evidence.awareness_digest}", external_ids, components


def add_component_evidence_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the CRA component-inventory command surface."""
    sbom_import = subparsers.add_parser(
        "sbom-import",
        help="Import a bounded SBOM into offline content-addressed CRA evidence.",
    )
    sbom_import.add_argument("--root", type=Path, required=True)
    sbom_import.add_argument("--product-key", required=True)
    sbom_import.add_argument("--file", type=Path, required=True)
    sbom_import.add_argument(
        "--format",
        choices=SBOM_FORMATS,
        required=True,
    )
    sbom_import.add_argument("--statement-sha256", help="Expected exact OCI statement SHA-256.")
    sbom_import.add_argument(
        "--image-manifest-sha256", help="Expected OCI image manifest SHA-256."
    )
    sbom_import.add_argument("--source-tool", required=True)
    sbom_import.add_argument("--source-evidence", required=True)
    sbom_import.add_argument(
        "--coverage",
        choices=("top-level-only", "declared-complete"),
        required=True,
        help="Operator declaration; RIGOR-FOUNDRY does not infer SBOM completeness.",
    )
    sbom_import.add_argument("--captured-at", required=True)
    sbom_import.set_defaults(handler=_sbom_import)

    sbom_status = subparsers.add_parser(
        "sbom-status",
        help="Record exact Git drift from the latest imported component inventory.",
    )
    sbom_status.add_argument("--root", type=Path, required=True)
    sbom_status.add_argument("--product-key", required=True)
    sbom_status.add_argument("--observed-at", required=True)
    sbom_status.set_defaults(handler=_sbom_status)
