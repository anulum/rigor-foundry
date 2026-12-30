<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Apache License 2.0; see LICENSE. -->
<!-- © Concepts 1996–2026 Miroslav Šotek. All rights reserved. -->
<!-- © Code 2020–2026 Miroslav Šotek. All rights reserved. -->
<!-- ORCID: 0009-0009-3560-0851 -->
<!-- Contact: www.anulum.li | protoscience@anulum.li -->
<!-- RigorFoundry — threat model: assets, trust boundaries, controls and residual risks -->

# Threat model

RigorFoundry audits Git repositories that it must treat as adversarial. This
page names what it protects, where trust changes, which control answers each
threat and what remains outside the boundary. The controls themselves are
specified in [Security](security.md), the
[security policy](https://github.com/anulum/rigor-foundry/security/policy) and
[Architecture](architecture.md); this page does not restate their detail.

## Assets

- **Evidence integrity.** Reports, report differences, reviews, gate and
  campaign artefacts must describe exactly the tracked bytes that were audited.
  Missing evidence never becomes a pass.
- **The audited repository and its host.** An audit must not modify the audited
  repository, write outside validated ignored destinations or run untrusted
  code with the operator's network, credentials or write access.
- **Trust decisions.** Pack and reviewer signatures, the public-key trust store,
  repository policies and rule maturity decide what may be enforced or
  promoted.
- **Secrets.** Profile variables, environment values, command output and source
  excerpts must not leak into reports, logs or remediation output.
- **Release and supply chain.** Published wheels, source distributions, the
  container image, the consumer Action, the pre-commit hook and the VS Code
  extension must be the reviewed, pinned build.

## Trust boundaries

| Boundary | What crosses it | Trust on the far side |
|---|---|---|
| Audited repository → inventory | Paths, file content, Git objects, configuration | None. All of it is adversarial input. |
| Inventory → Git executable | A minimal argument vector and environment | Git is resolved only from fixed or operator-declared trust roots and hashed before use. |
| Scanner → native analyser | A bounded read-only snapshot of clean tracked files | The analyser runs with explicit consent in a no-network Bubblewrap sandbox; its output is still untrusted. |
| Operator → write path | An explicit command and an ignored destination | Writes are refused outside validated ignored paths. |
| Signer → verifier | Signed packs, reviewer attestations, the key trust store | Only keys in the integrity-bound trust store; labels and digest-shaped strings grant nothing. |
| Source → published artefact | Pinned actions, hash-locked dependencies, the base image, release assets | Publication needs an exact tag, an owner-published release and OIDC. Rebuilt artefacts must match byte for byte, and their provenance must name the release. The files are signed in a job without a checkout and without a tool of the build. |

## Threats and controls

| Threat | Control (specified in) |
|---|---|
| Shell injection or executable substitution in native adapters | argv-only execution without a shell, fixed-root resolution, executable hashing and replacement detection before and after each command ([Security](security.md)) |
| Programs that the Git configuration of the audited repository names | Hooks, filesystem monitors, signature programs and content filters are switched off for every Git command, and no command opens a connection ([Git command provenance](git-provenance.md)) |
| Path traversal, symlink escape, gitlinks, hard links, writes outside the audit root | Fail-closed tracked inventory, no-follow descriptor walks, single-link regular files and validated ignored destinations ([Security](security.md)) |
| Unsafe parsing, unbounded output, denial of service, archive expansion | Bounded snapshots, mandatory timeouts, process-tree termination and a streaming aggregate output cap; malformed or truncated output is unavailable evidence ([Security](security.md)) |
| Stale evidence, digest substitution, policy weakening, cross-repository promotion | Content-addressed reports bound to Git object ids; tracked, non-symlink policies; promotion only through the explicit review and maturity path ([Architecture](architecture.md)) |
| Secret leakage | Profile variables hold provider references, never values; raw argv, environment values, excerpts and command output are excluded from artefacts ([security policy](https://github.com/anulum/rigor-foundry/security/policy)) |
| Forged or replayed signatures, unknown keys, trust-store substitution | Ed25519 over a versioned, length-prefixed protocol domain; distinct pack and reviewer domains; unique key identifiers and raw keys; legacy envelopes fail closed ([Security](security.md)) |
| Supply-chain substitution in actions, packages, images or releases | Full-SHA action pins, hash-locked Python dependencies, content-addressed downloads, the pinned Debian snapshot and byte-identical rebuilds before signing ([Security](security.md)) |
| Expired or broadened dependency exceptions | Owner-granted npm waivers only, one advisory each, at most seven days, guarded in CI ([Security](security.md#dependency-advisory-audits)) |

## Residual risks

- **Compromised host root.** A compromised runner administrator, kernel,
  root-owned package database or root-owned launcher is outside the boundary.
  RigorFoundry detects identity or package drift during an audit; it does not
  withstand a compromised host root
  ([AppArmor boundary](security.md#github-hosted-apparmor-boundary)).
- **Package-database evidence.** The dpkg association recorded for Bubblewrap is
  package-database evidence, not proof of a repository signature or an
  installed-payload checksum. The executable digest identifies the bytes that
  ran.
- **Provider-managed provisioning.** GitHub-hosted runner and official
  `setup-python` provisioning keep a provider-managed manifest residual; public
  [issue 9](https://github.com/anulum/RIGOR-FOUNDRY/issues/9) tracks closure.
- **Concurrent creation.** Absence of a review ledger is not an atomic
  reservation, so a concurrent creator can populate a declared path after the
  final check. A failed two-file bootstrap keeps any file it created as
  incident evidence rather than deleting by pathname.
- **Scope of analyser findings.** Offline OSV matches do not establish
  reachability, exploitability or remediation priority, and the offline Trivy
  profile claims only misconfiguration and secret scanning.
- **External sources.** Captured external sources record declared HTTPS
  acquisition metadata and exact bytes; this is not publisher-signature or
  source-authority proof.

## Reporting

Report a suspected vulnerability privately, as the
[security policy](https://github.com/anulum/rigor-foundry/security/policy)
describes. This model is revised with any change that moves a trust boundary,
adds an asset or retires a control.
