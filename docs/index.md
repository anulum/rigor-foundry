# RigorFoundry

RigorFoundry is an evidence-bound repository audit and remediation-planning
tool. The current codebase is in migration and has not yet passed its promotion
gates.

The audit contract keeps static candidates, verified findings, accepted risk,
target gaps, and remediation plans as distinct records. Missing evidence never
becomes an implicit pass.

This site describes the branch `main`. Every release since 1.1.0 keeps its own pages under
`releases/`, for example `releases/v1.1.0/`, and `releases/latest/` leads to the newest one.

## Start here

- [First repository](getting-started.md) provides the explicit, non-overwriting
  adopter bootstrap and first read-only scan.
- [From a finding to its repair](tutorials/finding-to-repair.md) is a tutorial in Python: scan
  a small project, review a candidate, repair the fault and compare the reports.
- [Architecture](architecture.md) defines the separation between observation,
  review, target state, and remediation.
- [CLI](cli.md) documents the installed command boundary.
- [Offline CRA preparation](cra-reporting.md) documents the prepare-only
  Article 14 evidence workflow and its non-submission boundary.
- [SARIF export](sarif.md) documents candidate-versus-verdict semantics and
  exact Git-anchor interchange.
- [Configuration](configuration.md) explains portable policy discovery and
  adopter-owned variables.
- [Staging conformance evidence](addendum-g.md) shows how to check a scanner
  export against a Git commit and prepare six files for review.
- [Locking the gate tools](adapter-statements.md) defines the four digests of an
  adapter lock and how a release host checks them.
- [Judging an attempt](attempt-statements.md) describes the signed statement about one
  attempt of an operation and every reason of a refusal.
- [Record folders of registered projects](record-folders.md) describes the file that
  names them and what a registry cutover checks.
- [Validation](validation.md) distinguishes focused local evidence from the
  exhaustive remote gates.
- [Formal verification](formal-verification.md) names the theorems about conditions, the permit
  ledger and the count of reviewers, and what they leave out.
- [Security](security.md) defines the adversarial repository boundary.
- [Public API stability](api-stability.md) inventories stable, provisional, and
  deprecated top-level imports.
- [1.0 stable compatibility contract](stable-contract-1.0.md) freezes the
  supported Python, CLI, and serialised-schema surfaces with one digest.
- [API and schema compatibility rules](api-compatibility-rules.md) define the
  tracked declared-surface manifest and its candidate-only review boundary.

## Support and reporting

- [Support routes](https://github.com/anulum/rigor-foundry/blob/main/SUPPORT.md)
  cover usage questions, defects, proposals and conduct concerns.
- [Private vulnerability reporting](https://github.com/anulum/rigor-foundry/security/policy)
  lists the reporting channels and supported versions.

For general correspondence, email [protoscience@anulum.li](mailto:protoscience@anulum.li).

---

<p align="center">
  <a href="https://www.anulum.li"><img src="assets/anulum_logo_company.jpg" height="70" alt="ANULUM"></a>
  &nbsp;&nbsp;&nbsp;
  <img src="assets/fortis_studio_logo.jpg" height="70" alt="Fortis Studio">
  <br>
  <em>Developed by <a href="https://www.anulum.li">ANULUM</a> / Fortis Studio</em>
</p>

[GitHub Actions security candidates](github-actions-security.md) document the
workflow/composite scopes, incomplete outcomes and verification boundaries.

[Lockfile integrity rules](lockfile-integrity-rules.md) classify every tracked
lockfile entry by its pin, refuse unreadable lockfiles by name, and keep new
rules in probation.
