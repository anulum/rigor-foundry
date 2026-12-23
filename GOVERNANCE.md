# Governance

## Authority

Miroslav Šotek is the project owner and final authority for architecture,
licensing, publication, release, visibility, and fleet activation. Maintainers
may implement and review within delegated claims; delegation does not transfer
release authority.

## Community stewardship

The repository maintainer [@anulum](https://github.com/anulum) owns issue triage
and Discussions moderation. Follow the [support routes](SUPPORT.md) for public
questions and proposals. The project owner resolves escalated decisions.
Report conduct concerns through the [participation standard](CODE_OF_CONDUCT.md)
and vulnerabilities through the [security policy](SECURITY.md).

## Decision record

Material decisions require evidence, alternatives, consequences, and an
acceptance gate. Internal decision records remain in ignored internal or
monorepo coordination paths. Public architecture reflects accepted current
behaviour, not internal workflow narration.

## Change control

- Exact path claims prevent concurrent editing collisions.
- Authors review their own change in full before it is published. A change to
  signatures, permissions, sandboxing or a wire format is also named for a
  reader who did not write it.
- Security, wire/schema, licensing, and publication changes require the
  applicable higher-risk review tier.
- Releases require a recorded quorum and explicit owner authorisation.
- Failed evidence and rejected candidates remain available for audit; history
  is not rewritten to hide them.

## Promotion

RigorFoundry becomes a fleet-wide audit authority only after its own promotion
contract passes and the owner activates it. Until then it is an audit candidate
system and cannot supersede repository-specific gates by implication.
