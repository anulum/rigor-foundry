<!--
SPDX-License-Identifier: Apache-2.0
Apache License 2.0; see LICENSE.
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
RigorFoundry — unreleased changes
-->

- A list or an object where a document names its schema version, state, decision or similar
  choice is refused like any other unknown value. The readers of the audit policy, of the
  release records and of other documents ended with a `TypeError` instead.
- The version call of a native audit profile may take as long as the policy's
  `timeout_seconds`. It ended after 30 seconds, so a scan on a busy host could be
  reported as `version-unavailable` although the policy allowed more time.
- A busy host no longer ends short helper calls. Each query that identifies the sandbox ended
  after five seconds and a Git command after 30. Each may now take 300 seconds; for a sandbox
  query the policy's `timeout_seconds` counts when it is longer.
- The output check of the GitHub Action gives each Git call 1800 seconds. It gave ten, so a busy
  runner could end the Action before the scan.
- A failed transfer of a pinned tool no longer ends a hosted run at the first attempt. The
  installers try five times, with growing waits, and keep the wait that `Retry-After` asks for. A
  client error, another host and a wrong size stay final. Every curl call of the workflows and
  actions repeats a failed transfer and has time limits.
- The profile `osv-lockfile-offline-json-v1` finds its database with OSV-Scanner 2.5.1 and
  later. Release 2.5 renamed the cache folder `osv-scanner` to `osv-scalibr`, and the scan
  ended as `partial` with `scan-errors`. Both layouts are read, the new one first.
- The audit of this repository accepts a `.venv` that is a link to the environment which the
  checkouts of a project group share, when nobody else can write there. Every other link stays
  refused.
- The black ANULUM company logo carries the licence of the owner's marks,
  `LicenseRef-Owner-Supplied-Emblem`. `REUSE.toml` gave it `Apache-2.0`.
- The internal storage of records refuses a lock folder that is a link or no folder with its own
  message. It ended with the error of the system, `NotADirectoryError`. It also refuses a host
  without `O_DIRECTORY` or `O_NOFOLLOW` instead of opening paths without them.
- An installer of a pinned tool leaves a temporary file alone that another installation has
  put at the same place.
