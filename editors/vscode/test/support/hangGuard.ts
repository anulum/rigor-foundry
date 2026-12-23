// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — end of a child that hangs

/**
 * One limit for every child and wait that a test expects to finish.
 * @module
 */

/**
 * Milliseconds after which a hung child is ended.
 *
 * It says nothing about the time the work may take: a slow or loaded host can need many
 * times as long as a fast one, so no test compares its work with this value. A test whose
 * subject is a time limit states that limit itself.
 */
export const HANG_GUARD_MILLISECONDS = 600_000;
