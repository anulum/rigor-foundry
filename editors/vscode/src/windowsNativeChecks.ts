// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../LICENSE.
// © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
// © Code 2020–2026 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — checked native Windows results

/**
 * Decode native failure conventions at the call site while the error is current.
 * @module
 */

import * as abi from "./windowsAbi.js";

/** Refusal retaining the native operation and numeric code without including path data. */
export class WindowsResourceError extends Error {
  /** Win32 error code, captured before any further native API call. */
  public readonly code: number;
  /** Native API name, when the error was raised by a result checker. */
  public readonly api: string | undefined;
  /**
   * Capture a native failure from an immediate API result.
   * @param operation - Authored operation name.
   * @param code - Actual saved Windows error or translated NTSTATUS.
   * @param api - Native API whose result failed.
   */
  public constructor(operation: string, code = abi.getLastError(), api?: string) {
    super(`native Windows ${operation} failed (${String(code)})`);
    this.code = code;
    this.api = api;
  }
}

/**
 * Require a successful BOOL result before performing another native operation.
 * @param api - Native API whose result was just returned.
 * @param result - The API's BOOL result.
 * @param operation - Stable diagnostic operation name.
 */
export function checkWin32(api: string, result: number, operation = api): void {
  if (result === 0) throw new WindowsResourceError(operation, abi.getLastError(), api);
}

/**
 * Require the documented insufficient-buffer result from a native size query.
 * @param api - Native API whose probe just returned.
 * @param result - The API's BOOL result.
 * @param operation - Stable diagnostic operation name.
 */
export function checkBufferProbe(api: string, result: number, operation = api): void {
  const code = abi.getLastError();
  if (result !== 0 || code !== 122) throw new WindowsResourceError(operation, code, api);
}

/**
 * Require a non-NULL pointer, including borrowed pseudo handles.
 * @param api - Native API whose pointer is being checked.
 * @param value - Unknown native pointer representation.
 * @param operation - Stable diagnostic operation name.
 * @returns Exact non-NULL pointer.
 */
export function checkedPointer(api: string, value: unknown, operation = api): bigint {
  const pointer = abi.nativePointer(value);
  if (pointer === null) throw new WindowsResourceError(operation, abi.getLastError(), api);
  return pointer;
}

/**
 * Require an exact owned handle, rejecting both Win32 failure sentinels.
 * @param api - Native API whose result or output handle is being checked.
 * @param value - Unknown native pointer representation.
 * @param operation - Stable diagnostic operation name.
 * @returns Exact native handle suitable for owned-resource operations.
 */
export function checkedHandle(api: string, value: unknown, operation = api): bigint {
  const pointer = checkedPointer(api, value, operation);
  if (pointer === 0n || pointer === -1n || pointer === 0xffffffffffffffffn) {
    throw new WindowsResourceError(operation, abi.getLastError(), api);
  }
  return pointer;
}

/**
 * Require NT success, translating the returned status rather than reading a Win32 last error.
 * @param api - Native API whose NTSTATUS was just returned.
 * @param status - Signed NTSTATUS.
 * @param operation - Stable diagnostic operation name.
 */
export function checkNtStatus(api: string, status: number, operation = api): void {
  if (status < 0) {
    throw new WindowsResourceError(operation, abi.ntStatusToDosError(status), api);
  }
}

/**
 * Require the length of a complete string in a fixed native output buffer.
 * @param api - Native API that wrote the string or returned its required capacity.
 * @param length - Returned length in wide characters, or zero on failure.
 * @param capacity - Allocated wide-character capacity including the terminator.
 * @param operation - Stable diagnostic operation name.
 * @returns Length of the complete string excluding its terminator.
 */
export function checkedStringLength(
  api: string,
  length: number,
  capacity: number,
  operation = api,
): number {
  if (length === 0 || length >= capacity) {
    throw new WindowsResourceError(operation, abi.getLastError(), api);
  }
  return length;
}

/**
 * Require one exact documented native result, such as a previous suspension count.
 * @param api - Native API whose result was just returned.
 * @param result - Actual native result.
 * @param expected - The only result that proves the requested state transition.
 * @param operation - Stable diagnostic operation name.
 */
export function checkExact(api: string, result: number, expected: number, operation = api): void {
  if (result !== expected) throw new WindowsResourceError(operation, abi.getLastError(), api);
}

/**
 * Require a signalled or timed-out single-object wait and refuse every other wait result.
 * @param api - Native wait API whose result was just returned.
 * @param state - Actual wait result.
 * @param operation - Stable diagnostic operation name.
 * @returns WAIT_OBJECT_0 (0) or WAIT_TIMEOUT (258).
 */
export function checkWait(api: string, state: number, operation = api): 0 | 258 {
  if (state !== 0 && state !== 258) {
    throw new WindowsResourceError(operation, abi.getLastError(), api);
  }
  return state;
}

/**
 * Require a native integer output inside its documented inclusive bounds.
 * @param api - Native API that wrote the value.
 * @param value - Actual decoded native output.
 * @param minimum - Smallest admitted value.
 * @param maximum - Largest admitted value.
 * @param operation - Stable diagnostic operation name.
 * @returns The admitted integer.
 */
export function checkedRange(
  api: string,
  value: unknown,
  minimum: number,
  maximum: number,
  operation = api,
): number {
  // ERROR_INVALID_DATA (13): the call reported success but its output is unusable.
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < minimum ||
    value > maximum
  ) {
    throw new WindowsResourceError(operation, 13, api);
  }
  return value;
}

/**
 * Convert a live SID to the decimal identity spelling used by the owned DACL.
 * @param sid - A retained SID pointer from a Windows token user record.
 * @returns Exact supported principal spelling.
 */
export function checkedUserSid(sid: bigint): string {
  const result: unknown[] = [null];
  checkWin32("ConvertSidToStringSidW", abi.sidToString(sid, result), "user SID");
  const string = checkedHandle("ConvertSidToStringSidW", result[0], "handle acquisition");
  try {
    const text = abi.koffi.decode.string16(string);
    if (!/^S-1-(?:\d+-)*\d+$/.test(text)) throw new Error("native user SID is unsupported");
    return text;
  } finally {
    abi.localFree(string);
  }
}
