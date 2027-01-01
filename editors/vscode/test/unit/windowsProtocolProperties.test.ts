// SPDX-License-Identifier: Apache-2.0
// Apache License 2.0; see ../../../../LICENSE.
// © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
// © Code 2020–2027 Miroslav Šotek. All rights reserved.
// ORCID: 0009-0009-3560-0851
// Contact: www.anulum.li | protoscience@anulum.li
// RigorFoundry — worker frames for every header, payload and way to arrive

/**
 * Try the frames of the native worker with generated headers, payloads, bytes and deliveries.
 * A run that fails prints the smallest input that fails, and the seed that repeats it.
 * @module
 */

import assert from "node:assert/strict";
import test from "node:test";
import fc from "fast-check";
import {
  frame,
  identityRecord,
  maximumHeaderBytes,
  parseFrame,
  parseIdentity,
} from "../../src/windowsProtocol.js";

const WORD = fc.integer({ min: 0, max: 0xffffffff });
const WIDE = fc.bigInt({ min: 0n, max: 0xffffffffffffffffn });
const HEADER = fc.dictionary(fc.string({ unit: "binary" }), fc.jsonValue(), { maxKeys: 5 });
const PAYLOAD = fc.uint8Array({ maxLength: 64 }).map((bytes) => Buffer.from(bytes));

/** One frame as the sender meant it: its header as JSON, and its payload in hexadecimal. */
type Sent = readonly [header: string, payload: string];

/** The frames that were sent and not read yet, and how many of their bytes have arrived. */
interface Model {
  /** Each frame that the reader has still to return, with its length on the wire. */
  waiting: { readonly sent: Sent; readonly size: number }[];
  /** Bytes of the waiting frames that the reader can see. */
  arrived: number;
}

/** The two ends of a pipe: what is under way, and what the reader has in its buffer. */
interface Pipe {
  /** Bytes that the sender wrote and the reader cannot see yet. */
  underWay: Buffer;
  /** Bytes that arrived and belong to no frame that was returned. */
  buffer: Buffer;
}

/**
 * State what a frame has to return.
 * @param header - Fields that the sender gave.
 * @param payload - Bytes that the sender gave.
 * @returns The frame in a form that two sides can be compared in.
 */
function meant(header: Record<string, unknown>, payload: Buffer): Sent {
  return [JSON.stringify({ ...header, payloadBytes: payload.length }), payload.toString("hex")];
}

/**
 * Make one step that is possible at every time.
 * @param name - What a failure calls the step.
 * @param run - What the step does to the model and to the pipe, and what it requires.
 * @returns The step for a run of the model.
 */
function step(name: string, run: (model: Model, pipe: Pipe) => void): fc.Command<Model, Pipe> {
  return { check: () => true, run, toString: () => name };
}

/**
 * Let the sender write one frame.
 * @param header - Fields of the frame.
 * @param payload - Bytes that follow them.
 * @returns The step.
 */
function send(header: Record<string, unknown>, payload: Buffer): fc.Command<Model, Pipe> {
  const sent = meant(header, payload);
  return step(`send ${sent.join(" ")}`, (model, pipe) => {
    const bytes = frame(header, payload);
    pipe.underWay = Buffer.concat([pipe.underWay, bytes]);
    model.waiting.push({ sent, size: bytes.length });
  });
}

/**
 * Let some of the bytes under way arrive, wherever they end.
 * @param name - What a failure calls the step.
 * @param count - How many bytes arrive when the model is in this state.
 * @returns The step.
 */
function arrive(name: string, count: (model: Model) => number): fc.Command<Model, Pipe> {
  return step(`arrive ${name}`, (model, pipe) => {
    const some = pipe.underWay.subarray(0, Math.max(0, count(model)));
    pipe.underWay = pipe.underWay.subarray(some.length);
    pipe.buffer = Buffer.concat([pipe.buffer, some]);
    model.arrived += some.length;
  });
}

/** Everything of the next frame but its last byte, which a reader forgets most easily. */
const ALL_BUT_ONE = arrive("all but one", ({ waiting, arrived }) =>
  waiting[0] === undefined ? 0 : waiting[0].size - arrived - 1,
);

/** The reader gets the next frame when all its bytes have arrived, and none before. */
const READ = step("read", (model, pipe) => {
  const next = model.waiting[0];
  const found = parseFrame(pipe.buffer);
  if (next === undefined || model.arrived < next.size) {
    assert.equal(found, undefined);
    return;
  }
  assert.ok(found);
  const { header, payload } = found.value;
  assert.deepEqual([JSON.stringify(header), payload.toString("hex")], next.sent);
  assert.equal(found.consumed, next.size);
  pipe.buffer = pipe.buffer.subarray(found.consumed);
  model.waiting.shift();
  model.arrived -= next.size;
});

/**
 * Begin with an empty pipe.
 * @returns A model and a pipe that no step has touched.
 */
function empty(): { model: Model; real: Pipe } {
  return {
    model: { waiting: [], arrived: 0 },
    real: { underWay: Buffer.alloc(0), buffer: Buffer.alloc(0) },
  };
}

void test("frames arrive whole and in order, however the pipe cuts them", async () => {
  const first = send({ operation: "read" }, Buffer.from([0, 255]));
  assert.equal(String(first), 'send {"operation":"read","payloadBytes":2} 00ff');
  const one = arrive("one", () => 1);
  fc.modelRun(empty, [READ, ALL_BUT_ONE, first, READ, ALL_BUT_ONE, READ, one, READ, READ]);
  const steps = [
    fc.tuple(HEADER, PAYLOAD).map((given) => send(...given)),
    fc.nat({ max: 200 }).map((count) => arrive(String(count), () => count)),
    fc.constant(ALL_BUT_ONE),
    fc.constant(READ),
  ];
  await fc.assert(
    fc.property(fc.commands(steps, { size: "+1" }), (chosen) => {
      fc.modelRun(empty, chosen);
    }),
  );
});

void test("bytes that nobody framed are refused or incomplete, and never read past their end", async () => {
  const sized = fc
    .tuple(fc.integer({ min: 0, max: maximumHeaderBytes + 2 }), fc.string(), PAYLOAD)
    .map(([size, text, rest]) => {
      const prefix = Buffer.alloc(4);
      prefix.writeUInt32LE(size);
      return Buffer.concat([prefix, Buffer.from(text), rest]);
    });
  await fc.assert(
    fc.property(fc.oneof(PAYLOAD, sized), (bytes) => {
      let found: ReturnType<typeof parseFrame>;
      try {
        found = parseFrame(bytes);
      } catch (error) {
        assert.ok(error instanceof Error);
        return;
      }
      assert.equal(found, undefined);
    }),
    { examples: [[Buffer.alloc(0)], [Buffer.alloc(4)]] },
  );
});

void test("the identity of a file survives its way through JSON, to the last bit", async () => {
  const identity = fc.record(
    {
      volume: WORD,
      fileId: WIDE,
      attributes: WORD,
      links: WORD,
      size: WIDE,
      written: WIDE,
      created: WIDE,
    },
    { noNullPrototype: true },
  );
  await fc.assert(
    fc.property(identity, (value) => {
      assert.deepEqual(parseIdentity(JSON.parse(JSON.stringify(identityRecord(value)))), value);
    }),
  );
});
