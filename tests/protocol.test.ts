import assert from "node:assert/strict";
import test from "node:test";
import { InkProtocolError } from "../src/errors.js";
import {
  decodeError,
  decodeFrame,
  encodeFrame,
  FrameDecoder,
  FrameType,
} from "../src/protocol.js";

test("encodes and decodes IWP frames with streaming offsets", () => {
  const encoded = encodeFrame(FrameType.QUERY_REQ, 7, Buffer.from("SELECT"));
  const { frame, consumed } = decodeFrame(Buffer.concat([encoded, Buffer.from("next")]));
  assert.equal(frame.frameType, FrameType.QUERY_REQ);
  assert.equal(frame.streamId, 7);
  assert.equal(frame.payload.toString(), "SELECT");
  assert.equal(consumed, encoded.length);
});

test("decodes frames split across TCP chunks", () => {
  const decoder = new FrameDecoder();
  const encoded = encodeFrame(FrameType.QUERY_REQ, 3, Buffer.from("READ"));
  assert.deepEqual(decoder.push(encoded.subarray(0, 9)), []);
  const frames = decoder.push(encoded.subarray(9));
  assert.equal(frames.length, 1);
  assert.equal(frames[0]?.payload.toString(), "READ");
});

test("rejects invalid checksums and unknown frame types", () => {
  const corrupted = Buffer.from(encodeFrame(FrameType.QUERY_REQ, 1, Buffer.from("x")));
  corrupted[14] ^= 0x01;
  assert.throws(() => decodeFrame(corrupted), InkProtocolError);

  const unknown = Buffer.from(encodeFrame(FrameType.QUERY_REQ, 1, Buffer.alloc(0)));
  unknown[4] = 0x7f;
  unknown.writeUInt32LE(crc32(unknown.subarray(0, 14)), 14);
  assert.throws(() => decodeFrame(unknown), InkProtocolError);
});

test("decodes remote error payloads", () => {
  const reason = Buffer.from("denied");
  const payload = Buffer.alloc(4 + reason.length);
  payload.writeUInt16LE(0x0403, 0);
  payload.writeUInt16LE(reason.length, 2);
  reason.copy(payload, 4);
  assert.deepEqual(decodeError(payload), { code: 0x0403, reason: "denied" });
});

function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc & 1) === 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}
