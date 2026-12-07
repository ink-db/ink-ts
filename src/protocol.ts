import { InkConnectionError, InkProtocolError } from "./errors.js";

export const MAX_PAYLOAD_SIZE = 64 * 1024 * 1024;
const MAGIC = Buffer.from("INK");
const VERSION = 1;
const HEADER_SIZE = 18;
const TRAILER_SIZE = 4;
const FLAG_COMPRESSED = 0x02;

export enum FrameType {
  HELLO_REQ = 0x01,
  CHALLENGE = 0x02,
  AUTH_RESP = 0x03,
  AUTH_OK = 0x04,
  AUTH_FAIL = 0x05,
  QUERY_REQ = 0x10,
  ROW_HEADER = 0x11,
  ROW_DATA = 0x12,
  QUERY_COMPLETE = 0x13,
  REQ_CANCEL = 0x14,
  APPEND_INIT = 0x15,
  APPEND_CHALLENGE = 0x16,
  APPEND_COMMIT = 0x17,
  TREE_HEAD_REQ = 0x24,
  TREE_HEAD_RESP = 0x25,
  PROOF_REQ = 0x26,
  PROOF_RESP = 0x27,
  HEARTBEAT_PING = 0x3a,
  HEARTBEAT_PONG = 0x3b,
}

export interface Frame {
  readonly frameType: FrameType;
  readonly flags: number;
  readonly streamId: number;
  readonly payload: Buffer;
}

const crcTable = Uint32Array.from({ length: 256 }, (_, value) => {
  let crc = value;
  for (let bit = 0; bit < 8; bit += 1) {
    crc = (crc & 1) === 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
  }
  return crc >>> 0;
});

function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc = (crcTable[(crc ^ byte) & 0xff] ?? 0) ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function isFrameType(value: number): value is FrameType {
  return Object.values(FrameType).some((frameType) => frameType === value);
}

export function encodeFrame(
  frameType: FrameType,
  streamId: number,
  payload: Uint8Array,
  flags = 0,
): Buffer {
  if (!Number.isInteger(streamId) || streamId < 0 || streamId > 0xffffffff) {
    throw new InkProtocolError("Stream ID must fit in an unsigned 32-bit integer.");
  }
  if (payload.byteLength > MAX_PAYLOAD_SIZE) {
    throw new InkProtocolError("Frame payload exceeds the 64 MiB protocol limit.");
  }
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xff) {
    throw new InkProtocolError("Frame flags must fit in one byte.");
  }

  const body = Buffer.from(payload);
  const header = Buffer.alloc(HEADER_SIZE);
  MAGIC.copy(header, 0);
  header.writeUInt8(VERSION, 3);
  header.writeUInt8(frameType, 4);
  header.writeUInt8(flags, 5);
  header.writeUInt32LE(streamId, 6);
  header.writeUInt32LE(body.length, 10);
  header.writeUInt32LE(crc32(header.subarray(0, 14)), 14);

  const trailer = Buffer.alloc(TRAILER_SIZE);
  trailer.writeUInt32LE(crc32(body), 0);
  return Buffer.concat([header, body, trailer]);
}

export function decodeFrame(data: Uint8Array): { frame: Frame; consumed: number } {
  const buffer = Buffer.from(data);
  if (buffer.length < HEADER_SIZE) {
    throw new InkProtocolError("Incomplete IWP frame header.");
  }

  const magic = buffer.subarray(0, 3);
  const version = buffer.readUInt8(3);
  const rawType = buffer.readUInt8(4);
  const flags = buffer.readUInt8(5);
  const streamId = buffer.readUInt32LE(6);
  const payloadLength = buffer.readUInt32LE(10);
  const headerCrc = buffer.readUInt32LE(14);

  if (!magic.equals(MAGIC)) {
    throw new InkProtocolError("Invalid IWP frame magic.");
  }
  if (version !== VERSION) {
    throw new InkProtocolError(`Unsupported IWP version: ${version}.`);
  }
  if (!isFrameType(rawType)) {
    throw new InkProtocolError(`Unknown IWP frame type: 0x${rawType.toString(16).padStart(2, "0")}.`);
  }
  if (payloadLength > MAX_PAYLOAD_SIZE) {
    throw new InkProtocolError("Frame payload exceeds the 64 MiB protocol limit.");
  }
  if (crc32(buffer.subarray(0, 14)) !== headerCrc) {
    throw new InkProtocolError("IWP frame header checksum mismatch.");
  }

  const consumed = HEADER_SIZE + payloadLength + TRAILER_SIZE;
  if (buffer.length < consumed) {
    throw new InkProtocolError("Incomplete IWP frame payload.");
  }
  const payload = buffer.subarray(HEADER_SIZE, HEADER_SIZE + payloadLength);
  if (crc32(payload) !== buffer.readUInt32LE(HEADER_SIZE + payloadLength)) {
    throw new InkProtocolError("IWP frame payload checksum mismatch.");
  }
  if ((flags & FLAG_COMPRESSED) !== 0) {
    throw new InkProtocolError("Compressed IWP frames are not supported.");
  }

  return {
    frame: { frameType: rawType, flags, streamId, payload },
    consumed,
  };
}

export class FrameDecoder {
  private buffer = Buffer.alloc(0);

  push(chunk: Uint8Array): Frame[] {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    const frames: Frame[] = [];

    while (this.buffer.length >= HEADER_SIZE) {
      const payloadLength = this.buffer.readUInt32LE(10);
      if (payloadLength > MAX_PAYLOAD_SIZE) {
        throw new InkProtocolError("Frame payload exceeds the 64 MiB protocol limit.");
      }
      const frameLength = HEADER_SIZE + payloadLength + TRAILER_SIZE;
      if (this.buffer.length < frameLength) {
        break;
      }
      const { frame, consumed } = decodeFrame(this.buffer);
      frames.push(frame);
      this.buffer = this.buffer.subarray(consumed);
    }
    return frames;
  }

  reset(): void {
    this.buffer = Buffer.alloc(0);
  }
}

export function decodeError(payload: Uint8Array): { code: number; reason: string } {
  const buffer = Buffer.from(payload);
  if (buffer.length < 4) {
    throw new InkProtocolError("Ink returned an incomplete error response.");
  }
  const code = buffer.readUInt16LE(0);
  const reasonLength = buffer.readUInt16LE(2);
  const end = 4 + reasonLength;
  if (buffer.length < end) {
    throw new InkProtocolError("Ink returned a truncated error response.");
  }
  try {
    return { code, reason: new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(4, end)) };
  } catch (error) {
    throw new InkProtocolError("Ink returned a non-UTF-8 error message.", { cause: error });
  }
}

export function connectionClosedError(): InkConnectionError {
  return new InkConnectionError("Ink closed the connection during a frame.");
}
