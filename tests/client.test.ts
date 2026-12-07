import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { ed25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";
import { InkClient } from "../src/client.js";
import { FrameDecoder, FrameType, encodeFrame } from "../src/protocol.js";

test("authenticates, queries, and signs an append over TCP", { timeout: 5000 }, async () => {
  const seed = Uint8Array.from({ length: 32 }, (_, index) => index);
  const publicKey = ed25519.getPublicKey(seed);
  const databaseId = Buffer.from(Array.from({ length: 16 }, (_, index) => index));
  const nonce = Buffer.from(Array.from({ length: 32 }, (_, index) => index));
  const sessionId = Buffer.from(Array.from({ length: 16 }, (_, index) => index + 16));
  const recordHash = Buffer.from(Array.from({ length: 32 }, (_, index) => 31 - index));
  const decoder = new FrameDecoder();
  const observedQueries: string[] = [];
  let authSignatureValid = false;
  let appendSignatureValid = false;
  let serverError: Error | null = null;
  const server = createServer((socket: Socket) => {
    socket.on("error", (error) => {
      serverError = error;
    });
    socket.on("data", (chunk: Buffer) => {
      try {
        for (const frame of decoder.push(chunk)) {
          if (frame.frameType === FrameType.HELLO_REQ) {
            assert.deepEqual(frame.payload.subarray(0, 32), Buffer.from(publicKey));
            const challenge = Buffer.concat([
              databaseId,
              nonce,
              sessionId,
              Buffer.from([0x88, 0x13, 0, 0]),
            ]);
            socket.write(encodeFrame(FrameType.CHALLENGE, 0, challenge));
          } else if (frame.frameType === FrameType.AUTH_RESP) {
            const digest = blake3(
              Buffer.concat([
                Buffer.from("INK-AUTH-v1"),
                databaseId,
                nonce,
                sessionId,
                Buffer.alloc(32),
              ]),
            );
            authSignatureValid = ed25519.verify(
              frame.payload.subarray(16),
              digest,
              publicKey,
            );
            const roles = Buffer.from('["reader","writer"]');
            const authOk = Buffer.alloc(20 + roles.length);
            sessionId.copy(authOk, 0);
            authOk.writeUInt16LE(1, 16);
            authOk.writeUInt16LE(roles.length, 18);
            roles.copy(authOk, 20);
            socket.write(encodeFrame(FrameType.AUTH_OK, 0, authOk));
          } else if (frame.frameType === FrameType.QUERY_REQ) {
            observedQueries.push(frame.payload.subarray(4).toString("utf8"));
            const column = Buffer.from("id");
            const header = Buffer.alloc(4 + column.length);
            header.writeUInt16LE(1, 0);
            header.writeUInt16LE(column.length, 2);
            column.copy(header, 4);
            const row = Buffer.from('{"id":7}');
            const rowData = Buffer.alloc(12 + row.length);
            rowData.writeBigUInt64LE(1n, 0);
            rowData.writeUInt32LE(row.length, 8);
            row.copy(rowData, 12);
            const summary = Buffer.alloc(16);
            summary.writeBigUInt64LE(1n, 0);
            summary.writeBigUInt64LE(250n, 8);
            socket.write(encodeFrame(FrameType.ROW_HEADER, frame.streamId, header));
            socket.write(encodeFrame(FrameType.ROW_DATA, frame.streamId, rowData));
            socket.write(encodeFrame(FrameType.QUERY_COMPLETE, frame.streamId, summary));
          } else if (frame.frameType === FrameType.APPEND_INIT) {
            const tableLength = frame.payload.readUInt16LE(0);
            observedQueries.push(frame.payload.toString("utf8", 2, 2 + tableLength));
            const challenge = Buffer.alloc(68);
            Buffer.from("lease-token-12345").copy(challenge, 0, 0, 16);
            challenge.writeBigUInt64LE(42n, 16);
            challenge.writeBigUInt64LE(123456n, 24);
            recordHash.copy(challenge, 32);
            socket.write(
              encodeFrame(FrameType.APPEND_CHALLENGE, frame.streamId, challenge),
            );
          } else if (frame.frameType === FrameType.APPEND_COMMIT) {
            appendSignatureValid = frame.payload.subarray(0, 16).toString() === "lease-token-1234";
            appendSignatureValid &&= ed25519.verify(
              frame.payload.subarray(16),
              recordHash,
              publicKey,
            );
            const summary = Buffer.alloc(16);
            summary.writeBigUInt64LE(1n, 0);
            socket.write(encodeFrame(FrameType.QUERY_COMPLETE, frame.streamId, summary));
          }
        }
      } catch (error) {
        serverError = error instanceof Error ? error : new Error(String(error));
        socket.destroy();
      }
    });
  });

  const directory = await mkdtemp(join(tmpdir(), "ink-ts-test-"));
  const keyPath = join(directory, "client.key");
  await writeFile(keyPath, seed);
  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    const address = server.address();
    assert.ok(address && typeof address !== "string");

    const client = new InkClient("127.0.0.1", address.port, keyPath);
    try {
      await client.connect();
      assert.deepEqual(client.roles, ["reader", "writer"]);

      const result = await client.query('READ FROM "sales"');
      assert.deepEqual(result.rows, [{ id: 7 }]);
      assert.equal(result.rowsReturned, 1n);
      assert.equal(result.executionTimeUs, 250n);

      const appended = await client.append("sales", { amount: 3 });
      assert.equal(appended.recordId, 42n);
      assert.equal(appended.recordHash, recordHash.toString("hex"));
      assert.equal(appended.timestampUs, 123456n);
      assert.deepEqual(observedQueries, ['READ FROM "sales"', "sales"]);
      assert.equal(authSignatureValid, true);
      assert.equal(appendSignatureValid, true);
      assert.equal(serverError, null);
    } catch (error) {
      throw new Error(`Client failed; mock server error: ${serverError?.stack ?? "none"}`, {
        cause: error,
      });
    } finally {
      client.close();
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await rm(directory, { recursive: true, force: true });
  }
});
