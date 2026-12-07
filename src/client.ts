import { createConnection, type Socket } from "node:net";
import { readFile } from "node:fs/promises";
import { ed25519 } from "@noble/curves/ed25519";
import { blake3 } from "@noble/hashes/blake3";
import {
  InkAuthenticationError,
  InkConnectionError,
  InkError,
  InkProtocolError,
  InkRemoteError,
} from "./errors.js";
import {
  decodeError,
  encodeFrame,
  FrameDecoder,
  FrameType,
  type Frame,
} from "./protocol.js";
import {
  bindParameters,
  loadQueryFile,
  parseAppend,
  type JsonValue,
  type QueryParameters,
} from "./query.js";

const MAX_TABLE_NAME_LENGTH = 0xffff;

export interface InkClientOptions {
  connectTimeout?: number;
}

export interface QueryResult {
  columns: string[];
  rows: Record<string, JsonValue>[];
  rowsReturned: bigint;
  executionTimeUs: bigint;
}

export interface AppendResult {
  recordId: bigint;
  recordHash: string;
  timestampUs: bigint;
}

interface PendingOperation {
  kind: "query" | "append-init" | "append-commit";
  resolve: (result: QueryResult | AppendResult) => void;
  reject: (error: Error) => void;
  columns: string[];
  rows: Record<string, JsonValue>[];
  appendResult?: AppendResult;
}

export class InkClient {
  private socket: Socket | null = null;
  private readonly decoder = new FrameDecoder();
  private signingSeed: Uint8Array | null = null;
  private authenticated = false;
  private nextStreamId = 1;
  private readonly pending = new Map<number, PendingOperation>();
  private readonly handshakeWaiters: Array<(frame: Frame) => void> = [];
  private readonly handshakeRejectors: Array<(error: Error) => void> = [];
  private queries: Record<string, string> = {};
  roles: string[] = [];
  databaseId: Buffer | null = null;

  constructor(
    private readonly host: string,
    private readonly port: number,
    private readonly privateKeyPath: string,
    private readonly options: InkClientOptions = {},
  ) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new RangeError("Ink TCP port must be between 1 and 65535.");
    }
    const connectTimeout = options.connectTimeout ?? 5;
    if (!Number.isFinite(connectTimeout) || connectTimeout <= 0) {
      throw new RangeError("Connection timeout must be a positive finite number.");
    }
  }

  get connected(): boolean {
    return this.authenticated && this.socket !== null && !this.socket.destroyed;
  }

  async connect(): Promise<void> {
    if (this.socket !== null) {
      throw new InkConnectionError("InkClient is already connecting or connected.");
    }

    this.signingSeed = await this.loadSigningSeed();
    const publicKey = ed25519.getPublicKey(this.signingSeed);
    const socket = createConnection({ host: this.host, port: this.port });
    this.socket = socket;
    this.decoder.reset();
    socket.on("data", (chunk: Buffer) => this.onData(chunk));
    socket.on("error", (error: Error) => {
      this.failConnection(new InkConnectionError("Ink TCP connection failed.", { cause: error }));
    });
    socket.on("close", () => {
      if (this.socket === socket) {
        this.failConnection(new InkConnectionError("Ink closed the TCP connection unexpectedly."));
      }
    });

    try {
      await this.waitForConnect(socket);
      const challengePromise = this.waitForHandshakeFrame();
      const hello = Buffer.alloc(38);
      Buffer.from(publicKey).copy(hello, 0);
      hello.writeUInt16LE(1, 32);
      hello.writeUInt32LE(0, 34);
      await this.sendFrame(FrameType.HELLO_REQ, 0, hello);

      const challenge = await challengePromise;
      this.checkStream(challenge, 0);
      if (challenge.frameType === FrameType.AUTH_FAIL) {
        throw this.remoteError(challenge.payload, true);
      }
      if (challenge.frameType !== FrameType.CHALLENGE || challenge.payload.length < 68) {
        throw new InkProtocolError("Ink returned an invalid authentication challenge.");
      }

      const databaseId = challenge.payload.subarray(0, 16);
      const nonce = challenge.payload.subarray(16, 48);
      const sessionId = challenge.payload.subarray(48, 64);
      const digest = blake3(
        Buffer.concat([
          Buffer.from("INK-AUTH-v1"),
          databaseId,
          nonce,
          sessionId,
          Buffer.alloc(32),
        ]),
      );
      const signature = ed25519.sign(digest, this.signingSeed);

      const responsePromise = this.waitForHandshakeFrame();
      await this.sendFrame(
        FrameType.AUTH_RESP,
        0,
        Buffer.concat([sessionId, Buffer.from(signature)]),
      );
      const response = await responsePromise;
      this.checkStream(response, 0);
      if (response.frameType === FrameType.AUTH_FAIL) {
        throw this.remoteError(response.payload, true);
      }
      if (response.frameType !== FrameType.AUTH_OK || response.payload.length < 20) {
        throw new InkProtocolError("Ink returned an invalid authentication response.");
      }
      if (!response.payload.subarray(0, 16).equals(sessionId)) {
        throw new InkProtocolError("Ink authentication session ID does not match.");
      }

      const rolesLength = response.payload.readUInt16LE(18);
      const rolesEnd = 20 + rolesLength;
      if (response.payload.length < rolesEnd) {
        throw new InkProtocolError("Ink returned a truncated authentication response.");
      }
      let roles: unknown;
      try {
        const roleJson = new TextDecoder("utf-8", { fatal: true }).decode(
          response.payload.subarray(20, rolesEnd),
        );
        roles = JSON.parse(roleJson) as unknown;
      } catch (error) {
        throw new InkProtocolError("Ink returned invalid role data.", { cause: error });
      }
      if (!Array.isArray(roles) || !roles.every((role) => typeof role === "string")) {
        throw new InkProtocolError("Ink returned an invalid role list.");
      }

      this.databaseId = Buffer.from(databaseId);
      this.roles = roles;
      this.authenticated = true;
    } catch (error) {
      const failure =
        error instanceof Error ? error : new InkConnectionError(String(error));
      this.close(failure);
      if (failure instanceof InkError) throw failure;
      throw new InkConnectionError(
        `Could not connect to Ink at ${this.host}:${this.port}.`,
        { cause: failure },
      );
    }
  }

  close(reason = new InkConnectionError("Ink connection was closed.")): void {
    const socket = this.socket;
    this.socket = null;
    this.authenticated = false;
    this.signingSeed = null;
    this.databaseId = null;
    this.roles = [];
    this.decoder.reset();
    this.rejectAll(reason);
    socket?.destroy();
  }

  async loadQueries(...files: string[]): Promise<void> {
    if (files.length === 0) {
      throw new InkError("At least one IQL query file is required.");
    }
    const loaded: Record<string, string> = {};
    for (const file of files) {
      const queries = await loadQueryFile(file);
      for (const [name, statement] of Object.entries(queries)) {
        if (Object.hasOwn(loaded, name) || Object.hasOwn(this.queries, name)) {
          throw new InkError(`Duplicate query '${name}'.`);
        }
        loaded[name] = statement;
      }
    }
    this.queries = { ...this.queries, ...loaded };
  }

  async execute(
    name: string,
    parameters: QueryParameters = {},
  ): Promise<QueryResult | AppendResult> {
    if (!Object.hasOwn(this.queries, name)) {
      throw new InkError(`Query '${name}' has not been loaded.`);
    }
    const statement = bindParameters(this.queries[name]!, parameters);
    if (statement.trimStart().toUpperCase().startsWith("APPEND")) {
      const { table, data } = parseAppend(statement);
      return this.append(table, data);
    }
    return this.query(statement);
  }

  query(statement: string): Promise<QueryResult> {
    const streamId = this.allocateStreamId();
    const queryBytes = Buffer.from(statement, "utf8");
    const payload = Buffer.alloc(4 + queryBytes.length);
    payload.writeUInt32LE(queryBytes.length, 0);
    queryBytes.copy(payload, 4);

    return new Promise<QueryResult>((resolve, reject) => {
      this.pending.set(streamId, {
        kind: "query",
        resolve: (result) => resolve(result as QueryResult),
        reject,
        columns: [],
        rows: [],
      });
      void this.sendFrame(FrameType.QUERY_REQ, streamId, payload).catch((error: unknown) => {
        this.rejectStream(streamId, toError(error));
      });
    });
  }

  append(table: string, data: Record<string, JsonValue>): Promise<AppendResult> {
    if (!isJsonObject(data)) {
      throw new TypeError("Append data must be a JSON object.");
    }
    assertJsonValue(data);
    const tableBytes = Buffer.from(table, "utf8");
    if (tableBytes.length === 0 || tableBytes.length > MAX_TABLE_NAME_LENGTH) {
      throw new InkError("Ink table name must contain between 1 and 65535 UTF-8 bytes.");
    }
    const dataBytes = Buffer.from(JSON.stringify(data), "utf8");
    if (dataBytes.length > 0xffffffff) {
      throw new InkError("Append payload exceeds the IWP message limit.");
    }
    const payload = Buffer.alloc(2 + tableBytes.length + 4 + dataBytes.length);
    payload.writeUInt16LE(tableBytes.length, 0);
    tableBytes.copy(payload, 2);
    payload.writeUInt32LE(dataBytes.length, 2 + tableBytes.length);
    dataBytes.copy(payload, 6 + tableBytes.length);

    const streamId = this.allocateStreamId();
    return new Promise<AppendResult>((resolve, reject) => {
      this.pending.set(streamId, {
        kind: "append-init",
        resolve: (result) => resolve(result as AppendResult),
        reject,
        columns: [],
        rows: [],
      });
      void this.sendFrame(FrameType.APPEND_INIT, streamId, payload).catch((error: unknown) => {
        this.rejectStream(streamId, toError(error));
      });
    });
  }

  private async loadSigningSeed(): Promise<Uint8Array> {
    let content: Buffer;
    try {
      content = await readFile(this.privateKeyPath);
    } catch (error) {
      throw new InkConnectionError(
        `Unable to read Ink key file '${this.privateKeyPath}'.`,
        { cause: error },
      );
    }
    if (content.length !== 32) {
      const hexSeed = content.toString("ascii").trim();
      if (!/^[\da-fA-F]{64}$/.test(hexSeed)) {
        throw new InkAuthenticationError(
          "Ink key must be a 32-byte raw seed or a 64-character hexadecimal seed.",
        );
      }
      content = Buffer.from(hexSeed, "hex");
    }
    if (content.length !== 32) {
      throw new InkAuthenticationError(
        "Ink key must be a 32-byte raw seed or a 64-character hexadecimal seed.",
      );
    }
    return Uint8Array.from(content);
  }

  private async waitForConnect(socket: Socket): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const timeout = this.options.connectTimeout ?? 5;
      const timer = setTimeout(() => {
        cleanup();
        reject(new InkConnectionError("Timed out while connecting to Ink."));
      }, timeout * 1000);
      const onConnect = (): void => {
        cleanup();
        resolve();
      };
      const onError = (error: Error): void => {
        cleanup();
        reject(new InkConnectionError("Could not establish an Ink TCP connection.", { cause: error }));
      };
      const cleanup = (): void => {
        clearTimeout(timer);
        socket.off("connect", onConnect);
        socket.off("error", onError);
      };
      socket.once("connect", onConnect);
      socket.once("error", onError);
    });
  }

  private waitForHandshakeFrame(): Promise<Frame> {
    return new Promise<Frame>((resolve, reject) => {
      this.handshakeWaiters.push(resolve);
      this.handshakeRejectors.push(reject);
    });
  }

  private onData(chunk: Buffer): void {
    try {
      for (const frame of this.decoder.push(chunk)) {
        if (!this.authenticated) {
          const waiter = this.handshakeWaiters.shift();
          this.handshakeRejectors.shift();
          if (!waiter) {
            throw new InkProtocolError("Ink sent an unexpected frame during authentication.");
          }
          waiter(frame);
        } else {
          void this.handleFrame(frame).catch((error: unknown) => {
            this.failConnection(toError(error));
          });
        }
      }
    } catch (error) {
      this.failConnection(toError(error));
    }
  }

  private async handleFrame(frame: Frame): Promise<void> {
    const operation = this.pending.get(frame.streamId);
    if (!operation) return;
    if (frame.frameType === FrameType.AUTH_FAIL) {
      this.rejectStream(frame.streamId, this.remoteError(frame.payload));
      return;
    }

    if (operation.kind === "append-init" && frame.frameType === FrameType.APPEND_CHALLENGE) {
      if (frame.payload.length < 68) {
        throw new InkProtocolError("Ink returned an incomplete append challenge.");
      }
      const lease = frame.payload.subarray(0, 16);
      const recordId = frame.payload.readBigUInt64LE(16);
      const timestampUs = frame.payload.readBigUInt64LE(24);
      const recordHash = frame.payload.subarray(32, 64);
      const seed = this.signingSeed;
      if (!seed) {
        throw new InkAuthenticationError("No Ink signing key has been loaded.");
      }
      const signature = ed25519.sign(recordHash, seed);
      operation.kind = "append-commit";
      operation.appendResult = {
        recordId,
        recordHash: recordHash.toString("hex"),
        timestampUs,
      };
      await this.sendFrame(
        FrameType.APPEND_COMMIT,
        frame.streamId,
        Buffer.concat([lease, Buffer.from(signature)]),
      );
      return;
    }

    if (operation.kind === "query" && frame.frameType === FrameType.ROW_HEADER) {
      operation.columns = this.decodeColumns(frame.payload);
      return;
    }
    if (frame.frameType === FrameType.ROW_DATA) {
      if (operation.kind === "query") {
        operation.rows.push(this.decodeRow(frame.payload));
      }
      return;
    }
    if (frame.frameType === FrameType.QUERY_COMPLETE && frame.payload.length >= 16) {
      let result: QueryResult | AppendResult;
      if (operation.kind === "query") {
        result = {
          columns: operation.columns,
          rows: operation.rows,
          rowsReturned: frame.payload.readBigUInt64LE(0),
          executionTimeUs: frame.payload.readBigUInt64LE(8),
        };
      } else if (operation.kind === "append-commit" && operation.appendResult) {
        result = operation.appendResult;
      } else {
        throw new InkProtocolError("Ink completed an append before its commit response.");
      }
      this.pending.delete(frame.streamId);
      operation.resolve(result);
      return;
    }

    if (frame.frameType === FrameType.QUERY_COMPLETE) {
      throw new InkProtocolError("Ink returned a truncated query summary.");
    }
    throw new InkProtocolError(
      `Unexpected response frame 0x${frame.frameType.toString(16).padStart(2, "0")}.`,
    );
  }

  private async sendFrame(
    frameType: FrameType,
    streamId: number,
    payload: Uint8Array,
  ): Promise<void> {
    const socket = this.socket;
    if (!socket || !socket.writable || socket.destroyed) {
      throw new InkConnectionError("Connect to Ink before executing operations.");
    }
    const encoded = encodeFrame(frameType, streamId, payload);
    await new Promise<void>((resolve, reject) => {
      socket.write(encoded, (error?: Error | null) => {
        if (error) {
          reject(new InkConnectionError("Writing to Ink failed.", { cause: error }));
        } else {
          resolve();
        }
      });
    });
  }

  private allocateStreamId(): number {
    if (!this.connected) {
      throw new InkConnectionError("Connect to Ink before executing operations.");
    }
    const streamId = this.nextStreamId;
    this.nextStreamId = (streamId + 1) >>> 0;
    if (this.nextStreamId === 0) this.nextStreamId = 1;
    return streamId;
  }

  private checkStream(frame: Frame, streamId: number): void {
    if (frame.streamId !== streamId) {
      throw new InkProtocolError(
        `Response stream ID ${frame.streamId} does not match request ${streamId}.`,
      );
    }
  }

  private remoteError(payload: Buffer, authentication = false): InkError {
    const { code, reason } = decodeError(payload);
    if (authentication) {
      return new InkAuthenticationError(`Ink authentication failed (${code}): ${reason}`);
    }
    return new InkRemoteError(code, reason);
  }

  private decodeColumns(payload: Buffer): string[] {
    if (payload.length < 2) {
      throw new InkProtocolError("Ink returned an incomplete column header.");
    }
    const count = payload.readUInt16LE(0);
    const columns: string[] = [];
    let offset = 2;
    for (let index = 0; index < count; index += 1) {
      if (payload.length < offset + 2) {
        throw new InkProtocolError("Ink returned a truncated column header.");
      }
      const length = payload.readUInt16LE(offset);
      offset += 2;
      if (payload.length < offset + length) {
        throw new InkProtocolError("Ink returned a truncated column name.");
      }
      try {
        columns.push(new TextDecoder("utf-8", { fatal: true }).decode(payload.subarray(offset, offset + length)));
      } catch (error) {
        throw new InkProtocolError("Ink returned a non-UTF-8 column name.", { cause: error });
      }
      offset += length;
    }
    return columns;
  }

  private decodeRow(payload: Buffer): Record<string, JsonValue> {
    if (payload.length < 12) {
      throw new InkProtocolError("Ink returned a truncated row.");
    }
    const dataLength = payload.readUInt32LE(8);
    const end = 12 + dataLength;
    if (payload.length < end) {
      throw new InkProtocolError("Ink returned a truncated row JSON payload.");
    }
    let row: unknown;
    try {
      row = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payload.subarray(12, end))) as unknown;
    } catch (error) {
      throw new InkProtocolError("Ink returned invalid JSON in a row.", { cause: error });
    }
    if (!isJsonObject(row)) {
      throw new InkProtocolError("Ink returned a row that is not a JSON object.");
    }
    return row;
  }

  private rejectStream(streamId: number, error: Error): void {
    const operation = this.pending.get(streamId);
    if (!operation) return;
    this.pending.delete(streamId);
    operation.reject(error);
  }

  private rejectAll(error: Error): void {
    for (const operation of this.pending.values()) {
      operation.reject(error);
    }
    this.pending.clear();
    for (const reject of this.handshakeRejectors) {
      reject(error);
    }
    this.handshakeWaiters.length = 0;
    this.handshakeRejectors.length = 0;
  }

  private failConnection(error: Error): void {
    const socket = this.socket;
    if (!socket) return;
    this.socket = null;
    this.authenticated = false;
    this.signingSeed = null;
    this.databaseId = null;
    this.roles = [];
    this.decoder.reset();
    this.rejectAll(error);
    socket.destroy();
  }
}

function isJsonObject(value: unknown): value is Record<string, JsonValue> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertJsonValue(value: unknown, ancestors = new Set<object>()): asserts value is JsonValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return;
  }
  if (typeof value !== "object") {
    throw new TypeError("Append data must contain only JSON values.");
  }
  if (ancestors.has(value)) {
    throw new TypeError("Append data must not contain circular references.");
  }
  ancestors.add(value);
  const children = Array.isArray(value) ? value : Object.values(value);
  for (const child of children) assertJsonValue(child, ancestors);
  ancestors.delete(value);
}

function toError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error));
}
