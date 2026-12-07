export class InkError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
  }
}

export class InkConnectionError extends InkError {}

export class InkProtocolError extends InkError {}

export class InkAuthenticationError extends InkError {}

export class InkRemoteError extends InkError {
  constructor(
    public readonly code: number,
    public readonly reason: string,
  ) {
    super(`Ink error ${code}: ${reason}`);
  }
}
