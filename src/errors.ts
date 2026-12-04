export type ParseErrorCode =
  | 'empty_input'
  | 'invalid_input'
  | 'invalid_rdap'
  | 'unsupported_kind';

export class ParseError extends Error {
  public readonly code: ParseErrorCode;

  public constructor(code: ParseErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = 'ParseError';
    this.code = code;

    if (typeof Error.captureStackTrace === 'function') {
      Error.captureStackTrace(this, ParseError);
    }
  }

  public toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
    };
  }
}

export function isParseError(error: unknown): error is ParseError {
  return error instanceof ParseError;
}
