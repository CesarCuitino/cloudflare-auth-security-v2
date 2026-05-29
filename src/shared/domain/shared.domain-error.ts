import type { ContentfulStatusCode } from 'hono/utils/http-status';

export class DomainError extends Error {
  public readonly code: string;
  public readonly status: ContentfulStatusCode;
  public readonly message: string;
  public readonly details?: unknown;

  constructor(
    errorObj: { code: string; status: ContentfulStatusCode; message: string },
    details?: unknown,
  ) {
    super(errorObj.message);
    this.code = errorObj.code;
    this.status = errorObj.status;
    this.message = errorObj.message;
    this.details = details;
    Object.setPrototypeOf(this, DomainError.prototype);
  }

  static create(
    errorObj: { code: string; status: ContentfulStatusCode; message: string },
    details?: unknown,
  ) {
    return new DomainError(errorObj, details);
  }
}
