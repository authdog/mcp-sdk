/**
 * Base exception for all Authdog SDK errors
 */
export class AuthdogError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthdogError";
  }
}

/**
 * Raised when authentication fails
 */
export class AuthenticationError extends AuthdogError {
  constructor(message: string) {
    super(message);
    this.name = "AuthenticationError";
  }
}

/**
 * Raised when API requests fail
 */
export class APIError extends AuthdogError {
  constructor(message: string) {
    super(message);
    this.name = "APIError";
  }
}

/**
 * Raised when a verified token lacks scopes a caller requires (maps to HTTP 403).
 */
export class InsufficientScopeError extends AuthdogError {
  /** Scopes that were required but not granted, in the order they were required. */
  readonly missingScopes: string[];
  /** Every scope that was required. */
  readonly requiredScopes: string[];

  constructor(missingScopes: string[], requiredScopes: string[]) {
    super(`Insufficient scope: missing ${missingScopes.join(" ")}`);
    this.name = "InsufficientScopeError";
    this.missingScopes = missingScopes;
    this.requiredScopes = requiredScopes;
  }
}
