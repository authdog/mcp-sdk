export { AuthdogVerifier } from "./verifier.js";
export {
  AuthdogError,
  AuthenticationError,
  APIError,
  InsufficientScopeError,
} from "./exceptions.js";
export { requireScopes } from "./scopes.js";
export { buildChallenge, challengeForError } from "./challenge.js";
export type { Challenge, ChallengeKind, ChallengeOptions } from "./challenge.js";
export { buildProtectedResourceMetadata } from "./metadata.js";
export type {
  ProtectedResourceMetadata,
  ProtectedResourceMetadataOptions,
} from "./metadata.js";
export * from "./types.js";
