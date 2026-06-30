/**
 * User information response from the /userinfo endpoint
 */
export interface UserInfoResponse {
  meta: {
    code: number;
    message: string;
  };
  session: {
    remainingSeconds: number;
  };
  user: {
    id: string;
    externalId: string;
    userName: string;
    displayName: string;
    nickName: string | null;
    profileUrl: string | null;
    title: string | null;
    userType: string | null;
    preferredLanguage: string | null;
    locale: string;
    timezone: string | null;
    active: boolean;
    names: {
      id: string;
      formatted: string | null;
      familyName: string;
      givenName: string;
      middleName: string | null;
      honorificPrefix: string | null;
      honorificSuffix: string | null;
    };
    photos: Array<{
      id: string;
      value: string;
      type: string;
    }>;
    phoneNumbers: Array<unknown>;
    addresses: Array<unknown>;
    emails: Array<{
      id: string;
      value: string;
      type: string | null;
    }>;
    verifications: Array<{
      id: string;
      email: string;
      verified: boolean;
      createdAt: string;
      updatedAt: string;
    }>;
    provider: string;
    createdAt: string;
    updatedAt: string;
    environmentId: string;
  };
}

/**
 * Configuration for the AuthdogVerifier
 */
export interface AuthdogVerifierConfig {
  baseUrl: string;
  timeout?: number;
}

/**
 * Authentication information resolved from a verified bearer token.
 *
 * This shape maps naturally onto the Model Context Protocol `AuthInfo`
 * (token / scopes / expiresAt), while also exposing the full Authdog user.
 */
export interface AuthInfo {
  /** The verified access token */
  token: string;
  /** Subject identifier (the Authdog user id) */
  subject: string;
  /** The user's username */
  username: string;
  /** The user's primary email, or null if none is present */
  email: string | null;
  /** Granted scopes (the userinfo endpoint does not return scopes yet) */
  scopes: string[];
  /** Token/session expiry, or null if unknown */
  expiresAt: Date | null;
  /** The full user object from the userinfo response */
  user: UserInfoResponse["user"];
}
