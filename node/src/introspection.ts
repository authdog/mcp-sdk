import axios from "axios";
import { APIError, AuthenticationError } from "./exceptions.js";
import { scopesFromClaims } from "./jwt.js";
import { AuthInfo, AuthdogVerifierConfig } from "./types.js";

const DEFAULT_TIMEOUT_MS = 10000;

/**
 * RFC 7662 token introspection for opaque tokens.
 *
 * `active: false`, a wrong issuer or audience, or a missing subject is a
 * rejected token (AuthenticationError). Everything else that goes wrong,
 * including the platform refusing our own client credentials, is an APIError:
 * the token was not judged. Introspection is not retried.
 */
export async function introspectToken(
  config: AuthdogVerifierConfig,
  token: string,
  signal?: AbortSignal,
): Promise<AuthInfo> {
  const settings = config.introspection!;
  const endpoint =
    settings.endpoint ??
    (config.issuer ? `${config.issuer.replace(/\/+$/, "")}/introspect` : undefined);
  if (!endpoint) {
    throw new APIError("Introspection needs an endpoint or an issuer");
  }

  let data: Record<string, unknown>;
  try {
    const response = await axios.post(
      endpoint,
      `token=${encodeURIComponent(token)}&token_type_hint=access_token`,
      {
        timeout: config.timeout || DEFAULT_TIMEOUT_MS,
        signal,
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
          Authorization: `Basic ${Buffer.from(`${settings.clientId}:${settings.clientSecret}`).toString("base64")}`,
        },
      },
    );
    data = response.data;
    if (!data || typeof data !== "object") throw new Error("invalid body");
  } catch {
    throw new APIError("Token introspection failed: the introspection endpoint did not return a usable response");
  }

  if (data.active !== true) {
    throw new AuthenticationError("Invalid or expired token");
  }
  if (config.issuer && data.iss !== undefined && data.iss !== config.issuer) {
    throw new AuthenticationError("Invalid or expired token");
  }
  if (config.audience) {
    const aud = Array.isArray(data.aud) ? data.aud : data.aud === undefined ? [] : [data.aud];
    if (!aud.includes(config.audience)) {
      throw new AuthenticationError("Invalid or expired token");
    }
  }
  const subject = typeof data.sub === "string" ? data.sub : "";
  if (!subject) {
    throw new AuthenticationError("Invalid or expired token");
  }

  const str = (value: unknown): string | null =>
    typeof value === "string" && value ? value : null;
  return {
    token,
    subject,
    username: str(data.username) ?? str(data.preferred_username) ?? subject,
    email: str(data.email),
    scopes: scopesFromClaims(data),
    expiresAt: typeof data.exp === "number" ? new Date(data.exp * 1000) : null,
    user: null,
    claims: data,
  };
}
