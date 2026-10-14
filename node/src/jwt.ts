import axios from "axios";
import { verifyTokenWithPublicKey } from "keylab";
import { JwksStore } from "./jwks.js";
import { APIError, AuthenticationError } from "./exceptions.js";
import { withRetry } from "./retry.js";
import { AuthInfo, AuthdogVerifierConfig } from "./types.js";

const DEFAULT_ALGORITHMS = ["RS256", "ES256", "EdDSA"];
const DEFAULT_SKEW_SECONDS = 60;
const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_JWKS_CACHE_SECONDS = 300;
const DEFAULT_JWKS_COOLDOWN_SECONDS = 30;
const JWT_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

/** True when the token has the three dot-separated segments of a compact JWS. */
export function looksLikeJwt(token: string): boolean {
  return JWT_SHAPE.test(token);
}

function headerKid(token: string): string | undefined {
  try {
    const header = JSON.parse(Buffer.from(token.split(".")[0], "base64url").toString("utf8"));
    return typeof header?.kid === "string" ? header.kid : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Verifies access tokens locally with keylab: signature against the issuer's
 * JWKS, then `iss`, `aud`, `exp`, `nbf`. Anything not positively verified is an
 * error: a rejected token is an AuthenticationError, an unreachable or broken
 * issuer is an APIError.
 */
export class JwtVerifier {
  private store?: JwksStore;
  private discovering?: Promise<JwksStore>;
  private readonly algorithms: string[];

  constructor(private readonly config: AuthdogVerifierConfig) {
    // HMAC and "none" are never acceptable for tokens signed by an issuer.
    this.algorithms = (config.algorithms ?? DEFAULT_ALGORITHMS).filter(
      (alg) => alg !== "none" && !alg.startsWith("HS"),
    );
    if (this.algorithms.length === 0) {
      throw new TypeError("AuthdogVerifierConfig.algorithms has no asymmetric algorithm");
    }
  }

  async verify(token: string): Promise<AuthInfo> {
    const store = await this.getStore();
    const keys = await store.keysFor(headerKid(token));
    let payload: Record<string, unknown>;
    try {
      const result = await verifyTokenWithPublicKey(token, null, {
        adhoc: keys as never,
        requiredIssuer: this.config.issuer,
        requiredAudiences: this.config.audience ? [this.config.audience] : undefined,
        algorithms: this.algorithms,
        clockTolerance: this.config.clockSkewSeconds ?? DEFAULT_SKEW_SECONDS,
        currentDate: this.config.now?.(),
        requiredClaims: ["exp", "sub"],
      });
      payload = result.payload as Record<string, unknown>;
    } catch {
      // Key fetching happened above, so anything thrown here is the token.
      throw new AuthenticationError("Invalid or expired token");
    }
    return this.toAuthInfo(token, payload);
  }

  private getStore(): Promise<JwksStore> {
    if (this.store) return Promise.resolve(this.store);
    if (!this.discovering) {
      this.discovering = this.createStore().then(
        (store) => (this.store = store),
        (error) => {
          this.discovering = undefined; // retry on the next call
          throw error;
        },
      );
    }
    return this.discovering;
  }

  private async createStore(): Promise<JwksStore> {
    const timeoutMs = this.config.timeout || DEFAULT_TIMEOUT_MS;
    let jwksUri = this.config.jwksUri;
    if (!jwksUri) {
      const issuer = this.config.issuer!.replace(/\/+$/, "");
      try {
        const { data } = await withRetry(
          () => axios.get(`${issuer}/.well-known/openid-configuration`, { timeout: timeoutMs }),
          this.config,
        );
        if (!data || typeof data.jwks_uri !== "string") throw new Error("missing jwks_uri");
        if (typeof data.issuer === "string" && data.issuer.replace(/\/+$/, "") !== issuer) {
          throw new Error("issuer mismatch");
        }
        jwksUri = data.jwks_uri;
      } catch {
        throw new APIError("OIDC discovery failed for the configured issuer");
      }
    }
    return new JwksStore({
      jwksUri: jwksUri!,
      timeoutMs,
      cacheSeconds: this.config.jwksCacheSeconds ?? DEFAULT_JWKS_CACHE_SECONDS,
      cooldownSeconds: this.config.jwksCooldownSeconds ?? DEFAULT_JWKS_COOLDOWN_SECONDS,
      maxRetries: this.config.maxRetries,
      retryBaseDelayMs: this.config.retryBaseDelayMs,
      now: () => (this.config.now ? this.config.now().getTime() : Date.now()),
    });
  }

  private toAuthInfo(token: string, claims: Record<string, unknown>): AuthInfo {
    const str = (value: unknown): string | null =>
      typeof value === "string" && value ? value : null;
    return {
      token,
      subject: claims.sub as string,
      username: str(claims.preferred_username) ?? str(claims.username) ?? (claims.sub as string),
      email: str(claims.email),
      scopes: scopesFromClaims(claims),
      expiresAt: new Date((claims.exp as number) * 1000),
      user: null,
      claims,
    };
  }
}

/** Scopes from `scope` (space separated string or array) or `scp`. */
export function scopesFromClaims(claims: Record<string, unknown>): string[] {
  const raw = claims.scope ?? claims.scp;
  if (typeof raw === "string") return raw.split(/\s+/).filter(Boolean);
  if (Array.isArray(raw)) return raw.filter((s): s is string => typeof s === "string" && s !== "");
  return [];
}
