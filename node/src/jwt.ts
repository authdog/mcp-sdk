import axios from "axios";
import { createLocalJWKSet, jwtVerify } from "jose";
import { JwksStore } from "./jwks.js";
import { APIError, AuthenticationError } from "./exceptions.js";
import { withRetry } from "./retry.js";
import { abortable } from "./abort.js";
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

function parseHeader(token: string): { alg?: unknown; kid?: unknown } {
  try {
    return JSON.parse(Buffer.from(token.split(".")[0], "base64url").toString("utf8")) ?? {};
  } catch {
    return {};
  }
}

/**
 * Verifies access tokens locally with jose: signature against the issuer's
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

  async verify(token: string, signal?: AbortSignal): Promise<AuthInfo> {
    // Reject what can be rejected without the network: opaque tokens,
    // unreadable headers and disallowed algorithms (none, HMAC, ...).
    const { alg, kid } = parseHeader(token);
    if (!looksLikeJwt(token) || typeof alg !== "string" || !this.algorithms.includes(alg)) {
      throw new AuthenticationError("Invalid or expired token");
    }
    const keys = await abortable(
      this.getStore().then((store) => store.keysFor(typeof kid === "string" ? kid : undefined)),
      signal,
    );
    let payload: Record<string, unknown>;
    try {
      const result = await jwtVerify(token, createLocalJWKSet({ keys: keys as never[] }), {
        algorithms: this.algorithms,
        clockTolerance: this.config.clockSkewSeconds ?? DEFAULT_SKEW_SECONDS,
        currentDate: this.config.now?.(),
        requiredClaims: ["exp", "sub"],
        issuer: this.config.issuer,
        audience: this.config.audience || undefined,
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
        // The document must name this issuer (OIDC Discovery 4.3).
        if (typeof data?.issuer !== "string" || data.issuer.replace(/\/+$/, "") !== issuer) {
          throw new Error("issuer mismatch");
        }
        jwksUri =
          typeof data.jwks_uri === "string" && data.jwks_uri
            ? data.jwks_uri
            : `${issuer}/.well-known/jwks.json`;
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
