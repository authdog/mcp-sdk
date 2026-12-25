import axios, { AxiosInstance, AxiosResponse } from "axios";
import { AuthdogError, AuthenticationError, APIError } from "./exceptions.js";
import { AuthInfo, AuthdogVerifierConfig, UserInfoResponse } from "./types.js";
import { JwtVerifier, looksLikeJwt } from "./jwt.js";
import { introspectToken } from "./introspection.js";
import { withRetry } from "./retry.js";
import { USER_AGENT } from "./version.js";
import { createHash } from "node:crypto";

/** Upstream text may echo the request; never let it carry the bearer token. */
function redactToken(message: string, token: string): string {
  return message.split(token).join("[redacted]");
}

export class AuthdogVerifier {
  private client: AxiosInstance;
  private config: AuthdogVerifierConfig;
  private jwt?: JwtVerifier;
  private userinfoCache = new Map<string, { info: AuthInfo; validUntil: number }>();

  constructor(config: AuthdogVerifierConfig) {
    if (!config.baseUrl || !config.baseUrl.trim()) {
      throw new TypeError("AuthdogVerifierConfig.baseUrl is required");
    }

    const mode = config.mode ?? "auto";
    if (mode === "jwt" && !config.issuer) {
      throw new TypeError('AuthdogVerifierConfig.issuer is required when mode is "jwt"');
    }

    this.config = config;
    if (config.issuer && mode !== "userinfo") {
      this.jwt = new JwtVerifier(config);
    }
    this.client = axios.create({
      baseURL: config.baseUrl.replace(/\/+$/, ""),
      timeout: config.timeout || 10000,
      headers: {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
      },
    });
  }

  /**
   * Verify an MCP bearer token: locally against the issuer's JWKS, by
   * introspection, or against the Authdog userinfo endpoint, depending on the
   * configuration.
   * @param accessToken The bearer access token presented by the MCP client
   * @param signal Optional AbortSignal; an aborted verification is an APIError
   * @returns Promise<AuthInfo> Authentication information for the token
   * @throws {AuthenticationError} When the token is rejected
   * @throws {APIError} When verification could not be completed
   */
  async verifyToken(
    accessToken: string,
    signal?: AbortSignal,
  ): Promise<AuthInfo> {
    if (!accessToken || !accessToken.trim()) {
      throw new AuthenticationError("Access token must not be empty");
    }

    const mode = this.config.mode ?? "auto";
    if (this.jwt) {
      // A JWT-shaped token that fails local verification is rejected; it is
      // never retried against userinfo.
      if (mode === "jwt" || looksLikeJwt(accessToken)) {
        return this.jwt.verify(accessToken, signal);
      }
    }

    if (this.config.introspection && mode !== "userinfo") {
      return introspectToken(this.config, accessToken, signal);
    }

    return this.verifyViaUserinfoCached(accessToken, signal);
  }

  private nowMs(): number {
    return this.config.now ? this.config.now().getTime() : Date.now();
  }

  /** Optional, bounded cache of successful userinfo results (never failures). */
  private async verifyViaUserinfoCached(
    accessToken: string,
    signal?: AbortSignal,
  ): Promise<AuthInfo> {
    const ttlMs = (this.config.userinfoCacheSeconds ?? 0) * 1000;
    if (ttlMs <= 0) {
      return this.verifyViaUserinfo(accessToken, signal);
    }

    const key = createHash("sha256").update(accessToken).digest("hex");
    const cached = this.userinfoCache.get(key);
    if (cached && this.nowMs() < cached.validUntil) {
      return { ...cached.info };
    }
    this.userinfoCache.delete(key);

    const info = await this.verifyViaUserinfo(accessToken, signal);
    const tokenEnd = info.expiresAt ? info.expiresAt.getTime() : Number.POSITIVE_INFINITY;
    const validUntil = Math.min(this.nowMs() + ttlMs, tokenEnd);
    if (validUntil > this.nowMs()) {
      if (this.userinfoCache.size >= 1000) {
        this.userinfoCache.delete(this.userinfoCache.keys().next().value as string);
      }
      this.userinfoCache.set(key, { info, validUntil });
    }
    return { ...info };
  }

  private async verifyViaUserinfo(
    accessToken: string,
    signal?: AbortSignal,
  ): Promise<AuthInfo> {
    try {
      const response: AxiosResponse<UserInfoResponse> = await withRetry(
        () =>
          this.client.get("/v1/userinfo", {
            headers: {
              Authorization: `Bearer ${accessToken}`,
            },
            signal,
          }),
        this.config,
      );

      return this.toAuthInfo(accessToken, response.data);
    } catch (error) {
      if (error instanceof AuthdogError) {
        throw error;
      }

      if (axios.isAxiosError(error)) {
        if (error.response?.status === 401) {
          throw new AuthenticationError(
            "Unauthorized - invalid or expired token",
          );
        }

        if (error.code === "ECONNABORTED" || error.code === "ETIMEDOUT") {
          throw new APIError(`Request timed out: ${error.message}`);
        }

        if (error.response) {
          throw new APIError(
            redactToken(
              `HTTP error ${error.response.status}: ${this.stringifyResponseData(error.response.data) || error.message}`,
              accessToken,
            ),
          );
        }

        throw new APIError(redactToken(`Request failed: ${error.message}`, accessToken));
      }

      throw new APIError(
        redactToken(
          `Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
          accessToken,
        ),
      );
    }
  }

  /**
   * Render an error response body for inclusion in an APIError message,
   * without collapsing objects into the useless "[object Object]" string
   * that template-literal coercion would otherwise produce.
   */
  private stringifyResponseData(data: unknown): string {
    if (data === undefined || data === null) {
      return "";
    }

    if (typeof data === "string") {
      return data;
    }

    try {
      return JSON.stringify(data);
    } catch {
      return String(data);
    }
  }

  /**
   * Map a userinfo response onto the shared AuthInfo contract.
   */
  private toAuthInfo(accessToken: string, data: UserInfoResponse): AuthInfo {
    if (!data || !data.user || typeof data.user.id !== "string" || !data.user.id) {
      throw new APIError(
        "Invalid response: missing user id in userinfo payload",
      );
    }

    const email = data.user.emails?.find((e) => e?.value)?.value ?? null;

    const remainingSeconds = data.session?.remainingSeconds;
    const expiresAt =
      typeof remainingSeconds === "number" && remainingSeconds > 0
        ? new Date(this.nowMs() + remainingSeconds * 1000)
        : null;

    return {
      token: accessToken,
      subject: data.user.id,
      username: data.user.userName,
      email,
      scopes: [],
      expiresAt,
      user: data.user,
    };
  }
}
