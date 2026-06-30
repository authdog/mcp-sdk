import axios, { AxiosInstance, AxiosResponse } from "axios";
import { AuthdogError, AuthenticationError, APIError } from "./exceptions";
import { AuthInfo, AuthdogVerifierConfig, UserInfoResponse } from "./types";

export class AuthdogVerifier {
  private client: AxiosInstance;
  private config: AuthdogVerifierConfig;

  constructor(config: AuthdogVerifierConfig) {
    if (!config.baseUrl || !config.baseUrl.trim()) {
      throw new TypeError("AuthdogVerifierConfig.baseUrl is required");
    }

    this.config = config;
    this.client = axios.create({
      baseURL: config.baseUrl.replace(/\/+$/, ""),
      timeout: config.timeout || 10000,
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "authdog-mcp-node-sdk/0.1.0",
      },
    });
  }

  /**
   * Verify an MCP bearer token against the Authdog userinfo endpoint.
   * @param accessToken The bearer access token presented by the MCP client
   * @param signal Optional AbortSignal to cancel the underlying HTTP request
   * @returns Promise<AuthInfo> Authentication information for the token
   * @throws {AuthenticationError} When the token is invalid or expired (HTTP 401)
   * @throws {APIError} When the request otherwise fails
   */
  async verifyToken(
    accessToken: string,
    signal?: AbortSignal,
  ): Promise<AuthInfo> {
    if (!accessToken || !accessToken.trim()) {
      throw new AuthenticationError("Access token must not be empty");
    }

    try {
      const response: AxiosResponse<UserInfoResponse> = await this.client.get(
        "/v1/userinfo",
        {
          headers: {
            Authorization: `Bearer ${accessToken}`,
          },
          signal,
        },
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
            `HTTP error ${error.response.status}: ${this.stringifyResponseData(error.response.data) || error.message}`,
          );
        }

        throw new APIError(`Request failed: ${error.message}`);
      }

      throw new APIError(
        `Request failed: ${error instanceof Error ? error.message : "Unknown error"}`,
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
    if (!data || !data.user) {
      throw new APIError("Invalid response: missing user in userinfo payload");
    }

    const email = data.user.emails?.[0]?.value ?? null;

    const remainingSeconds = data.session?.remainingSeconds;
    const expiresAt =
      typeof remainingSeconds === "number" && remainingSeconds > 0
        ? new Date(Date.now() + remainingSeconds * 1000)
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
