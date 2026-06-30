import axios, { AxiosInstance, AxiosResponse } from 'axios';
import { AuthenticationError, APIError } from './exceptions';
import { AuthInfo, AuthdogVerifierConfig, UserInfoResponse } from './types';

export class AuthdogVerifier {
  private client: AxiosInstance;
  private config: AuthdogVerifierConfig;

  constructor(config: AuthdogVerifierConfig) {
    this.config = config;
    this.client = axios.create({
      baseURL: config.baseUrl,
      timeout: config.timeout || 10000,
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'authdog-mcp-node-sdk/0.1.0',
      },
    });
  }

  /**
   * Verify an MCP bearer token against the Authdog userinfo endpoint.
   * @param accessToken The bearer access token presented by the MCP client
   * @returns Promise<AuthInfo> Authentication information for the token
   * @throws {AuthenticationError} When the token is invalid or expired (HTTP 401)
   * @throws {APIError} When the request otherwise fails
   */
  async verifyToken(accessToken: string): Promise<AuthInfo> {
    try {
      const response: AxiosResponse<UserInfoResponse> = await this.client.get('/v1/userinfo', {
        headers: {
          'Authorization': `Bearer ${accessToken}`,
        },
      });

      return this.toAuthInfo(accessToken, response.data);
    } catch (error) {
      if (axios.isAxiosError(error)) {
        if (error.response?.status === 401) {
          throw new AuthenticationError('Unauthorized - invalid or expired token');
        }

        throw new APIError(`HTTP error ${error.response?.status}: ${error.response?.data || error.message}`);
      }

      throw new APIError(`Request failed: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Map a userinfo response onto the shared AuthInfo contract.
   */
  private toAuthInfo(accessToken: string, data: UserInfoResponse): AuthInfo {
    const email = data.user.emails?.[0]?.value ?? null;

    const remainingSeconds = data.session?.remainingSeconds;
    const expiresAt =
      typeof remainingSeconds === 'number'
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
