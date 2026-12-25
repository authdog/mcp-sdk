import {
  type AuthdogMcpAuthResult,
  type AuthdogMcpEnv,
  authenticateRequest,
} from "./auth.js"

export type AuthdogMcpAuthProviderOptions = {
  env: AuthdogMcpEnv
}

/**
 * Class form of {@link authenticateRequest}, for servers that keep one
 * configured verifier and pass it the `Authorization` header.
 */
export class AuthdogMcpAuthProvider {
  constructor(private readonly options: AuthdogMcpAuthProviderOptions) {}

  get env(): AuthdogMcpEnv {
    return this.options.env
  }

  async validateAccessToken(
    authorizationHeader: string | null | undefined,
  ): Promise<AuthdogMcpAuthResult> {
    const request = new Request("https://mcp.local/validate", {
      headers: authorizationHeader
        ? { authorization: authorizationHeader }
        : {},
    })
    return authenticateRequest(request, this.options.env)
  }
}
