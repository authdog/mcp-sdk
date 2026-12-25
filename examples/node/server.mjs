// An MCP server whose tools need a valid Authdog access token.
import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { AuthdogVerifier, buildProtectedResourceMetadata } from "@authdog/mcp-sdk";
import { createMcpTokenVerifier } from "@authdog/mcp-sdk/mcp";

const port = Number(process.env.PORT ?? 8080);
const issuer = process.env.AUTHDOG_OIDC_ISSUER;
const resource = process.env.MCP_RESOURCE ?? `http://localhost:${port}`;
if (!issuer) throw new Error("Set AUTHDOG_OIDC_ISSUER to your environment's issuer URL");

const METADATA_PATH = "/.well-known/oauth-protected-resource";
const SCOPE = "mcp:tools";

const authdog = new AuthdogVerifier({
  baseUrl: "https://api.authdog.com",
  mode: "jwt",
  issuer,
  audience: resource,
});

const app = express();

// Tells MCP clients where to log in.
app.get(METADATA_PATH, (_req, res) => {
  res.json(
    buildProtectedResourceMetadata({
      resource,
      authorizationServers: [issuer],
      scopesSupported: [SCOPE],
    }),
  );
});

const auth = requireBearerAuth({
  verifier: createMcpTokenVerifier(authdog, { resource }),
  requiredScopes: [SCOPE],
  resourceMetadataUrl: resource + METADATA_PATH,
  expectedResource: resource,
});

app.post("/mcp", auth, express.json(), async (req, res) => {
  const server = new McpServer({ name: "authdog-example", version: "1.0.0" });
  server.registerTool("whoami", { description: "Return the caller's subject" }, async (extra) => ({
    content: [{ type: "text", text: String(extra.authInfo?.extra?.subject) }],
  }));
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => {
    void transport.close();
    void server.close();
  });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(port, () => console.log(`MCP server on ${port}`));
