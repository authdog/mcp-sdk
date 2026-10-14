import express from "express";
import { createServer, Server } from "node:http";
import { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { createMcpTokenVerifier } from "../src/mcp";
import { APIError, AuthenticationError, InsufficientScopeError } from "../src/exceptions";
import { AuthdogVerifier } from "../src/verifier";
import type { AuthInfo } from "../src/types";

// Exercises the adapter through the official MCP SDK: requireBearerAuth
// middleware and a real tool call over streamable HTTP.

const METADATA_URL = "https://mcp.example.test/.well-known/oauth-protected-resource";
const inOneHour = () => new Date(Date.now() + 3600_000);

function info(overrides: Partial<AuthInfo> = {}): AuthInfo {
  return {
    token: "fake-token",
    subject: "user-1",
    username: "jdoe",
    email: "jane@example.com",
    scopes: ["tools:call"],
    expiresAt: inOneHour(),
    user: null,
    claims: { client_id: "client-9" },
    ...overrides,
  };
}

describe("createMcpTokenVerifier through requireBearerAuth", () => {
  let server: Server;
  let base: string;
  let verify: (token: string) => Promise<AuthInfo>;

  beforeAll(async () => {
    const app = express();
    const verifier = createMcpTokenVerifier(
      { verifyToken: (token: string) => verify(token) },
      { resource: "https://mcp.example.test" },
    );
    app.get(
      "/protected",
      requireBearerAuth({
        verifier,
        requiredScopes: ["tools:call"],
        resourceMetadataUrl: METADATA_URL,
        expectedResource: "https://mcp.example.test",
      }),
      (req, res) => {
        res.json({ clientId: req.auth?.clientId, scopes: req.auth?.scopes, extra: req.auth?.extra });
      },
    );
    server = createServer(app);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  });

  const call = (token?: string) =>
    fetch(`${base}/protected`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });

  it("lets a verified token through with mapped fields", async () => {
    verify = async () => info();
    const res = await call("t");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      clientId: "client-9",
      scopes: ["tools:call"],
      extra: { subject: "user-1", username: "jdoe", email: "jane@example.com" },
    });
  });

  it("answers 401 with the resource metadata challenge for a rejected token", async () => {
    verify = async () => {
      throw new AuthenticationError("Invalid or expired token");
    };
    const res = await call("t");
    expect(res.status).toBe(401);
    const header = res.headers.get("www-authenticate") ?? "";
    expect(header).toContain('error="invalid_token"');
    expect(header).toContain(`resource_metadata="${METADATA_URL}"`);
  });

  it("answers 401 when no token is sent", async () => {
    expect((await call()).status).toBe(401);
  });

  it("answers 403 for an insufficient scope", async () => {
    verify = async () => info({ scopes: ["other"] });
    const res = await call("t");
    expect(res.status).toBe(403);
    expect(res.headers.get("www-authenticate")).toContain('error="insufficient_scope"');
  });

  it("maps the SDK's own insufficient scope error to 403", async () => {
    verify = async () => {
      throw new InsufficientScopeError(["tools:call"], ["tools:call"]);
    };
    expect((await call("t")).status).toBe(403);
  });

  it("answers 500 (not 401) when verification could not be completed", async () => {
    verify = async () => {
      throw new APIError("upstream down");
    };
    const res = await call("t");
    expect(res.status).toBe(500);
  });

  it("rejects a token whose resource does not match", async () => {
    const mismatched = createMcpTokenVerifier({ verifyToken: async () => info() }, { resource: "https://other.example.test" });
    const app = express();
    app.get(
      "/p",
      requireBearerAuth({ verifier: mismatched, expectedResource: "https://mcp.example.test" }),
      (_req, res) => {
        res.json({});
      },
    );
    const s = createServer(app);
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
    const url = `http://127.0.0.1:${(s.address() as AddressInfo).port}/p`;
    const res = await fetch(url, { headers: { Authorization: "Bearer t" } });
    expect(res.status).toBe(401);
    s.closeAllConnections();
    await new Promise<void>((r) => s.close(() => r()));
  });

  it("answers 401 when the token has no expiry (the MCP SDK requires one)", async () => {
    verify = async () => info({ expiresAt: null });
    expect((await call("t")).status).toBe(401);
  });

  it("works with the real AuthdogVerifier against a userinfo stub", async () => {
    const userinfo = createServer((req, res) => {
      if (req.headers.authorization === "Bearer fake-good") {
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ session: { remainingSeconds: 600 }, user: { id: "user-2", userName: "real", emails: [] } }));
      } else {
        res.statusCode = 401;
        res.end("{}");
      }
    });
    await new Promise<void>((r) => userinfo.listen(0, "127.0.0.1", r));
    const real = new AuthdogVerifier({
      baseUrl: `http://127.0.0.1:${(userinfo.address() as AddressInfo).port}`,
      mode: "userinfo",
    });
    verify = (token) => real.verifyToken(token);
    // This route requires tools:call; userinfo yields no scopes, so a good token is a 403 here.
    expect((await call("fake-good")).status).toBe(403);
    expect((await call("fake-bad")).status).toBe(401);
    userinfo.closeAllConnections();
    await new Promise<void>((r) => userinfo.close(() => r()));
  });
});

describe("an MCP tool call behind the adapter", () => {
  let server: Server;
  let url: URL;

  beforeAll(async () => {
    const verifier = createMcpTokenVerifier({
      verifyToken: async (token: string) => {
        if (token !== "fake-good") throw new AuthenticationError("Invalid or expired token");
        return info({ subject: "user-42" });
      },
    });
    const app = express();
    app.use(express.json());
    app.post("/mcp", requireBearerAuth({ verifier }), async (req, res) => {
      const mcp = new McpServer({ name: "test", version: "0.0.0" });
      mcp.tool("whoami", "Return the authenticated subject", async (extra) => ({
        content: [{ type: "text", text: String(extra.authInfo?.extra?.subject) }],
      }));
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on("close", () => {
        void transport.close();
        void mcp.close();
      });
      await mcp.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });
    server = createServer(app);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`);
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  });

  it("runs an authenticated tool call", async () => {
    const client = new Client({ name: "c", version: "0.0.0" });
    await client.connect(
      new StreamableHTTPClientTransport(url, { requestInit: { headers: { Authorization: "Bearer fake-good" } } }),
    );
    const result = await client.callTool({ name: "whoami", arguments: {} });
    expect(result.content).toEqual([{ type: "text", text: "user-42" }]);
    await client.close();
  });

  it("refuses an unauthenticated client", async () => {
    const client = new Client({ name: "c", version: "0.0.0" });
    await expect(
      client.connect(new StreamableHTTPClientTransport(url)),
    ).rejects.toThrow();
  });

  it("refuses a rejected token", async () => {
    const client = new Client({ name: "c", version: "0.0.0" });
    await expect(
      client.connect(
        new StreamableHTTPClientTransport(url, { requestInit: { headers: { Authorization: "Bearer fake-bad" } } }),
      ),
    ).rejects.toThrow();
  });
});
