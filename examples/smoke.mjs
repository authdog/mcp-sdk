// End-to-end check of one example server, with a stub issuer and the official
// MCP client: node examples/smoke.mjs <command> [args...]
// Needs the Node example's dependencies (npm install in examples/node).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { createSign, generateKeyPairSync } from "node:crypto";
import { pathToFileURL } from "node:url";

const require = createRequire(new URL("./node/", import.meta.url));
const load = (id) => import(pathToFileURL(require.resolve(id)).href);
const { Client } = await load("@modelcontextprotocol/sdk/client/index.js");
const { StreamableHTTPClientTransport } = await load("@modelcontextprotocol/sdk/client/streamableHttp.js");

const listen = (server) =>
  new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));

// Stub Authdog issuer: discovery and JWKS.
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256", use: "sig" };
let issuer;
const issuerServer = createServer((req, res) => {
  res.setHeader("Content-Type", "application/json");
  if (req.url === "/oidc/env1/.well-known/openid-configuration") {
    res.end(JSON.stringify({ issuer, jwks_uri: `${issuer}/jwks` }));
  } else if (req.url === "/oidc/env1/jwks") {
    res.end(JSON.stringify({ keys: [jwk] }));
  } else {
    res.writeHead(404).end("{}");
  }
});
issuer = `http://127.0.0.1:${await listen(issuerServer)}/oidc/env1`;

const probe = createServer();
const port = await listen(probe);
await new Promise((r) => probe.close(r));
const resource = `http://127.0.0.1:${port}`;

function token(claims = {}) {
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const body = `${enc({ alg: "RS256", kid: "k1", typ: "at+jwt" })}.${enc({
    iss: issuer, aud: resource, sub: "user-42", iat: now, exp: now + 600, scope: "mcp:tools", ...claims,
  })}`;
  return `${body}.${createSign("RSA-SHA256").update(body).sign(privateKey, "base64url")}`;
}

const [command, ...args] = process.argv.slice(2);
const child = spawn(command, args, {
  stdio: "inherit",
  env: { ...process.env, PORT: String(port), MCP_RESOURCE: resource, AUTHDOG_OIDC_ISSUER: issuer },
});
let exited = false;
child.on("exit", () => (exited = true));

const metadataUrl = `${resource}/.well-known/oauth-protected-resource`;
const post = (bearer) =>
  fetch(`${resource}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });

try {
  let metadata;
  for (let i = 0; !metadata; i++) {
    assert.ok(!exited && i < 100, "the server did not start");
    metadata = await fetch(metadataUrl).then((r) => r.json(), () => undefined);
    if (!metadata) await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(metadata.resource, resource);
  assert.deepEqual(metadata.authorization_servers, [issuer]);

  const refused = {
    "no token": [undefined, 401],
    "expired token": [token({ exp: 1 }), 401],
    "token for another resource": [token({ aud: "https://other.example.test" }), 401],
    "missing scope": [token({ scope: "other" }), 403],
  };
  for (const [name, [bearer, status]] of Object.entries(refused)) {
    const res = await post(bearer);
    assert.equal(res.status, status, name);
    assert.ok(res.headers.get("www-authenticate")?.includes(metadataUrl), `${name}: challenge names the metadata`);
    if (bearer) assert.ok(!(await res.text()).includes(bearer), `${name}: token not echoed`);
  }

  const client = new Client({ name: "smoke", version: "1.0.0" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${resource}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${token()}` } },
    }),
  );
  assert.deepEqual((await client.listTools()).tools.map((t) => t.name), ["whoami"]);
  const result = await client.callTool({ name: "whoami", arguments: {} });
  assert.equal(result.content[0].text, "user-42");
  await client.close();
  console.log("smoke test passed");
} finally {
  child.kill();
  issuerServer.closeAllConnections();
  issuerServer.close();
}
