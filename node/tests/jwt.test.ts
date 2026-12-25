import { createServer, Server } from "node:http";
import { AddressInfo } from "node:net";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import { AuthdogVerifier } from "../src/verifier";
import { APIError, AuthenticationError } from "../src/exceptions";

describe("local JWT verification", () => {
  let server: Server;
  let base: string;
  let hits: Record<string, number>;
  let discoveryIssuer: string | undefined;
  let privateKey: CryptoKey;
  let issuer: string;

  async function token(claims: Record<string, unknown> = {}) {
    return new SignJWT({ scope: "read", ...claims })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(issuer)
      .setSubject("user-1")
      .setIssuedAt()
      .setExpirationTime("1h")
      .sign(privateKey);
  }

  beforeAll(async () => {
    const pair = await generateKeyPair("RS256", { extractable: true });
    privateKey = pair.privateKey;
    const jwk = { ...(await exportJWK(pair.publicKey)), kid: "k1", alg: "RS256" };
    server = createServer((req, res) => {
      const path = req.url ?? "";
      hits[path] = (hits[path] ?? 0) + 1;
      res.setHeader("Content-Type", "application/json");
      if (path === "/oidc/env1/.well-known/openid-configuration") {
        res.end(JSON.stringify({ issuer: discoveryIssuer ?? issuer, jwks_uri: `${base}/oidc/env1/jwks` }));
      } else if (path === "/oidc/env1/jwks") {
        res.end(JSON.stringify({ keys: [jwk] }));
      } else {
        res.statusCode = 404;
        res.end("{}");
      }
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    issuer = `${base}/oidc/env1`;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  });

  beforeEach(() => {
    hits = {};
    discoveryIssuer = undefined;
  });

  it("discovers the JWKS from the issuer and populates scopes", async () => {
    const verifier = new AuthdogVerifier({ baseUrl: base, issuer });
    const info = await verifier.verifyToken(await token({ scope: "read write" }));
    expect(info.subject).toBe("user-1");
    expect(info.scopes).toEqual(["read", "write"]);
    expect(info.user).toBeNull();
    expect(hits["/oidc/env1/.well-known/openid-configuration"]).toBe(1);
    expect(hits["/oidc/env1/jwks"]).toBe(1);
  });

  it("makes no network call for a second verification (warm cache)", async () => {
    const verifier = new AuthdogVerifier({ baseUrl: base, issuer });
    await verifier.verifyToken(await token());
    const before = { ...hits };
    await verifier.verifyToken(await token());
    expect(hits).toEqual(before);
  });

  it("rejects discovery that reports a different issuer", async () => {
    discoveryIssuer = "https://evil.example.test";
    const verifier = new AuthdogVerifier({ baseUrl: base, issuer });
    await expect(verifier.verifyToken(await token())).rejects.toBeInstanceOf(APIError);
  });

  it("retries discovery after a failure", async () => {
    discoveryIssuer = "https://evil.example.test";
    const verifier = new AuthdogVerifier({ baseUrl: base, issuer });
    const t = await token();
    await expect(verifier.verifyToken(t)).rejects.toBeInstanceOf(APIError);
    discoveryIssuer = undefined;
    await expect(verifier.verifyToken(t)).resolves.toMatchObject({ subject: "user-1" });
  });

  it("requires an issuer in jwt mode", () => {
    expect(() => new AuthdogVerifier({ baseUrl: base, mode: "jwt" })).toThrow(TypeError);
  });

  it("refuses a config that allows only HMAC", () => {
    expect(
      () => new AuthdogVerifier({ baseUrl: base, issuer, algorithms: ["HS256"] }),
    ).toThrow(TypeError);
  });

  it("rejects a tampered token as an authentication error", async () => {
    const verifier = new AuthdogVerifier({ baseUrl: base, issuer });
    const t = await token();
    const [h, p, s] = t.split(".");
    const forged = `${h}.${Buffer.from(JSON.stringify({ iss: issuer, sub: "admin", exp: 9999999999 })).toString("base64url")}.${s}`;
    await expect(verifier.verifyToken(forged)).rejects.toBeInstanceOf(AuthenticationError);
    expect(p).toBeTruthy();
  });

  it("falls back to {issuer}/.well-known/jwks.json only when discovery omits jwks_uri", async () => {
    const jwks = await (await fetch(`${base}/oidc/env1/jwks`)).json();
    const stub = createServer((req, res) => {
      const self = `http://${req.headers.host}`;
      res.setHeader("Content-Type", "application/json");
      if (req.url === "/.well-known/openid-configuration") res.end(JSON.stringify({ issuer: self }));
      else if (req.url === "/.well-known/jwks.json") res.end(JSON.stringify(jwks));
      else res.writeHead(404).end();
    });
    await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
    const saved = issuer;
    try {
      issuer = `http://127.0.0.1:${(stub.address() as AddressInfo).port}`;
      const verifier = new AuthdogVerifier({ baseUrl: base, issuer });
      expect((await verifier.verifyToken(await token())).subject).toBe("user-1");
    } finally {
      issuer = saved;
      stub.closeAllConnections();
      stub.close();
    }
  });

  it("honors an AbortSignal without disturbing other callers", async () => {
    let release = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const jwks = await (await fetch(`${base}/oidc/env1/jwks`)).text();
    let fetches = 0;
    const slow = createServer(async (_req, res) => {
      fetches++;
      await gate;
      res.end(jwks);
    });
    await new Promise<void>((r) => slow.listen(0, "127.0.0.1", r));
    try {
      const jwksUri = `http://127.0.0.1:${(slow.address() as AddressInfo).port}/jwks`;
      const verifier = new AuthdogVerifier({ baseUrl: base, issuer, jwksUri });
      const controller = new AbortController();
      const cancelled = verifier.verifyToken(await token(), controller.signal);
      const patient = verifier.verifyToken(await token());
      controller.abort();
      await expect(cancelled).rejects.toBeInstanceOf(APIError);
      release();
      expect((await patient).subject).toBe("user-1");
      expect(fetches).toBe(1);
      await expect(verifier.verifyToken(await token(), AbortSignal.abort())).rejects.toBeInstanceOf(APIError);
    } finally {
      release();
      slow.closeAllConnections();
      slow.close();
    }
  });
});
