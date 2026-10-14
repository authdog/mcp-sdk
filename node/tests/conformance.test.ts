import { readdirSync, readFileSync } from "node:fs";
import { createServer, IncomingMessage, Server, ServerResponse } from "node:http";
import { AddressInfo } from "node:net";
import { join } from "node:path";
import { AuthdogVerifier } from "../src/verifier";
import { APIError, AuthenticationError } from "../src/exceptions";

// Runs the shared vectors in ../conformance against a real local HTTP server.

interface Vector {
  id: string;
  description: string;
  token: string;
  config?: { baseUrlSuffix?: string; timeoutMs?: number };
  upstream: {
    status?: number;
    body?: unknown;
    rawBody?: string;
    delayMs?: number;
    drop?: boolean;
  };
  expect: {
    outcome: "ok" | "authentication_error" | "api_error";
    requests?: number;
    request?: { method?: string; path?: string; authorization?: string };
    authInfo?: {
      subject?: string;
      username?: string;
      email?: string | null;
      scopes?: string[];
      hasExpiresAt?: boolean;
      expiresInSecondsApprox?: number;
    };
    messageMustNotContainToken?: boolean;
  };
}

const vectorsDir = join(__dirname, "..", "..", "conformance", "vectors");
const vectors: Vector[] = readdirSync(vectorsDir)
  .filter((f) => f.endsWith(".json"))
  .flatMap((f) => JSON.parse(readFileSync(join(vectorsDir, f), "utf8")).vectors);

interface Seen {
  method?: string;
  url?: string;
  authorization?: string;
}

describe("conformance vectors", () => {
  let server: Server;
  let seen: Seen[];
  let current: Vector;

  beforeAll(async () => {
    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      seen.push({
        method: req.method,
        url: req.url,
        authorization: req.headers.authorization,
      });
      const up = current.upstream;
      if (up.drop) {
        req.socket.destroy();
        return;
      }
      const send = () => {
        res.statusCode = up.status ?? 200;
        res.setHeader("Content-Type", "application/json");
        res.end(up.rawBody ?? JSON.stringify(up.body ?? {}));
      };
      if (up.delayMs) setTimeout(send, up.delayMs);
      else send();
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  });

  it("loads vectors", () => {
    expect(vectors.length).toBeGreaterThan(0);
  });

  for (const vector of vectors) {
    it(`${vector.id}: ${vector.description}`, async () => {
      current = vector;
      seen = [];
      const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const verifier = new AuthdogVerifier({
        baseUrl: base + (vector.config?.baseUrlSuffix ?? ""),
        timeout: vector.config?.timeoutMs,
      });

      let result: Awaited<ReturnType<AuthdogVerifier["verifyToken"]>> | undefined;
      let error: unknown;
      try {
        result = await verifier.verifyToken(vector.token);
      } catch (e) {
        error = e;
      }

      const { expect: want } = vector;
      if (want.outcome === "ok") {
        expect(error).toBeUndefined();
        const a = want.authInfo ?? {};
        expect(result!.token).toBe(vector.token);
        if (a.subject !== undefined) expect(result!.subject).toBe(a.subject);
        if (a.username !== undefined) expect(result!.username).toBe(a.username);
        if (a.email !== undefined) expect(result!.email).toBe(a.email);
        if (a.scopes !== undefined) expect(result!.scopes).toEqual(a.scopes);
        if (a.hasExpiresAt !== undefined) {
          expect(result!.expiresAt !== null).toBe(a.hasExpiresAt);
        }
        if (a.expiresInSecondsApprox !== undefined) {
          const delta = (result!.expiresAt!.getTime() - Date.now()) / 1000;
          expect(Math.abs(delta - a.expiresInSecondsApprox)).toBeLessThan(5);
        }
      } else if (want.outcome === "authentication_error") {
        expect(error).toBeInstanceOf(AuthenticationError);
      } else {
        expect(error).toBeInstanceOf(APIError);
      }

      if (want.requests !== undefined) expect(seen.length).toBe(want.requests);
      if (want.request && seen.length > 0) {
        const got = seen[0];
        if (want.request.method) expect(got.method).toBe(want.request.method);
        if (want.request.path) expect(got.url).toBe(want.request.path);
        if (want.request.authorization) {
          expect(got.authorization).toBe(want.request.authorization);
        }
      }
      if (error && want.messageMustNotContainToken !== false && vector.token.trim()) {
        expect((error as Error).message).not.toContain(vector.token);
      }
    });
  }
});
