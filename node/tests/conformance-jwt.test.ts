import { readdirSync, readFileSync } from "node:fs";
import { createServer, Server } from "node:http";
import { AddressInfo } from "node:net";
import { join } from "node:path";
import { AuthdogVerifier } from "../src/verifier";
import { APIError, AuthenticationError } from "../src/exceptions";

// Runs the jwt tier in ../conformance/jwt against a real local HTTP server.

interface Response {
  status?: number;
  body?: unknown;
  rawBody?: string;
  delayMs?: number;
}
interface Route extends Response {
  sequence?: Response[];
  requireAuthorization?: string;
  requireBody?: string;
  requireMethod?: string;
}
interface Expect {
  outcome: "ok" | "authentication_error" | "api_error";
  authInfo?: {
    subject?: string;
    username?: string;
    email?: string | null;
    scopes?: string[];
    hasExpiresAt?: boolean;
    expiresAtEpoch?: number;
  };
  requestsTo?: Record<string, number>;
}
interface Vector {
  id: string;
  description: string;
  token?: string;
  concurrent?: number;
  config: Record<string, any>;
  upstream: { routes: Record<string, Route> };
  expect?: Expect;
  steps?: { token?: string; advanceSeconds?: number; expect: Expect }[];
  expectAfter?: { requestsTo?: Record<string, number> };
}

const dir = join(__dirname, "..", "..", "conformance", "jwt");
const vectors: Vector[] = readdirSync(dir)
  .filter((f) => f.endsWith(".json"))
  .flatMap((f) => JSON.parse(readFileSync(join(dir, f), "utf8")).vectors);

describe("jwt tier conformance vectors", () => {
  let server: Server;
  let current: Vector;
  let hits: Record<string, number>;

  beforeAll(async () => {
    server = createServer((req, res) => {
      const path = (req.url ?? "").split("?")[0];
      const index = hits[path] ?? 0;
      hits[path] = index + 1;
      const route = current.upstream.routes[path];
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const send = (r: Response) => {
          const reply = () => {
            res.statusCode = r.status ?? 200;
            res.setHeader("Content-Type", "application/json");
            const base = `http://${req.headers.host}`;
            res.end((r.rawBody ?? JSON.stringify(r.body ?? {})).replace(/\{\{base\}\}/g, base));
          };
          if (r.delayMs) setTimeout(reply, r.delayMs);
          else reply();
        };
        if (!route) return send({ status: 404 });
        if (route.requireMethod && req.method !== route.requireMethod) return send({ status: 405 });
        if (route.requireAuthorization && req.headers.authorization !== route.requireAuthorization) {
          return send({ status: 401 });
        }
        if (route.requireBody !== undefined && Buffer.concat(chunks).toString() !== route.requireBody) {
          return send({ status: 400 });
        }
        const response = route.sequence ? route.sequence[Math.min(index, route.sequence.length - 1)] : route;
        send(response);
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise<void>((r) => server.close(() => r()));
  });

  it("loads vectors", () => expect(vectors.length).toBeGreaterThan(0));

  function check(want: Expect, result: any, error: unknown, token: string) {
    if (want.outcome === "ok") {
      expect(error).toBeUndefined();
      const a = want.authInfo ?? {};
      if (a.subject !== undefined) expect(result.subject).toBe(a.subject);
      if (a.username !== undefined) expect(result.username).toBe(a.username);
      if (a.email !== undefined) expect(result.email).toBe(a.email);
      if (a.scopes !== undefined) expect(result.scopes).toEqual(a.scopes);
      if (a.hasExpiresAt !== undefined) expect(result.expiresAt !== null).toBe(a.hasExpiresAt);
      if (a.expiresAtEpoch !== undefined) {
        expect(Math.floor(result.expiresAt.getTime() / 1000)).toBe(a.expiresAtEpoch);
      }
    } else if (want.outcome === "authentication_error") {
      expect(error).toBeInstanceOf(AuthenticationError);
    } else {
      expect(error).toBeInstanceOf(APIError);
    }
    if (error && token.trim()) {
      expect((error as Error).message).not.toContain(token);
    }
  }

  for (const vector of vectors) {
    it(`${vector.id}: ${vector.description}`, async () => {
      current = vector;
      hits = {};
      const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const c = vector.config;
      let clockMs = (c.nowEpoch ?? Math.floor(Date.now() / 1000)) * 1000;
      const sub = (value: any) => (typeof value === "string" ? value.replace(/\{\{base\}\}/g, base) : value);
      const verifier = new AuthdogVerifier({
        baseUrl: base,
        mode: c.mode,
        issuer: sub(c.issuer),
        audience: c.audience,
        jwksUri: sub(c.jwksUri),
        clockSkewSeconds: c.clockSkewSeconds,
        maxRetries: c.maxRetries,
        retryBaseDelayMs: c.retryBaseDelayMs,
        jwksCacheSeconds: c.jwksCacheSeconds,
        jwksCooldownSeconds: c.jwksCooldownSeconds,
        userinfoCacheSeconds: c.userinfoCacheSeconds,
        introspection: c.introspection && { ...c.introspection, endpoint: sub(c.introspection.endpoint) },
        now: () => new Date(clockMs),
      });

      const run = async (token: string, want: Expect) => {
        let result: unknown;
        let error: unknown;
        try {
          result = await verifier.verifyToken(token);
        } catch (e) {
          error = e;
        }
        check(want, result, error, token);
      };

      if (vector.steps) {
        for (const step of vector.steps) {
          clockMs += (step.advanceSeconds ?? 0) * 1000;
          await run(step.token ?? vector.token!, step.expect);
        }
      } else if (vector.concurrent) {
        await Promise.all(
          Array.from({ length: vector.concurrent }, () => run(vector.token!, vector.expect!)),
        );
      } else {
        await run(vector.token!, vector.expect!);
      }

      const wantHits = vector.expectAfter?.requestsTo ?? vector.expect?.requestsTo ?? {};
      for (const [path, count] of Object.entries(wantHits)) {
        expect(hits[path] ?? 0, `requests to ${path}`).toBe(count);
      }
    });
  }
});
