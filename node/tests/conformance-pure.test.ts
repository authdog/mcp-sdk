import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { InsufficientScopeError } from "../src/exceptions";
import { requireScopes } from "../src/scopes";
import { buildChallenge } from "../src/challenge";
import { buildProtectedResourceMetadata } from "../src/metadata";

// Runs the pure-function vectors in ../conformance/pure.

const dir = join(__dirname, "..", "..", "conformance", "pure");
const vectors: any[] = readdirSync(dir)
  .filter((f) => f.endsWith(".json"))
  .flatMap((f) => JSON.parse(readFileSync(join(dir, f), "utf8")).vectors);

describe("pure conformance vectors", () => {
  it("loads vectors", () => expect(vectors.length).toBeGreaterThan(0));

  for (const v of vectors) {
    it(`${v.id}: ${v.description}`, () => {
      const run = () => {
        switch (v.op) {
          case "requireScopes":
            return requireScopes(v.input.granted, v.input.required);
          case "challenge":
            return buildChallenge(v.input);
          case "resourceMetadata":
            return buildProtectedResourceMetadata(v.input);
          default:
            throw new Error(`unknown op ${v.op}`);
        }
      };

      if (v.expect.error === "invalid_argument") {
        expect(run).toThrow(TypeError);
      } else if (v.expect.error === "insufficient_scope") {
        try {
          run();
          throw new Error("expected InsufficientScopeError");
        } catch (e) {
          expect(e).toBeInstanceOf(InsufficientScopeError);
          expect((e as InsufficientScopeError).missingScopes).toEqual(v.expect.missing);
        }
      } else if (v.op === "requireScopes") {
        expect(run).not.toThrow();
      } else if (v.op === "challenge") {
        expect(run()).toEqual({ status: v.expect.status, header: v.expect.header });
      } else {
        const doc = run() as Record<string, unknown>;
        expect(doc).toEqual(v.expect.document);
        expect(Object.keys(doc)).toEqual(Object.keys(v.expect.document)); // key order is part of the contract
      }
    });
  }
});
