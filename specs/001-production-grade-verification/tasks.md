---
description: "Task list for production-grade verification (001)"
---

# Tasks: Production-grade verification

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [research.md](./research.md)

**Organization**: ten waves. Check a box only when the work is merged and its
tests are green in CI. Tasks marked `[OWNER]` need access the agent does not
have (accounts, registries, live environments); they are never marked done on
assumption (constitution VII).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency)
- **[USn]**: user story from the spec
- Languages in a task are in rollout order; each language is its own checkbox
  in the parity matrix, not a reason to block the others.

---

## Wave 0: Foundation and honesty

**Exit**: constitution check passes with no violated principle.

- [x] T001 Install Spec Kit with the official CLI (`specify init --here
      --integration claude --script sh`): `.specify/`, `.claude/skills/speckit-*`
- [x] T002 Ratify the repository constitution (v1.0.0) in
      `.specify/memory/constitution.md`
- [x] T003 Create `specs/README.md` and this program folder
      (`001-production-grade-verification`)
- [x] T004 [P] Add the Spec Kit workflow and the README-is-a-contract rule to
      `CONTRIBUTING.md`
- [x] T005 [P] Point the root `README.md` at `specs/` and update SDK badges
- [ ] T008 State publication status in each language README install section
      (source install today; no claim of registry availability)

**Checkpoint**: three workflows green (SC-003).

---

## Wave 1: Shared contract and conformance vectors (US4)

**Exit**: SC-002 for the current feature set.

- [x] T010 [US4] Write `contracts/auth-info.md`: fields, nullability, the
      authentication / insufficient-scope / API-or-transport error taxonomy
- [ ] T011 [US4] Write `contracts/configuration.md`: option names and defaults
      per language idiom (issuer, resource, mode, algorithms, skew, timeout)
- [x] T012 [US4] Define the vector schema and add `conformance/` with a schema
      validator
- [x] T013 [P] [US4] Author vectors for current userinfo behavior: valid,
      HTTP 401, 5xx, malformed body, missing user, empty token, whitespace
      token, trailing-slash base URL
- [x] T014 [P] [US4] Vector loader and runner in `node/tests`
- [x] T016 [P] [US4] Vector loader and runner in `go`
- [x] T017 [P] [US4] Vector loader and runner in `rust/tests`
- [ ] T023 [US4] `.github/workflows/conformance.yml` validates vector files
      (written). Still open: fail if any core SDK skips the vectors, publish
      the parity matrix

**Checkpoint**: the matrix in `research.md` is now generated, not written by
hand.

---

## Wave 2: Local JWT verification (US1)

**Exit**: SC-001, SC-004 (populated scopes), SC-005 for the JWT path.

**Status**: implemented and verified locally in Node.js, Go, and Rust (all
vectors green, mutation-checked). See the parity matrix in `conformance/README.md`.

- [x] T030 [US1] Record JOSE/JWT library choices per language in plan.md
      Complexity Tracking before adding any dependency.
- [x] T031 [US1] Add vectors first (23 in `conformance/jwt/`; the rotated-key
      case needs a mutable JWKS and moves to Wave 5 with the cache work): valid, wrong signature, wrong `iss`, wrong
      `aud` (string and array), expired, not-yet-valid, within and outside
      skew, `alg: none`, HMAC, unknown `kid`, rotated key, scope as string and
      as array, opaque token
- [x] T032 [US1] Node.js: discovery, JWKS fetch, verification, mode switch,
      scopes, `expiresAt`; port behavior from
      `platform-next/packages/mcp-sdk/src/auth.ts`
- [ ] T034a Superseded: Node.js now verifies with `jose` 5.9.6 directly, so
      the `keylab` 0.1.43 release ([OWNER]; adds `algorithms`,
      `clockTolerance`, `currentDate`, `requiredClaims`) is no longer needed.
      Verified empirically: keylab 0.1.42 rejects tokens expired within the
      configured skew, has no clock injection (the pinned-clock conformance
      vectors cannot pass), and does not enforce `exp`/`sub` presence. Remove
      this task once CI is green on the `jose` switch.
- [x] T034 [P] [US1] Go
- [x] T035 [P] [US1] Rust
- [ ] T041 [US1] Zero-network test with a warm key cache in every language
      (SC-001)
- [ ] T042 [US1] Update the quick-start READMEs and the website samples in the
      same change window (constitution V)
- [ ] T043 Confirm research.md open question 1 (default mode `auto`) and
      document the migration for existing 0.1.0 users in the changelog

---

## Wave 3: Scopes, audience and challenges (US2, US3)

**Exit**: SC-004 complete; US2 and the 401 half of US3 pass.

**Status**: implemented and verified locally in Node.js, Go, and Rust (all
vectors green, mutation-checked). See the parity matrix in `conformance/README.md`.

- [ ] T050 [US2] Scope guard raising an insufficient-scope error naming the
      missing scopes, in every language
- [ ] T051 [US2] Configurable resource (audience) check surfaced in the
      options and covered by vectors
- [ ] T052 [US3] Challenge helper: 401 invalid token and 403 insufficient
      scope with `resource_metadata`, `error`, `scope`
- [ ] T053 Vectors for 401 versus 403 and exact header content
- [ ] T054 Finalize the error taxonomy in `contracts/auth-info.md`; verify
      names and hierarchy are consistent across the three languages

---

## Wave 4: Resource metadata and introspection fallback (US3)

**Exit**: US3 complete.

**Status**: implemented and verified locally in Node.js, Go, and Rust (all
vectors green, mutation-checked). See the parity matrix in `conformance/README.md`.

- [ ] T060 [US3] RFC 9728 protected-resource metadata builder; omit
      `authorization_servers` when no issuer is configured (vector for the
      empty case)
- [ ] T061 [US3] Opt-in RFC 7662 introspection using the platform validation
      credential; off by default; never bypasses verification
- [ ] T062 Vectors: active, inactive, wrong client, introspection unreachable
      (fails closed)
- [ ] T063 Document the JWT versus introspection decision in the READMEs

---

## Wave 5: Resilience and performance (US5)

**Exit**: SC-005 across both paths; US5 complete.

**Status**: implemented and verified locally in Node.js, Go, and Rust (all
vectors green, mutation-checked). See the parity matrix in `conformance/README.md`.

- [ ] T070 [US5] JWKS and discovery caches with TTL; collapse concurrent
      fetches; one rate-limited refresh on unknown `kid`
- [ ] T071 [US5] Bounded, jittered retry for idempotent transient failures
      (timeout, 502, 503, 504); never retries a 401
- [ ] T072 [US5] Stampede test: 100 concurrent verifications on a cold cache
      issue one fetch
- [ ] T073 [US5] Unreachable-issuer tests: warm cache continues, cold cache
      fails with an API error
- [ ] T074 [US5] Optional userinfo response cache bounded by token expiry
- [ ] T075 Scan test for SC-007: no emitted message contains the fake bearer
      token, in every language

---

## Wave 6: Official MCP SDK adapters (US6)

**Exit**: FR-018 for every language that has an official interface.

- [x] T080 [US6] Pin the official MCP SDK version per language and record it
- [x] T081 [US6] Node.js: `TokenVerifier` adapter for `requireBearerAuth`
- [x] T083 [P] [US6] Go: HTTP middleware that attaches `AuthInfo` to the context
- [x] T084 [P] [US6] Rust adapter or middleware
- [ ] T090 [US6] Test each adapter with one authenticated and one
      unauthenticated tool call against the real interface
- [x] T091 Update the READMEs and the website wiring samples together

---

## Wave 7: Platform protections (US7)

**Exit**: US7 for the languages in scope; explicit parity gaps for the rest.

- [ ] T100 Decide how this repo's Node package and
      `platform-next/packages/mcp-sdk` relate (research.md open question 2);
      record the decision in plan.md and `platform-next` spec 024
- [ ] T101 [US7] Trust-store check with `off`, `monitor`, `enforce`; fails
      closed in `enforce`
- [ ] T102 [US7] Per-tool authorization (AuthZEN) and a tool guard
- [ ] T103 [US7] Telemetry events with a best-effort, non-blocking flush
- [ ] T104 [US7] Stub the platform endpoints; assert `enforce` denies and
      `monitor` allows and reports
- [ ] T105 Roll Node, then Go and Rust; list the rest as parity gaps

---

## Wave 8: Release and supply chain

**Exit**: SC-006 for Node.js, Go and Rust.

- [ ] T110 Per-language `CHANGELOG` and a semantic-versioning policy
- [ ] T111 [OWNER] Confirm the registry list (research.md open question 3)
- [ ] T112 [OWNER] Create registry accounts and tokens; store them as
      repository secrets
- [ ] T113 [OWNER] Claim namespaces (npm scope `@authdog`, crates.io names)
- [ ] T114 Release workflow per registry with provenance or signing where
      supported, and an SBOM
- [ ] T115 [OWNER] Approve and run the first publish
- [ ] T116 Switch install commands in the READMEs and the website samples from
      path installs to registry installs
- [ ] T117 Clean-project install test from the registry for Node.js, Go and
      Rust

---

## Wave 9: Docs, examples and future-language promotion

**Exit**: SC-008; promotion criteria published.

- [ ] T120 One runnable example MCP server per core language in `examples/`,
      executed in CI
- [ ] T121 Add a check here that the website samples still match the READMEs
      (mirror of the website's `mcpSdkSnippets.test.ts`)
- [ ] T122 Publish the promotion criteria for future languages: passes the
      Wave 1 vectors, has CI, a named maintainer
- [ ] T124 Refresh each language README for the final API and update
      `research.md`'s parity table to the generated version

---

## Dependencies

- Wave 1 blocks Waves 2 to 5 (vectors first).
- Wave 2 blocks Waves 3 and 4 (verified claims).
- Wave 5 can overlap Wave 4 once Wave 2 has landed.
- Wave 6 needs Waves 2 and 3.
- Wave 7 needs the decision in T100 and Waves 2 and 3.
- Wave 8 needs Waves 2 and 3 at minimum, and owner action.
- Wave 9 can start as soon as examples have an API to call (after Wave 2).
