# Authdog MCP SDK Constitution

## Core Principles

### I. One contract, nine idiomatic SDKs

Every core SDK (Python, Node.js, Go, Rust, Java, C#, Kotlin, Swift, Dart)
exposes the same contract: an `AuthdogVerifier` that turns a bearer access
token into an `AuthInfo` (`token`, `subject`, `username`, `email`, `scopes`,
`expiresAt`, `user`), and an error taxonomy that separates "the token was
rejected" (HTTP 401) from "verification could not be completed" (transport or
upstream failure). Naming and ergonomics follow each language's conventions;
behavior does not differ. A behavior change lands in every core SDK, or the
gap is recorded as an explicit row in the parity matrix of the active spec.
Node.js is the reference implementation; it is not a reason for the others to
lag.

### II. Fail closed, never leak a token

A token that cannot be positively verified is rejected. A transport failure, a
malformed response, or an unreachable upstream MUST NOT produce an
authenticated `AuthInfo`. Bearer tokens MUST NOT appear in log output, error
messages, exception text, or test snapshots. Tests use obviously fake tokens
and fixtures; no real credential, issuer secret, or client secret is committed.

### III. Compose with the language's official MCP SDK

Authentication plugs into the hook that language's official MCP SDK already
defines (for example the TypeScript SDK's `requireBearerAuth` and
`TokenVerifier`, or a Python `TokenVerifier`). This repository does not fork or
replace an MCP server stack. Where an adapter ships, it implements the official
interface; where it does not, the README shows the wiring.

### IV. Moon is the single entry point, and every core SDK has CI

Each core language is a moon project with `deps`, `build`, `test` and `lint`
tasks, runnable through `just` (`just check`) and in CI. Toolchains are pinned
in `.prototools`. A core SDK without a `.github/workflows/<lang>-test.yml` is a
defect, not a backlog item. CI MUST NOT be marked green by skipping a language.

### V. The README is a contract

The Authdog website (`platform-next`, `apps/marketing/components/mcp`) copies
README code verbatim into its MCP SDK page, and a test there diffs it against
these files. The quick-start / usage block and the "Wiring into an MCP server"
section of each language README are therefore load-bearing: changing their
headings or code requires updating the website samples in the same change
window. READMEs state only what ships: no claim of registry publication, a
feature, or a language's support that the code and CI do not back.

### VI. Spec Kit layout and wave naming

Feature specifications live in `specs/NNN-<purpose>/` using the official Spec
Kit files (`spec.md`, `plan.md`, `tasks.md`, `research.md` as needed). A
multi-wave program folder MUST be named for what its waves accomplish; a
sequence label (`next-waves`, `follow-ups`, `more`) is not a purpose. The
feature branch MUST use the same name as the folder. Do not add feature plans
as flat files at the repository root.

### VII. Releases are explicit, versioned, and owned

SDKs follow semantic versioning per language. Pre-1.0 minor versions may break
the API but MUST be recorded in a changelog. A release requires a named owner
with access to the target registry; publishing is never implied by merging.
Until a registry publication is confirmed, install instructions MUST say how
to install from source.

## Additional Constraints

- The Authdog endpoints these SDKs consume are defined by the platform
  (`platform-next`): `GET /v1/userinfo`, OIDC discovery under
  `/oidc/<environmentId>/`, and the environment JWKS. The SDKs adapt to the
  platform contract; they do not redefine it. Cross-repo contract changes are
  specified in `platform-next/specs/024-mcp-auth-platform`.
- Runtime dependencies stay minimal and are justified in the plan that adds
  them (the Node SDK currently depends only on `axios`).
- Plans MUST include a Constitution Check and MUST NOT invent scope absent from
  the source spec or research.
- Anything that needs credentials, accounts, or live environments the agent
  does not own (registry publication, staging verification) is recorded as an
  owner action in the task list, not silently skipped or assumed done.

## Governance

This constitution is versioned. Amendments require an explicit change to this
file plus a last-amended date. Implementation plans MUST pass a Constitution
Check before Phase 0 research and again after Phase 1 design.

**Version**: 1.0.0 | **Ratified**: 2026-10-14 | **Last Amended**: 2026-10-14
