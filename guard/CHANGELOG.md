# Changelog

## Unreleased

- With `MCP_AUTHZ_MODE` unset, the guard follows the mode set in the Authdog
  console. Setting the variable still pins the mode on the server.
- Decisions report `modeSource` and `wouldRefuse`, and calls that only ran
  because of `monitor` are recorded with their reason.
- Cached decisions are kept apart per environment.
- `examples/refuse-a-call.mjs` shows a call being refused.

## 0.1.0

First version: token verification, trust store check, per-tool authorization,
tool-call telemetry and tool manifest hashing.
