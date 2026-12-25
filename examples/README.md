# Examples

One MCP server per language with a single tool, `whoami`, that returns the
caller's subject. Each one

- serves `/.well-known/oauth-protected-resource`, so clients can find the login;
- answers 401 for a missing, invalid or expired token, or one issued for another
  resource;
- answers 403 when the token lacks the `mcp:tools` scope.

## Run

| Variable | Meaning |
| --- | --- |
| `AUTHDOG_OIDC_ISSUER` | Your environment's issuer URL (required) |
| `MCP_RESOURCE` | This server's public URL, and the audience tokens must carry (default `http://localhost:$PORT`) |
| `PORT` | Default 8080 |

```bash
# Node.js
(cd node && npm install && npm run build)
cd examples/node && npm install && npm start

# Go
cd examples/go && go run .

# Rust
cd examples/rust && cargo run
```

## Test

`smoke.mjs` starts a server against a stub issuer and drives it with the official
MCP client. It needs the Node example's dependencies.

```bash
node examples/smoke.mjs node examples/node/server.mjs
```
