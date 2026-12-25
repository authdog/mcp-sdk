#!/usr/bin/env node
/**
 * Refuse a real tool call.
 *
 *   node --env-file=.env examples/refuse-a-call.mjs
 *
 * Starts a small MCP server on this machine, gets a token as your agent, and
 * calls two tools. Your Authdog environment decides both calls. Nothing here is
 * simulated except the tickets.
 *
 * .env needs the three lines from "Copy as .env" on the agent, plus an
 * environment API secret:
 *
 *   AUTHDOG_TOKEN_ENDPOINT=...
 *   AUTHDOG_CLIENT_ID=...
 *   AUTHDOG_CLIENT_SECRET=...
 *   AUTHDOG_ENV_API_SECRET=adenv_...
 */
import { createServer } from "node:http"
import {
  AuthdogMcpToolError,
  authenticateRequest,
  createAuthdogTelemetry,
  withAuthdogToolGuard,
} from "@authdog/mcp-guard"

const SERVER_ID = "quickstart"
/** Names this server in the token. Nothing is ever requested from it. */
const RESOURCE = "https://quickstart.example.com/mcp"

const fail = (message) => {
  console.error(`\n${message}`)
  process.exit(1)
}

const setting = (name) => {
  const value = process.env[name]?.trim()
  if (!value) fail(`${name} is not set. Add it to .env.`)
  return value
}

const tokenEndpoint = setting("AUTHDOG_TOKEN_ENDPOINT")
const clientId = setting("AUTHDOG_CLIENT_ID")
const clientSecret = setting("AUTHDOG_CLIENT_SECRET")
const apiSecret = setting("AUTHDOG_ENV_API_SECRET")

/** The issuer that signs this environment's tokens. */
async function discoverIssuer() {
  const base = tokenEndpoint.replace(/\/token\/?$/, "")
  const response = await fetch(`${base}/.well-known/openid-configuration`)
  if (!response.ok) {
    fail(`Could not read ${base} (${response.status}). Check the endpoint.`)
  }
  return (await response.json()).issuer
}

async function getToken() {
  const response = await fetch(tokenEndpoint, {
    method: "POST",
    headers: {
      Authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      scope: "mcp:invoke",
      resource: RESOURCE,
    }),
  })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) {
    fail(
      `No token for this agent (${response.status} ${body.error ?? ""}). Check the client ID and secret.`,
    )
  }
  return body.access_token
}

const env = {
  AUTHDOG_OIDC_ISSUER: await discoverIssuer(),
  AUTHDOG_OIDC_AUDIENCE: RESOURCE,
  MCP_PROTECTED_RESOURCE: RESOURCE,
  MCP_REQUIRED_SCOPES: "mcp:invoke",
  MCP_JWT_ONLY: "true",
  MCP_TELEMETRY: "true",
  AUTHDOG_API_BASE_URL:
    process.env.AUTHDOG_API_BASE_URL ?? "https://api.authdog.com",
  AUTHDOG_ENV_API_SECRET: apiSecret,
  AUTHDOG_DEV_MODE: process.env.AUTHDOG_DEV_MODE,
  // Unset, the server follows Agents, Enforcement in the console.
  MCP_AUTHZ_MODE: process.env.MCP_AUTHZ_MODE,
}

// The server. Two tools, each behind the guard.
const telemetry = createAuthdogTelemetry(env)
const tickets = new Map([["T-1", "Printer on fire"]])
let lastDecision

const guard = (name, run) =>
  withAuthdogToolGuard(SERVER_ID, name, env, run, {
    telemetry,
    onDecision: (decision) => {
      lastDecision = decision
    },
  })

const tools = {
  read_ticket: guard("read_ticket", async ({ id }) => tickets.get(id)),
  delete_ticket: guard("delete_ticket", async ({ id }) => {
    tickets.delete(id)
    return `Deleted ${id}`
  }),
}

const server = createServer(async (req, res) => {
  const reply = (status, body) => {
    res.writeHead(status, { "Content-Type": "application/json" })
    res.end(JSON.stringify(body))
  }
  try {
    const auth = await authenticateRequest(
      new Request(RESOURCE, {
        headers: { Authorization: req.headers.authorization ?? "" },
      }),
      env,
    )
    if (!auth.ok) return reply(auth.status, { error: auth.message })

    let raw = ""
    for await (const chunk of req) raw += chunk
    const { id, params } = JSON.parse(raw)
    if (!Object.hasOwn(tools, params.name)) {
      return reply(404, { jsonrpc: "2.0", id, error: { code: -32601 } })
    }
    try {
      const text = await tools[params.name](params.arguments, auth.claims)
      reply(200, {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text }] },
      })
    } catch (error) {
      if (!(error instanceof AuthdogMcpToolError)) throw error
      reply(error.status, {
        jsonrpc: "2.0",
        id,
        error: { code: -32003, message: error.message },
      })
    }
  } catch (error) {
    reply(500, { error: String(error) })
  }
})
await new Promise((ready) => server.listen(0, "127.0.0.1", ready))
const url = `http://127.0.0.1:${server.address().port}/mcp`

// The agent. It only has a token, and the server decides what that is worth.
const token = await getToken()

async function call(name) {
  lastDecision = undefined
  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: name,
      method: "tools/call",
      params: { name, arguments: { id: "T-1" } },
    }),
  })
  const body = await response.json()
  if (!lastDecision) fail(`The server rejected the token: ${body.error}`)

  const { wouldRefuse, reasonCode, mode, ok } = lastDecision
  const outcome = !ok ? "REFUSED" : wouldRefuse ? "RAN ANYWAY" : "ALLOWED"
  console.log(`${name.padEnd(14)} ${outcome.padEnd(11)} ${reasonCode ?? ""}`)
  return { wouldRefuse, reasonCode, mode, ok }
}

console.log(`\nCalling two tools as ${clientId}\n`)
await call("read_ticket")
const last = await call("delete_ticket")
await telemetry.flush()
server.close()

console.log(
  `\nMode: ${last.mode}. Ticket T-1 ${tickets.has("T-1") ? "is still there" : "is gone"}.`,
)
if (last.reasonCode === "decision_unavailable") {
  fail(
    "Authdog gave no decision. Check AUTHDOG_ENV_API_SECRET, and that this machine can reach the API.",
  )
}
if (last.ok && last.wouldRefuse) {
  console.log(
    "Both calls ran because this environment only monitors.\nOpen Agents, Enforcement in the console, start enforcing, and run this again.",
  )
}
if (last.ok && !last.wouldRefuse) {
  console.log(
    `This agent may delete tickets. Allow only ${SERVER_ID}/read_ticket on it, and run this again.`,
  )
}
