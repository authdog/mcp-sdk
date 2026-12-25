/**
 * Canonical tool-manifest hashing for MCP rug-pull detection.
 *
 * A server self-reports the hash of its advertised tools; Authdog pins it on
 * the trust-store entry (via `pinMcpToolManifest`). When the advertised tools
 * later change without a re-pin, the drift is a detection signal.
 * The hash must be stable across servers, so tools are normalized to
 * `{name, description, inputSchema}`, sorted by name, and JSON-serialized with
 * sorted object keys before SHA-256.
 */
export interface McpToolLike {
  name: string
  description?: string | null
  inputSchema?: unknown
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize)
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = canonicalize((value as Record<string, unknown>)[key])
    }
    return out
  }
  return value
}

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("")
}

/** Deterministic SHA-256 over the normalized tool list. */
export async function computeToolManifestHash(
  tools: McpToolLike[],
): Promise<string> {
  const normalized = tools
    .map((tool) => ({
      name: tool.name,
      description: tool.description ?? "",
      inputSchema: canonicalize(tool.inputSchema ?? null),
    }))
    .sort((a, b) => a.name.localeCompare(b.name))

  const bytes = new TextEncoder().encode(JSON.stringify(normalized))
  const digest = await crypto.subtle.digest("SHA-256", bytes)
  return toHex(digest)
}
