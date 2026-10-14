rootProject.name = "authdog-mcp-ktor"

// The core verifier is consumed as a composite build, so the adapter always tests
// against the checkout. Core keeps its own plugin versions (Kotlin 1.9.10) and has
// no Ktor / MCP SDK dependency.
includeBuild("..")
