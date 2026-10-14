package com.authdog.mcp.ktor

import com.authdog.mcp.ApiException
import com.authdog.mcp.AuthInfo
import com.authdog.mcp.AuthdogVerifier
import com.authdog.mcp.AuthenticationException
import com.authdog.mcp.ChallengeKind
import com.authdog.mcp.InsufficientScopeException
import com.authdog.mcp.buildChallenge
import com.authdog.mcp.requireScopes
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.auth.AuthenticationConfig
import io.ktor.server.auth.AuthenticationContext
import io.ktor.server.auth.AuthenticationFailedCause
import io.ktor.server.auth.AuthenticationProvider
import io.ktor.server.request.path
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.util.AttributeKey
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.time.Instant

/** The verified caller, available to MCP handlers via [authdogPrincipal] or `call.principal<AuthdogPrincipal>()`. */
data class AuthdogPrincipal(
    val token: String,
    val subject: String,
    val clientId: String,
    val scopes: List<String>,
    val expiresAt: Instant?,
    val username: String,
    val email: String?,
    /** The RFC 8707 resource identifier of this MCP server, when configured. */
    val resource: String?,
    val authInfo: AuthInfo
) {
    // The bearer token must never end up in logs or error messages.
    override fun toString(): String = "AuthdogPrincipal(subject=$subject, clientId=$clientId, scopes=$scopes)"
}

class AuthdogMcpAuthConfig {
    /** Scopes every request must carry; a verified token lacking one gets 403 `insufficient_scope`. */
    var requiredScopes: List<String> = emptyList()

    /** RFC 9728 protected-resource-metadata URL, advertised as `resource_metadata` in challenges. */
    var resourceMetadataUrl: String? = null

    /** RFC 8707 resource identifier of this server, reported on [AuthdogPrincipal.resource]. */
    var resource: String? = null

    /** Plugin only: request paths (prefixes) that require authentication. Default: everything. */
    var protectedPaths: List<String> = listOf("/")
}

/** Request attribute holding the verified principal (set by both the plugin and the provider). */
val AuthdogPrincipalKey: AttributeKey<AuthdogPrincipal> = AttributeKey("authdog.mcp.principal")

/** The principal authenticated for this call, or null when the call was not authenticated. */
val ApplicationCall.authdogPrincipal: AuthdogPrincipal? get() = attributes.getOrNull(AuthdogPrincipalKey)

/** Result of authenticating one request. */
internal sealed class Outcome {
    data class Ok(val principal: AuthdogPrincipal) : Outcome()
    data class Reject(val status: Int, val wwwAuthenticate: String?) : Outcome()
}

internal suspend fun authenticateCall(
    call: ApplicationCall,
    verifier: AuthdogVerifier,
    config: AuthdogMcpAuthConfig
): Outcome {
    val url = config.resourceMetadataUrl
    val header = call.request.headers[HttpHeaders.Authorization]
    val token = header
        ?.takeIf { it.length > 7 && it.startsWith("Bearer ", ignoreCase = true) }
        ?.substring(7)
        ?.trim()
        ?.takeIf { it.isNotEmpty() }
    if (token == null) {
        val c = buildChallenge(ChallengeKind.MISSING_TOKEN, resourceMetadataUrl = url)
        return Outcome.Reject(c.status, c.header)
    }
    return try {
        val info = verifier.verifyToken(token)
        if (config.requiredScopes.isNotEmpty()) requireScopes(info, config.requiredScopes)
        Outcome.Ok(info.toPrincipal(config.resource))
    } catch (e: InsufficientScopeException) {
        val c = buildChallenge(ChallengeKind.INSUFFICIENT_SCOPE, e.requiredScopes, url)
        Outcome.Reject(c.status, c.header)
    } catch (e: AuthenticationException) {
        val c = buildChallenge(ChallengeKind.INVALID_TOKEN, resourceMetadataUrl = url)
        Outcome.Reject(c.status, c.header)
    } catch (e: ApiException) {
        // Verification could not be completed: a server error, never a 401 and never "authenticated".
        Outcome.Reject(503, null)
    }
}

private fun AuthInfo.toPrincipal(resource: String?): AuthdogPrincipal {
    fun claim(name: String) = (claims?.get(name) as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.takeIf { it.isNotEmpty() }
    return AuthdogPrincipal(
        token = token,
        subject = subject,
        clientId = claim("client_id") ?: claim("azp") ?: subject,
        scopes = scopes,
        expiresAt = expiresAt,
        username = username,
        email = email,
        resource = resource,
        authInfo = this
    )
}

private suspend fun ApplicationCall.reject(r: Outcome.Reject) {
    r.wwwAuthenticate?.let { response.header(HttpHeaders.WWWAuthenticate, it) }
    respond(HttpStatusCode.fromValue(r.status))
}

/**
 * Application-level guard. Use with `Application.mcpStreamableHttp { }` and
 * `mcpStatelessStreamableHttp { }`, which register their own route and so cannot be
 * wrapped in `authenticate { }`:
 *
 * ```
 * install(AuthdogMcpAuth) { verifier = ...; requiredScopes = listOf("mcp:tools"); protectedPaths = listOf("/mcp") }
 * ```
 */
class AuthdogMcpAuthPluginConfig {
    lateinit var verifier: AuthdogVerifier
    val options = AuthdogMcpAuthConfig()
    var requiredScopes by options::requiredScopes
    var resourceMetadataUrl by options::resourceMetadataUrl
    var resource by options::resource
    var protectedPaths by options::protectedPaths
}

val AuthdogMcpAuth = createApplicationPlugin("AuthdogMcpAuth", ::AuthdogMcpAuthPluginConfig) {
    val verifier = pluginConfig.verifier
    val options = pluginConfig.options
    onCall { call ->
        val path = call.request.path()
        if (options.protectedPaths.none { path.startsWith(it) }) return@onCall
        when (val r = authenticateCall(call, verifier, options)) {
            is Outcome.Ok -> call.attributes.put(AuthdogPrincipalKey, r.principal)
            is Outcome.Reject -> call.reject(r)
        }
    }
}

/**
 * Ktor Authentication provider for routes wrapped in `authenticate("name") { }`
 * (for example the SDK's `Route.mcp { }`). Failures answer with the contract's
 * status and `WWW-Authenticate` header instead of Ktor's default challenge.
 */
class AuthdogBearerProvider internal constructor(
    name: String?,
    private val verifier: AuthdogVerifier,
    private val options: AuthdogMcpAuthConfig
) : AuthenticationProvider(object : Config(name) {}) {
    override suspend fun onAuthenticate(context: AuthenticationContext) {
        val call = context.call
        when (val r = authenticateCall(call, verifier, options)) {
            is Outcome.Ok -> {
                call.attributes.put(AuthdogPrincipalKey, r.principal)
                context.principal(r.principal)
            }
            is Outcome.Reject -> {
                val cause = if (r.status >= 500) AuthenticationFailedCause.Error("verification unavailable")
                else AuthenticationFailedCause.InvalidCredentials
                context.challenge("AuthdogMcpChallenge", cause) { challenge, c ->
                    c.reject(r)
                    challenge.complete()
                }
            }
        }
    }
}

/** Registers the Authdog bearer provider: `install(Authentication) { authdogBearer("authdog", verifier) { ... } }`. */
fun AuthenticationConfig.authdogBearer(
    name: String? = null,
    verifier: AuthdogVerifier,
    configure: AuthdogMcpAuthConfig.() -> Unit = {}
) {
    register(AuthdogBearerProvider(name, verifier, AuthdogMcpAuthConfig().apply(configure)))
}
