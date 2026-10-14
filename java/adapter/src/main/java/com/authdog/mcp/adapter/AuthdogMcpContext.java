package com.authdog.mcp.adapter;

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpTransportContextExtractor;
import jakarta.servlet.http.HttpServletRequest;

import java.util.Collections;

/**
 * Carries the identity set by {@link AuthdogMcpFilter} into the official
 * SDK's {@link McpTransportContext}, so tool handlers can read it. Kept apart
 * from the filter so the filter needs only the servlet API.
 */
public final class AuthdogMcpContext {
    /**
     * Key of the {@link McpAuthInfo} in the transport context.
     */
    public static final String KEY = AuthdogMcpFilter.ATTRIBUTE;

    private AuthdogMcpContext() {
    }

    /**
     * An extractor for the transport provider's {@code contextExtractor}.
     * @return Extractor that copies the filter's identity into the context
     */
    public static McpTransportContextExtractor<HttpServletRequest>
            extractor() {
        return request -> {
            McpAuthInfo info = AuthdogMcpFilter.authInfo(request);
            return info == null ? McpTransportContext.EMPTY
                    : McpTransportContext.create(
                            Collections.singletonMap(KEY, info));
        };
    }

    /**
     * Read the identity from a handler's transport context.
     * @param context The context passed to the handler
     * @return The identity, or {@code null} when none was attached
     */
    public static McpAuthInfo authInfo(final McpTransportContext context) {
        Object value = context.get(KEY);
        return value instanceof McpAuthInfo ? (McpAuthInfo) value : null;
    }
}
