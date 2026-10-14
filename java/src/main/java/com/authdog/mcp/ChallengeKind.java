package com.authdog.mcp;

/**
 * Kind of {@code WWW-Authenticate} challenge.
 */
public enum ChallengeKind {
    /**
     * No credentials were presented (401).
     */
    MISSING_TOKEN("missing_token"),

    /**
     * The token was rejected (401).
     */
    INVALID_TOKEN("invalid_token"),

    /**
     * The token lacks required scopes (403).
     */
    INSUFFICIENT_SCOPE("insufficient_scope");

    /**
     * Wire name.
     */
    private final String wire;

    ChallengeKind(final String wireParam) {
        this.wire = wireParam;
    }

    /**
     * Get the wire name, such as {@code invalid_token}.
     * @return The wire name
     */
    public String wireName() {
        return wire;
    }

    /**
     * Parse a wire name.
     * @param name The wire name
     * @return The kind
     * @throws IllegalArgumentException When the name is unknown
     */
    public static ChallengeKind fromWire(final String name) {
        for (ChallengeKind kind : values()) {
            if (kind.wire.equals(name)) {
                return kind;
            }
        }
        throw new IllegalArgumentException(
                "Unknown challenge kind: " + name);
    }
}
