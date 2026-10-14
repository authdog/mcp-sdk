package com.authdog.mcp;

import com.authdog.mcp.exceptions.InsufficientScopeException;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Scope enforcement helpers.
 */
public final class Scopes {

    private Scopes() {
    }

    /**
     * Require every scope in {@code required} to be granted. Comparison is
     * exact and case sensitive; a longer scope never satisfies a shorter
     * one. Duplicates in {@code required} are reported once.
     * @param granted The scopes granted to the token
     * @param required The scopes the resource requires
     * @throws InsufficientScopeException When any scope is missing
     */
    public static void requireScopes(final Collection<String> granted,
                                     final Collection<String> required) {
        Set<String> have = new HashSet<>(granted);
        List<String> wanted = new ArrayList<>(
                new LinkedHashSet<>(required));
        List<String> missing = new ArrayList<>();
        for (String scope : wanted) {
            if (!have.contains(scope)) {
                missing.add(scope);
            }
        }
        if (!missing.isEmpty()) {
            throw new InsufficientScopeException(missing, wanted);
        }
    }

    /**
     * Require every scope in {@code required} to be granted to the token.
     * @param auth The verified authentication info
     * @param required The scopes the resource requires
     * @throws InsufficientScopeException When any scope is missing
     */
    public static void requireScopes(final AuthInfo auth,
                                     final Collection<String> required) {
        requireScopes(auth.getScopes(), required);
    }
}
