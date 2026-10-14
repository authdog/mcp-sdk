package com.authdog.mcp;

import com.authdog.mcp.exceptions.InsufficientScopeException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the pure-function vectors in ../conformance/pure.
 */
class ConformancePureTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static List<String> strings(final JsonNode node) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        return MAPPER.convertValue(node,
                new TypeReference<List<String>>() { });
    }

    private static String text(final JsonNode node) {
        return node == null || node.isNull() || node.isMissingNode()
                ? null : node.asText();
    }

    @TestFactory
    Stream<DynamicTest> vectors() throws Exception {
        File dir = new File("../conformance/pure");
        File[] files = dir.listFiles((d, n) -> n.endsWith(".json"));
        assertTrue(files != null && files.length > 0, "no vectors found");
        List<JsonNode> all = new ArrayList<>();
        for (File f : files) {
            MAPPER.readTree(f).get("vectors").forEach(all::add);
        }
        return all.stream().map(v -> DynamicTest.dynamicTest(
                v.get("id").asText(), () -> run(v)));
    }

    private void run(final JsonNode v) throws Exception {
        JsonNode in = v.get("input");
        JsonNode want = v.get("expect");
        String op = v.get("op").asText();
        String error = text(want.get("error"));

        if ("invalid_argument".equals(error)) {
            assertThrows(IllegalArgumentException.class, () -> exec(op, in));
        } else if ("insufficient_scope".equals(error)) {
            InsufficientScopeException e = assertThrows(
                    InsufficientScopeException.class, () -> exec(op, in));
            assertEquals(strings(want.get("missing")),
                    e.getMissingScopes());
        } else if ("requireScopes".equals(op)) {
            exec(op, in);
        } else if ("challenge".equals(op)) {
            Challenge c = (Challenge) exec(op, in);
            assertEquals(want.get("status").asInt(), c.getStatus());
            assertEquals(want.get("header").asText(), c.getHeader());
        } else {
            ProtectedResourceMetadata doc =
                    (ProtectedResourceMetadata) exec(op, in);
            JsonNode expected = want.get("document");
            // Serialized form: equal content and the same key order.
            JsonNode actual = MAPPER.readTree(MAPPER.writeValueAsString(doc));
            assertEquals(expected, actual);
            assertEquals(names(expected), names(actual), "key order");
            Map<String, Object> map = doc.toMap();
            assertEquals(names(expected), new ArrayList<>(map.keySet()));
        }
    }

    private static List<String> names(final JsonNode node) {
        List<String> out = new ArrayList<>();
        node.fieldNames().forEachRemaining(out::add);
        return out;
    }

    private Object exec(final String op, final JsonNode in) {
        switch (op) {
            case "requireScopes":
                Scopes.requireScopes(strings(in.get("granted")),
                        strings(in.get("required")));
                return null;
            case "challenge":
                return Challenge.build(in.get("kind").asText(),
                        strings(in.get("scopes")),
                        text(in.get("resourceMetadataUrl")));
            case "resourceMetadata":
                return ProtectedResourceMetadata.build(
                        in.get("resource").asText(),
                        strings(in.get("authorizationServers")),
                        strings(in.get("scopesSupported")),
                        text(in.get("resourceName")));
            default:
                throw new IllegalStateException("unknown op " + op);
        }
    }
}
