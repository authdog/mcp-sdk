using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using Authdog.Mcp.Sdk.Exceptions;
using Xunit;

namespace Authdog.Mcp.Sdk.Tests
{
    /// <summary>
    /// Runs the pure-function vectors in ../conformance/pure
    /// (Scopes.Require, Challenge.Build, ProtectedResourceMetadata.Build).
    /// </summary>
    public class ConformancePureTests
    {
        public static IEnumerable<object[]> VectorIds() =>
            ConformanceDir.LoadVectors("pure").Select(v => new object[] { v["id"]!.GetValue<string>() });

        [Fact]
        public void LoadsVectors()
        {
            Assert.NotEmpty(ConformanceDir.LoadVectors("pure"));
        }

        [Theory]
        [MemberData(nameof(VectorIds))]
        public void Vector(string id)
        {
            var vector = ConformanceDir.LoadVectors("pure").Single(v => v["id"]!.GetValue<string>() == id);
            var op = vector["op"]!.GetValue<string>();
            var input = vector["input"]!.AsObject();
            var expect = vector["expect"]!.AsObject();
            var error = expect["error"]?.GetValue<string>();

            object? Run()
            {
                switch (op)
                {
                    case "requireScopes":
                        Scopes.Require(
                            Strings(input["granted"]) ?? new List<string>(),
                            Strings(input["required"]) ?? new List<string>());
                        return null;
                    case "challenge":
                        return Challenge.Build(
                            ParseKind(input["kind"]!.GetValue<string>()),
                            Strings(input["scopes"]),
                            input["resourceMetadataUrl"]?.GetValue<string>());
                    case "resourceMetadata":
                        return ProtectedResourceMetadata.Build(
                            input["resource"]?.GetValue<string>() ?? string.Empty,
                            Strings(input["authorizationServers"]),
                            Strings(input["scopesSupported"]),
                            input["resourceName"]?.GetValue<string>());
                    default:
                        throw new InvalidOperationException($"unknown op {op}");
                }
            }

            if (error == "invalid_argument")
            {
                Assert.ThrowsAny<ArgumentException>(() => { Run(); });
            }
            else if (error == "insufficient_scope")
            {
                var ex = Assert.Throws<InsufficientScopeException>(() => { Run(); });
                Assert.Equal(Strings(expect["missing"])!, ex.MissingScopes.ToList());
            }
            else if (op == "requireScopes")
            {
                Run();
            }
            else if (op == "challenge")
            {
                var result = Assert.IsType<ChallengeResult>(Run());
                Assert.Equal(expect["status"]!.GetValue<int>(), result.Status);
                Assert.Equal(expect["header"]!.GetValue<string>(), result.Header);
            }
            else
            {
                var doc = Assert.IsType<JsonObject>(Run());
                var want = expect["document"]!.AsObject();
                // Key order is part of the contract, so compare the serialized form
                // and the key sequence.
                Assert.Equal(want.Select(p => p.Key).ToList(), doc.Select(p => p.Key).ToList());
                Assert.Equal(want.ToJsonString(), doc.ToJsonString());
            }
        }

        private static ChallengeKind ParseKind(string kind) => kind switch
        {
            "missing_token" => ChallengeKind.MissingToken,
            "invalid_token" => ChallengeKind.InvalidToken,
            "insufficient_scope" => ChallengeKind.InsufficientScope,
            _ => (ChallengeKind)(-1),
        };

        private static List<string>? Strings(JsonNode? node) =>
            node is JsonArray array ? array.Select(item => item!.GetValue<string>()).ToList() : null;
    }
}
