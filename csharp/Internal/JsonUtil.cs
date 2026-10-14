using System;
using System.Collections.Generic;
using System.Text;
using System.Text.Json;

namespace Authdog.Mcp.Sdk.Internal
{
    internal static class JsonUtil
    {
        public static string? GetString(JsonElement element, string name)
        {
            if (element.ValueKind != JsonValueKind.Object)
                return null;
            JsonElement value;
            if (!element.TryGetProperty(name, out value) || value.ValueKind != JsonValueKind.String)
                return null;
            return value.GetString();
        }

        /// <summary>A non-empty string claim, else null.</summary>
        public static string? NonEmpty(IReadOnlyDictionary<string, JsonElement> claims, string name)
        {
            JsonElement value;
            if (!claims.TryGetValue(name, out value) || value.ValueKind != JsonValueKind.String)
                return null;
            var text = value.GetString();
            return string.IsNullOrEmpty(text) ? null : text;
        }

        public static bool AudienceContains(IReadOnlyDictionary<string, JsonElement> claims, string audience)
        {
            JsonElement aud;
            if (!claims.TryGetValue("aud", out aud))
                return false;
            if (aud.ValueKind == JsonValueKind.String)
                return string.Equals(aud.GetString(), audience, StringComparison.Ordinal);
            if (aud.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in aud.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String
                        && string.Equals(item.GetString(), audience, StringComparison.Ordinal))
                        return true;
                }
            }

            return false;
        }

        /// <summary>Scopes from <c>scope</c> (space separated string or array) or <c>scp</c>.</summary>
        public static IReadOnlyList<string> ScopesFromClaims(IReadOnlyDictionary<string, JsonElement> claims)
        {
            JsonElement raw;
            if (!claims.TryGetValue("scope", out raw) || raw.ValueKind == JsonValueKind.Null)
            {
                if (!claims.TryGetValue("scp", out raw))
                    return Array.Empty<string>();
            }

            if (raw.ValueKind == JsonValueKind.String)
            {
                var text = raw.GetString() ?? string.Empty;
                return text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            }

            if (raw.ValueKind == JsonValueKind.Array)
            {
                var list = new List<string>();
                foreach (var item in raw.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                        continue;
                    var s = item.GetString();
                    if (!string.IsNullOrEmpty(s))
                        list.Add(s);
                }

                return list;
            }

            return Array.Empty<string>();
        }

        /// <summary>Clones every top-level property so the result outlives the document.</summary>
        public static Dictionary<string, JsonElement> CloneClaims(JsonElement root)
        {
            var claims = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
                claims[property.Name] = property.Value.Clone();
            return claims;
        }

        public static bool IsBase64Url(string value)
        {
            foreach (var c in value)
            {
                var ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                if (!ok)
                    return false;
            }

            return true;
        }

        /// <summary>True for three dot-separated base64url segments (compact JWS shape).</summary>
        public static bool LooksLikeJwt(string token)
        {
            var parts = token.Split('.');
            return parts.Length == 3
                && parts[0].Length > 0 && IsBase64Url(parts[0])
                && parts[1].Length > 0 && IsBase64Url(parts[1])
                && IsBase64Url(parts[2]);
        }

        /// <summary>Strict base64url decoding (no padding, URL-safe alphabet only); null when invalid.</summary>
        public static byte[]? DecodeBase64Url(string value)
        {
            if (!IsBase64Url(value))
                return null;
            var s = value.Replace('-', '+').Replace('_', '/');
            switch (s.Length % 4)
            {
                case 0:
                    break;
                case 2:
                    s += "==";
                    break;
                case 3:
                    s += "=";
                    break;
                default:
                    return null;
            }

            try
            {
                return Convert.FromBase64String(s);
            }
            catch (FormatException)
            {
                return null;
            }
        }
    }
}
