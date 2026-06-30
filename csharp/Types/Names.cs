using System.Text.Json.Serialization;

namespace Authdog.Mcp.Sdk.Types
{
    /// <summary>
    /// User name information
    /// </summary>
    public class Names
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("formatted")]
        public string? Formatted { get; set; }

        [JsonPropertyName("familyName")]
        public string FamilyName { get; set; } = string.Empty;

        [JsonPropertyName("givenName")]
        public string GivenName { get; set; } = string.Empty;

        [JsonPropertyName("middleName")]
        public string? MiddleName { get; set; }

        [JsonPropertyName("honorificPrefix")]
        public string? HonorificPrefix { get; set; }

        [JsonPropertyName("honorificSuffix")]
        public string? HonorificSuffix { get; set; }
    }
}
