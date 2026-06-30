using System.Text.Json.Serialization;

namespace Authdog.Mcp.Sdk.Types
{
    /// <summary>
    /// User email
    /// </summary>
    public class Email
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("value")]
        public string Value { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string? Type { get; set; }
    }
}
