using System.Text.Json.Serialization;

namespace Authdog.Mcp.Sdk.Types
{
    /// <summary>
    /// Metadata in the response
    /// </summary>
    public class Meta
    {
        [JsonPropertyName("code")]
        public int Code { get; set; }

        [JsonPropertyName("message")]
        public string Message { get; set; } = string.Empty;
    }
}
