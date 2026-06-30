using System.Text.Json.Serialization;

namespace Authdog.Mcp.Sdk.Types
{
    /// <summary>
    /// Response from the /v1/userinfo endpoint
    /// </summary>
    public class UserInfoResponse
    {
        [JsonPropertyName("meta")]
        public Meta Meta { get; set; } = new();

        [JsonPropertyName("session")]
        public Session Session { get; set; } = new();

        [JsonPropertyName("user")]
        public User User { get; set; } = new();
    }
}
