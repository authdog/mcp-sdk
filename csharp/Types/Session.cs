using System.Text.Json.Serialization;

namespace Authdog.Mcp.Sdk.Types
{
    /// <summary>
    /// Session information
    /// </summary>
    public class Session
    {
        [JsonPropertyName("remainingSeconds")]
        public int RemainingSeconds { get; set; }
    }
}
