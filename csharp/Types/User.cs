using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Authdog.Mcp.Sdk.Types
{
    /// <summary>
    /// User information
    /// </summary>
    public class User
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("externalId")]
        public string ExternalId { get; set; } = string.Empty;

        [JsonPropertyName("userName")]
        public string UserName { get; set; } = string.Empty;

        [JsonPropertyName("displayName")]
        public string DisplayName { get; set; } = string.Empty;

        [JsonPropertyName("nickName")]
        public string? NickName { get; set; }

        [JsonPropertyName("profileUrl")]
        public string? ProfileUrl { get; set; }

        [JsonPropertyName("title")]
        public string? Title { get; set; }

        [JsonPropertyName("userType")]
        public string? UserType { get; set; }

        [JsonPropertyName("preferredLanguage")]
        public string? PreferredLanguage { get; set; }

        [JsonPropertyName("locale")]
        public string Locale { get; set; } = string.Empty;

        [JsonPropertyName("timezone")]
        public string? Timezone { get; set; }

        [JsonPropertyName("active")]
        public bool Active { get; set; }

        [JsonPropertyName("names")]
        public Names Names { get; set; } = new();

        [JsonPropertyName("photos")]
        public List<Photo> Photos { get; set; } = new();

        [JsonPropertyName("phoneNumbers")]
        public List<object> PhoneNumbers { get; set; } = new();

        [JsonPropertyName("addresses")]
        public List<object> Addresses { get; set; } = new();

        [JsonPropertyName("emails")]
        public List<Email> Emails { get; set; } = new();

        [JsonPropertyName("verifications")]
        public List<Verification> Verifications { get; set; } = new();

        [JsonPropertyName("provider")]
        public string Provider { get; set; } = string.Empty;

        [JsonPropertyName("createdAt")]
        public string CreatedAt { get; set; } = string.Empty;

        [JsonPropertyName("updatedAt")]
        public string UpdatedAt { get; set; } = string.Empty;

        [JsonPropertyName("environmentId")]
        public string EnvironmentId { get; set; } = string.Empty;
    }
}
