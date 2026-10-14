package com.authdog.mcp

import kotlinx.serialization.Serializable

/**
 * User information response from the /v1/userinfo endpoint
 */
@Serializable
data class UserInfoResponse(
    val meta: Meta = Meta(),
    val session: Session = Session(),
    val user: User
)

/**
 * Metadata in the response
 */
@Serializable
data class Meta(
    val code: Int = 0,
    val message: String = ""
)

/**
 * Session information
 */
@Serializable
data class Session(
    val remainingSeconds: Int = 0
)

/**
 * User information
 */
@Serializable
data class User(
    val id: String,
    val externalId: String = "",
    val userName: String = "",
    val displayName: String = "",
    val nickName: String? = null,
    val profileUrl: String? = null,
    val title: String? = null,
    val userType: String? = null,
    val preferredLanguage: String? = null,
    val locale: String = "",
    val timezone: String? = null,
    val active: Boolean = false,
    val names: Names = Names(),
    val photos: List<Photo> = emptyList(),
    val phoneNumbers: List<kotlinx.serialization.json.JsonObject> = emptyList(),
    val addresses: List<kotlinx.serialization.json.JsonObject> = emptyList(),
    val emails: List<Email> = emptyList(),
    val verifications: List<Verification> = emptyList(),
    val provider: String = "",
    val createdAt: String = "",
    val updatedAt: String = "",
    val environmentId: String = ""
)

/**
 * User name information
 */
@Serializable
data class Names(
    val id: String = "",
    val formatted: String? = null,
    val familyName: String = "",
    val givenName: String = "",
    val middleName: String? = null,
    val honorificPrefix: String? = null,
    val honorificSuffix: String? = null
)

/**
 * User photo
 */
@Serializable
data class Photo(
    val id: String = "",
    val value: String = "",
    val type: String = ""
)

/**
 * User email
 */
@Serializable
data class Email(
    val id: String = "",
    val value: String = "",
    val type: String? = null
)

/**
 * Email verification status
 */
@Serializable
data class Verification(
    val id: String = "",
    val email: String = "",
    val verified: Boolean = false,
    val createdAt: String = "",
    val updatedAt: String = ""
)

/**
 * Error response from the API
 */
@Serializable
data class ErrorResponse(
    val error: String = ""
)
