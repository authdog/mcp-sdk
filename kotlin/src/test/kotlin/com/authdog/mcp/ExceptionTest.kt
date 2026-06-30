package com.authdog.mcp

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ExceptionTest {

    @Test
    fun `AuthdogException inherits from Exception`() {
        val error = AuthdogException("Test error")
        assertTrue(error is Exception)
        assertEquals("Test error", error.message)
    }

    @Test
    fun `AuthenticationException inherits from AuthdogException`() {
        val error = AuthenticationException("Auth failed")
        assertTrue(error is AuthdogException)
        assertTrue(error is Exception)
        assertEquals("Auth failed", error.message)
    }

    @Test
    fun `ApiException inherits from AuthdogException`() {
        val error = ApiException("API failed")
        assertTrue(error is AuthdogException)
        assertTrue(error is Exception)
        assertEquals("API failed", error.message)
    }

    @Test
    fun `exceptions can be caught as base exception`() {
        val authError = AuthenticationException("Auth failed")
        val apiError = ApiException("API failed")

        try {
            throw authError
        } catch (e: AuthdogException) {
            assertEquals("Auth failed", e.message)
        }

        try {
            throw apiError
        } catch (e: AuthdogException) {
            assertEquals("API failed", e.message)
        }
    }

    @Test
    fun `exceptions can be caught as system exception`() {
        val authError = AuthenticationException("Auth failed")
        val apiError = ApiException("API failed")

        try {
            throw authError
        } catch (e: Exception) {
            assertEquals("Auth failed", e.message)
        }

        try {
            throw apiError
        } catch (e: Exception) {
            assertEquals("API failed", e.message)
        }
    }

    @Test
    fun `exceptions can be thrown and caught by concrete type`() {
        fun throwAuthError() {
            throw AuthenticationException("Test auth error")
        }

        fun throwApiError() {
            throw ApiException("Test API error")
        }

        try {
            throwAuthError()
        } catch (e: AuthenticationException) {
            assertEquals("Test auth error", e.message)
        }

        try {
            throwApiError()
        } catch (e: ApiException) {
            assertEquals("Test API error", e.message)
        }
    }
}
