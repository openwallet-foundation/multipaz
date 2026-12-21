@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.admin

import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.tools.frontend.issuer.TrustedWalletDto
import kotlin.js.Promise

private val adminJson = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
}

class AdminApiException(val status: Int, message: String) : RuntimeException(message)

object AdminApiClient {
    private const val CSRF_HEADER = "X-Requested-With"
    private const val CSRF_VALUE = "multipaz-tools"

    private suspend fun fetchRaw(
        url: String,
        method: String = "GET",
        jsonBody: String? = null,
        includeCsrf: Boolean = false,
    ): Pair<Int, String> {
        val init: dynamic = js("({})")
        init.method = method
        init.credentials = "same-origin"
        val headers: dynamic = js("({})")
        var hasHeaders = false
        if (jsonBody != null) {
            headers["Content-Type"] = "application/json"
            init.body = jsonBody
            hasHeaders = true
        }
        if (includeCsrf) {
            headers[CSRF_HEADER] = CSRF_VALUE
            hasHeaders = true
        }
        if (hasHeaders) {
            init.headers = headers
        }
        val response = window.fetch(url, init).unsafeCast<Promise<dynamic>>().await()
        val status = (response.status as Number).toInt()
        val text = response.text().unsafeCast<Promise<String>>().await()
        return status to text
    }

    private fun extractError(body: String, fallback: String): String = try {
        adminJson.parseToJsonElement(body).jsonObject["error"]?.jsonPrimitive?.content ?: fallback
    } catch (_: Throwable) {
        fallback
    }

    suspend fun getStatus(): AdminStatusDto {
        val (status, body) = fetchRaw("/api/admin/status")
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to query admin status ($status)"))
        }
        return adminJson.decodeFromString(AdminStatusDto.serializer(), body)
    }

    suspend fun login(password: String): AdminStatusDto {
        val payload = adminJson.encodeToString(AdminLoginRequestDto.serializer(), AdminLoginRequestDto(password))
        val (status, body) = fetchRaw("/api/admin/login", method = "POST", jsonBody = payload, includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Sign in failed ($status)"))
        }
        return adminJson.decodeFromString(AdminStatusDto.serializer(), body)
    }

    suspend fun logout() {
        fetchRaw("/api/admin/logout", method = "POST", includeCsrf = true)
    }

    suspend fun listWallets(): List<TrustedWalletDto> {
        val (status, body) = fetchRaw("/api/admin/wallets")
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to list wallets ($status)"))
        }
        return adminJson.decodeFromString(ListSerializer(TrustedWalletDto.serializer()), body)
    }

    suspend fun addWallet(name: String, walletCertPem: String, keyCertPem: String): TrustedWalletDto {
        val payload = adminJson.encodeToString(
            AddWalletRequestDto.serializer(),
            AddWalletRequestDto(name, walletCertPem, keyCertPem),
        )
        val (status, body) = fetchRaw("/api/admin/wallets", method = "POST", jsonBody = payload, includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to add wallet ($status)"))
        }
        return adminJson.decodeFromString(TrustedWalletDto.serializer(), body)
    }

    suspend fun updateWallet(
        existingName: String,
        newName: String?,
        walletCertPem: String,
        keyCertPem: String,
    ): TrustedWalletDto {
        val payload = adminJson.encodeToString(
            UpdateWalletRequestDto.serializer(),
            UpdateWalletRequestDto(newName, walletCertPem, keyCertPem),
        )
        val url = "/api/admin/wallets/${encodeURIComponent(existingName)}"
        val (status, body) = fetchRaw(url, method = "PUT", jsonBody = payload, includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to update wallet ($status)"))
        }
        return adminJson.decodeFromString(TrustedWalletDto.serializer(), body)
    }

    suspend fun deleteWallet(name: String) {
        val url = "/api/admin/wallets/${encodeURIComponent(name)}"
        val (status, body) = fetchRaw(url, method = "DELETE", includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to delete wallet ($status)"))
        }
    }

    suspend fun listIdentities(): List<AdminIdentityDto> {
        val (status, body) = fetchRaw("/api/admin/identities")
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to list identities ($status)"))
        }
        return adminJson.decodeFromString(ListSerializer(AdminIdentityDto.serializer()), body)
    }

    suspend fun createIdentity(req: UpsertIdentityRequestDto): AdminIdentityDto {
        val payload = adminJson.encodeToString(UpsertIdentityRequestDto.serializer(), req)
        val (status, body) = fetchRaw("/api/admin/identities", method = "POST", jsonBody = payload, includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to create identity ($status)"))
        }
        return adminJson.decodeFromString(AdminIdentityDto.serializer(), body)
    }

    suspend fun updateIdentity(id: String, req: UpsertIdentityRequestDto): AdminIdentityDto {
        val payload = adminJson.encodeToString(UpsertIdentityRequestDto.serializer(), req)
        val url = "/api/admin/identities/${encodeURIComponent(id)}"
        val (status, body) = fetchRaw(url, method = "PUT", jsonBody = payload, includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to update identity ($status)"))
        }
        return adminJson.decodeFromString(AdminIdentityDto.serializer(), body)
    }

    suspend fun deleteIdentity(id: String) {
        val url = "/api/admin/identities/${encodeURIComponent(id)}"
        val (status, body) = fetchRaw(url, method = "DELETE", includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to delete identity ($status)"))
        }
    }

    suspend fun listIssuedCredentialTypes(): List<AdminIssuedCredentialTypeSummaryDto> {
        val (status, body) = fetchRaw("/api/admin/issued-credentials/types")
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to list issued credential types ($status)"))
        }
        return adminJson.decodeFromString(ListSerializer(AdminIssuedCredentialTypeSummaryDto.serializer()), body)
    }

    suspend fun listWalletInstancesForType(configurationId: String): List<AdminWalletInstanceDto> {
        val url = "/api/admin/issued-credentials/types/${encodeURIComponent(configurationId)}/instances"
        val (status, body) = fetchRaw(url)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to list wallet instances ($status)"))
        }
        return adminJson.decodeFromString(ListSerializer(AdminWalletInstanceDto.serializer()), body)
    }

    suspend fun getWalletInstanceDetail(instanceId: String): AdminWalletInstanceDetailDto {
        val url = "/api/admin/issued-credentials/instances/${encodeURIComponent(instanceId)}"
        val (status, body) = fetchRaw(url)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to load wallet instance details ($status)"))
        }
        return adminJson.decodeFromString(AdminWalletInstanceDetailDto.serializer(), body)
    }

    suspend fun revokeIssuedCredential(credentialId: String): AdminIssuedCredentialDto {
        val url = "/api/admin/issued-credentials/${encodeURIComponent(credentialId)}/revoke"
        val (status, body) = fetchRaw(url, method = "POST", includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to revoke credential ($status)"))
        }
        return adminJson.decodeFromString(AdminIssuedCredentialDto.serializer(), body)
    }

    suspend fun revokeAllInstanceCredentials(instanceId: String): AdminWalletInstanceDetailDto {
        val url = "/api/admin/issued-credentials/instances/${encodeURIComponent(instanceId)}/revoke-all"
        val (status, body) = fetchRaw(url, method = "POST", includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to revoke wallet instance credentials ($status)"))
        }
        return adminJson.decodeFromString(AdminWalletInstanceDetailDto.serializer(), body)
    }

    suspend fun revokeAndDeleteWalletInstance(instanceId: String) {
        val url = "/api/admin/issued-credentials/instances/${encodeURIComponent(instanceId)}"
        val (status, body) = fetchRaw(url, method = "DELETE", includeCsrf = true)
        if (status !in 200..299) {
            throw AdminApiException(status, extractError(body, "Failed to revoke and delete wallet instance ($status)"))
        }
    }
}

private fun encodeURIComponent(s: String): String =
    js("encodeURIComponent(s)") as String
