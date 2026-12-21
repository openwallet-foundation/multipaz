@file:OptIn(kotlin.time.ExperimentalTime::class, kotlin.js.ExperimentalWasmJsInterop::class)

package org.multipaz.tools.frontend.issuer

import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.js.Promise

private val issuerJson = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
}

class IssuerApiException(val status: Int, message: String) : RuntimeException(message)

object IssuerApiClient {
    private suspend fun fetchRaw(
        url: String,
        method: String = "GET",
        jsonBody: String? = null,
    ): Pair<Int, String> {
        val init: dynamic = js("({})")
        init.method = method
        init.credentials = "same-origin"
        if (jsonBody != null) {
            val headers: dynamic = js("({})")
            headers["Content-Type"] = "application/json"
            init.headers = headers
            init.body = jsonBody
        }
        val response = window.fetch(url, init).unsafeCast<Promise<dynamic>>().await()
        val status = (response.status as Number).toInt()
        val text = response.text().unsafeCast<Promise<String>>().await()
        return status to text
    }

    private fun extractErrorMessage(body: String, fallback: String): String = try {
        val obj = issuerJson.parseToJsonElement(body).jsonObject
        obj["error_description"]?.jsonPrimitive?.content
            ?: obj["error"]?.jsonPrimitive?.content
            ?: fallback
    } catch (_: Throwable) {
        fallback
    }

    suspend fun getIssuerInfo(): IssuerInfoDto {
        val (status, body) = fetchRaw("/api/issuer/info")
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Failed to load issuer metadata ($status)"))
        }
        return issuerJson.decodeFromString(IssuerInfoDto.serializer(), body)
    }

    suspend fun getIdentities(): List<IdentitySummaryDto> {
        val (status, body) = fetchRaw("/api/issuer/identities")
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Failed to load identities ($status)"))
        }
        return issuerJson.decodeFromString(ListSerializer(IdentitySummaryDto.serializer()), body)
    }

    suspend fun getDraft(
        configurationId: String,
        identityId: String? = null,
        proofProfileSlug: String? = null,
    ): CredentialClaimsDraft {
        val trimmedId = identityId?.trim()?.takeIf { it.isNotEmpty() }
        val trimmedProfile = proofProfileSlug?.trim()?.takeIf { it.isNotEmpty() }
        val q = buildString {
            append("/api/issuer/draft?configuration_id=")
            append(encodeURIComponent(configurationId))
            if (trimmedId != null) {
                append("&identity_id=")
                append(encodeURIComponent(trimmedId))
            }
            if (trimmedProfile != null) {
                append("&proof_profile=")
                append(encodeURIComponent(trimmedProfile))
            }
        }
        val (status, body) = fetchRaw(q)
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Failed to load credential draft ($status)"))
        }
        return issuerJson.decodeFromString(CredentialClaimsDraft.serializer(), body)
    }

    suspend fun previewImage(
        rawBase64: String? = null,
        unmodifiedRef: String? = null,
        maxBytes: Int? = null,
    ): ImagePreviewResponseDto {
        val payload = issuerJson.encodeToString(
            ImagePreviewRequestDto.serializer(),
            ImagePreviewRequestDto(
                rawBase64 = rawBase64,
                unmodifiedRef = unmodifiedRef,
                maxBytes = maxBytes,
            ),
        )
        val (status, body) = fetchRaw("/api/issuer/preview-image", method = "POST", jsonBody = payload)
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Image preview failed ($status)"))
        }
        return issuerJson.decodeFromString(ImagePreviewResponseDto.serializer(), body)
    }

    suspend fun createPreauthorizedOffer(req: PreauthorizedOfferRequestDto): PreauthorizedOfferResponseDto {
        val payload = issuerJson.encodeToString(PreauthorizedOfferRequestDto.serializer(), req)
        val (status, body) = fetchRaw("/api/issuer/preauthorized-offer", method = "POST", jsonBody = payload)
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Failed to generate offer ($status)"))
        }
        return issuerJson.decodeFromString(PreauthorizedOfferResponseDto.serializer(), body)
    }

    suspend fun generateMpzPass(req: MpzPassGenerateRequestDto): MpzPassGenerateResponseDto {
        val payload = issuerJson.encodeToString(MpzPassGenerateRequestDto.serializer(), req)
        val (status, body) = fetchRaw("/api/issuer/mpzpass", method = "POST", jsonBody = payload)
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Failed to generate .mpzpass ($status)"))
        }
        return issuerJson.decodeFromString(MpzPassGenerateResponseDto.serializer(), body)
    }

    suspend fun getAuthorizeSession(requestUri: String): AuthorizeSessionInfoDto {
        val url = "/api/issuer/authorize-session?request_uri=${encodeURIComponent(requestUri)}"
        val (status, body) = fetchRaw(url)
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Invalid or expired authorization session"))
        }
        return issuerJson.decodeFromString(AuthorizeSessionInfoDto.serializer(), body)
    }

    suspend fun submitAuthorizeDecision(req: AuthorizeDecisionRequestDto): AuthorizeDecisionResponseDto {
        val payload = issuerJson.encodeToString(AuthorizeDecisionRequestDto.serializer(), req)
        val (status, body) = fetchRaw("/api/issuer/authorize-decision", method = "POST", jsonBody = payload)
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Authorization failed ($status)"))
        }
        return issuerJson.decodeFromString(AuthorizeDecisionResponseDto.serializer(), body)
    }

    suspend fun previewCardArt(req: CardArtPreviewRequestDto): CardArtPreviewResponseDto {
        val payload = issuerJson.encodeToString(CardArtPreviewRequestDto.serializer(), req)
        val (status, body) = fetchRaw("/api/issuer/card-art-preview", method = "POST", jsonBody = payload)
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Card art preview failed ($status)"))
        }
        return issuerJson.decodeFromString(CardArtPreviewResponseDto.serializer(), body)
    }

    suspend fun randomizeField(
        kind: String,
        birthDate: String? = null,
        givenName: String? = null,
    ): RandomizeFieldResponseDto {
        val params = mutableListOf("kind=${encodeURIComponent(kind)}")
        if (!birthDate.isNullOrBlank()) {
            params.add("birth_date=${encodeURIComponent(birthDate.trim())}")
        }
        if (!givenName.isNullOrBlank()) {
            params.add("given_name=${encodeURIComponent(givenName.trim())}")
        }
        val (status, body) = fetchRaw("/api/issuer/randomize?${params.joinToString("&")}")
        if (status !in 200..299) {
            throw IssuerApiException(status, extractErrorMessage(body, "Randomize request failed ($status)"))
        }
        return issuerJson.decodeFromString(RandomizeFieldResponseDto.serializer(), body)
    }
}

private fun encodeURIComponent(s: String): String =
    js("encodeURIComponent(s)") as String
