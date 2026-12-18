package org.multipaz.provisioning.openid4vci

import io.ktor.client.HttpClient
import io.ktor.client.request.prepareGet
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.multipaz.openid.wellKnown
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.provisioning.CredentialMetadata
import org.multipaz.provisioning.KeyBindingType
import org.multipaz.provisioning.ProvisioningMetadata
import org.multipaz.util.Logger
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.readBodyBounded
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

internal data class IssuerConfiguration(
    val url: String,
    val nonceEndpoint: String?,
    val credentialEndpoint: String,
    val notificationEndpoint: String?,
    val provisioningMetadata: ProvisioningMetadata,
    val authorizationServerUrls: List<String>,
    val credentialConfigurations: Map<String, CredentialConfiguration>,
    private val displayElements: Map<String, JsonObject> = emptyMap(),
) {
    private val resolvedDisplayLock = Mutex()
    private val resolvedDisplays = mutableMapOf<String, CredentialMetadata>()

    suspend fun getCredentialMetadata(
        configurationId: String,
        httpClient: HttpClient,
        clientPreferences: OpenID4VCIClientPreferences,
    ): CredentialMetadata {
        resolvedDisplayLock.withLock {
            resolvedDisplays[configurationId]?.let { return it }
        }
        val base = provisioningMetadata.credentials[configurationId]
            ?: throw IllegalStateException("Unknown credential configuration '$configurationId'")
        val element = displayElements[configurationId] ?: return base
        val resolvedDisplay = extractDisplay(
            element = element,
            httpClient = httpClient,
            clientPreferences = clientPreferences,
            fetchImages = true,
        )
        val updated = base.copy(display = resolvedDisplay)
        resolvedDisplayLock.withLock {
            resolvedDisplays[configurationId] = updated
        }
        return updated
    }

    private data class CacheKey(
        val url: String,
        val clientPreferences: OpenID4VCIClientPreferences,
    )

    private data class CacheEntry(
        val configuration: IssuerConfiguration,
        val cachedAt: Instant,
    )

    companion object: JsonParsing("Issuer metadata") {
        private const val TAG = "IssuerConfiguration"
        internal const val MAX_CACHE_ENTRIES = 16
        internal val CACHE_TTL: Duration = 5.minutes
        private val cacheLock = Mutex()
        private val cache = LinkedHashMap<CacheKey, CacheEntry>()

        internal suspend fun clearCache() {
            cacheLock.withLock {
                cache.clear()
            }
        }

        suspend fun get(
            url: String,
            httpClient: HttpClient,
            clientPreferences: OpenID4VCIClientPreferences,
            // TODO: Out-of-spec inline metadata from unmerged OpenID4VCI PR #476
            //  (https://github.com/openid/OpenID4VCI/pull/476). Remove once standardized/no longer needed.
            credentialIssuerMetadata: JsonObject? = null,
            clock: Clock = Clock.System,
            selectedConfigurationId: String? = null,
            httpTimeout: Duration = OPENID4VCI_REQUEST_TIMEOUT,
        ): IssuerConfiguration {
            validateHttpsUrl(url, "Issuer URL")
            val cacheKey = CacheKey(url, clientPreferences)
            if (credentialIssuerMetadata == null) {
                val now = clock.now()
                cacheLock.withLock {
                    val entry = cache[cacheKey]
                    if (entry != null) {
                        val elapsed = now - entry.cachedAt
                        if (elapsed >= Duration.ZERO && elapsed < CACHE_TTL) {
                            cache.remove(cacheKey)
                            cache[cacheKey] = entry
                            return entry.configuration
                        }
                        cache.remove(cacheKey)
                    }
                }
            }

            val credentialMetadata = if (credentialIssuerMetadata != null) {
                // TODO: Out-of-spec inline metadata from unmerged OpenID4VCI PR #476
                //  (https://github.com/openid/OpenID4VCI/pull/476). Remove once standardized/no longer needed.
                Logger.w(TAG, "Using out-of-spec inline credential_issuer_metadata (OpenID4VCI PR #476)")
                Logger.dJson(TAG, "Using inline issuer metadata", credentialIssuerMetadata)
                credentialIssuerMetadata
            } else {
                // Fetch issuer metadata
                val issuerMetadataUrl = wellKnown(url, "openid-credential-issuer")
                Logger.d(TAG, "Fetching issuer metadata from $issuerMetadataUrl")
                val credentialMetadataText = withOpenId4VciTimeout(
                    timeout = httpTimeout,
                    label = "Issuer metadata",
                ) {
                    httpClient.prepareGet(issuerMetadataUrl).execute { issuerMetadataRequest ->
                        if (issuerMetadataRequest.status != HttpStatusCode.OK) {
                            throw IllegalStateException("Invalid issuer, no $issuerMetadataUrl")
                        }
                        issuerMetadataRequest.readBodyBounded(
                            maxBytes = MAX_OPENID4VCI_METADATA_BYTES,
                            label = "Issuer metadata",
                        ).decodeToString()
                    }
                }
                val parsed = Json.parseToJsonElementBounded(credentialMetadataText).jsonObject
                Logger.dJson(TAG, "Received issuer metadata", parsed)
                parsed
            }

            val authorizationServers = credentialMetadata.arrayOrNull("authorization_servers")
            val authorizationServerUrls = if (authorizationServers != null) {
                if (authorizationServers.isEmpty()) {
                    throw IllegalStateException("Issuer metadata: 'authorization_servers' must not be empty")
                }
                authorizationServers.map { element ->
                    if (element !is JsonPrimitive || !element.isString || element.content.isEmpty()) {
                        throw IllegalStateException(
                            "Issuer metadata: 'authorization_servers' elements must be non-empty strings"
                        )
                    }
                    validateHttpsUrl(element.content, "Issuer metadata 'authorization_servers' entry")
                    element.content
                }
            } else {
                listOf(url)
            }
            val issuerId = credentialMetadata.string("credential_issuer")
            if (issuerId != url) {
                throw IllegalStateException("Issuer metadata: 'credential_issuer' does not match server url")
            }
            val nonceEndpoint = credentialMetadata.stringOrNull("nonce_endpoint")
            nonceEndpoint?.let { validateHttpsUrl(it, "Issuer metadata 'nonce_endpoint'") }
            val credentialEndpoint = credentialMetadata.string("credential_endpoint")
            validateHttpsUrl(credentialEndpoint, "Issuer metadata 'credential_endpoint'")
            val notificationEndpoint = credentialMetadata.stringOrNull("notification_endpoint")
            notificationEndpoint?.let {
                validateHttpsUrl(it, "Issuer metadata 'notification_endpoint'")
            }
            val credentials = mutableMapOf<String, CredentialMetadata>()
            val credentialConfigurations = mutableMapOf<String, CredentialConfiguration>()
            val displayElements = mutableMapOf<String, JsonObject>()

            val batchIssuance = credentialMetadata.objOrNull("batch_credential_issuance")
            val maxBatchSize = batchIssuance?.integer("batch_size") ?: 1

            for ((id, config) in credentialMetadata.obj("credential_configurations_supported")) {
                if (config !is JsonObject) {
                    throw IllegalStateException("Invalid credential configuration: '$id'")
                }
                val format = try {
                    extractFormat(config)
                } catch (err: IllegalArgumentException) {
                    // Unsupported format, ignore
                    Logger.e(TAG, "Unsupported credential format", err)
                    continue
                }
                val (keyProofType, useAndroidAttestation) = try {
                    extractKeyProofType(config, url, clientPreferences)
                } catch (err: IllegalArgumentException) {
                    Logger.e(TAG, "Unsupported key proof type", err)
                    continue
                }
                val configMetaElement = config.objOrNull("credential_metadata") ?: config
                displayElements[id] = configMetaElement
                val shouldFetchImages = selectedConfigurationId == null || id == selectedConfigurationId
                credentialConfigurations[id] = CredentialConfiguration(
                    scope = config.stringOrNull("scope"),
                    useAndroidAttestation = useAndroidAttestation
                )
                credentials[id] = CredentialMetadata(
                    display = extractDisplay(
                        element = configMetaElement,
                        httpClient = httpClient,
                        clientPreferences = clientPreferences,
                        fetchImages = shouldFetchImages,
                    ),
                    format = format,
                    keyBindingType = keyProofType,
                    maxBatchSize = maxBatchSize,
                    openID4VCIClaimDescriptions = extractClaims(configMetaElement)
                )
            }


            val provisioningMetadata = ProvisioningMetadata(
                url = url,
                display = extractDisplay(credentialMetadata, httpClient, clientPreferences),
                credentials = credentials.toMap()
            )
            val issuerConfiguration = IssuerConfiguration(
                url = url,
                nonceEndpoint = nonceEndpoint,
                credentialEndpoint = credentialEndpoint,
                notificationEndpoint = notificationEndpoint,
                provisioningMetadata = provisioningMetadata,
                authorizationServerUrls = authorizationServerUrls,
                credentialConfigurations = credentialConfigurations.toMap(),
                displayElements = displayElements.toMap(),
            )
            if (selectedConfigurationId == null) {
                issuerConfiguration.resolvedDisplays.putAll(credentials)
            } else if (credentials.containsKey(selectedConfigurationId)) {
                issuerConfiguration.resolvedDisplays[selectedConfigurationId] =
                    credentials[selectedConfigurationId]!!
            }
            // Never cache inline offer metadata; only well-known metadata fetched from the issuer may be cached.
            if (credentialIssuerMetadata == null) {
                val cachedAt = clock.now()
                cacheLock.withLock {
                    val iterator = cache.entries.iterator()
                    while (iterator.hasNext()) {
                        val (_, entry) = iterator.next()
                        val elapsed = cachedAt - entry.cachedAt
                        if (elapsed < Duration.ZERO || elapsed >= CACHE_TTL) {
                            iterator.remove()
                        }
                    }
                    cache.remove(cacheKey)
                    while (cache.size >= MAX_CACHE_ENTRIES) {
                        cache.remove(cache.keys.first())
                    }
                    cache[cacheKey] = CacheEntry(
                        configuration = issuerConfiguration,
                        cachedAt = cachedAt
                    )
                }
            }
            return issuerConfiguration
        }

        private fun extractFormat(config: JsonObject): CredentialFormat =
            when (val format = config.string("format")) {
                "dc+sd-jwt" -> CredentialFormat.SdJwt(config.string("vct"))
                "mso_mdoc" -> CredentialFormat.Mdoc(config.string("doctype"))
                else -> throw IllegalArgumentException("Unsupported credential format: '$format'")
            }

        private fun extractKeyProofType(
            config: JsonObject,
            issuerId: String,
            clientPreferences: OpenID4VCIClientPreferences
        ): Pair<KeyBindingType, Boolean> {
            val proofTypes = config.objOrNull("proof_types_supported")
                ?: return Pair(KeyBindingType.Keyless, false)
            val androidAttestation = proofTypes.objOrNull("android_keystore_attestation")
            val attestation = proofTypes.objOrNull("attestation")
            val jwt = proofTypes.objOrNull("jwt")
            val proof = androidAttestation ?: attestation ?: jwt
            if (proof != null) {
                val alg = preferredAlgorithm(
                    available = proof.arrayOrNull("proof_signing_alg_values_supported"),
                    clientPreferences = clientPreferences
                )
                return if (androidAttestation != null) {
                    Pair(KeyBindingType.Attestation(alg), true)
                } else if (attestation != null) {
                    Pair(KeyBindingType.Attestation(alg), false)
                } else {
                    Pair(
                        KeyBindingType.OpenidProofOfPossession(
                            algorithm = alg,
                            clientId = clientPreferences.clientId,
                            aud = issuerId
                        ),
                        false
                    )
                }
            }
            throw IllegalArgumentException("No supported proof types")
        }
    }
}