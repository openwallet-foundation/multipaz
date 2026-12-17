package org.multipaz.verification

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.OID
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.toDataItem
import org.multipaz.claim.JsonClaim
import org.multipaz.claim.MdocClaim
import org.multipaz.claim.findMatchingClaim
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.Hpke
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.TransactionsInfo
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.ZkRequest
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.request.buildDeviceRequestFromDcql
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.allowsKeyless
import org.multipaz.mdoc.util.MAX_MDL_AGE_OVER_ELEMENTS
import org.multipaz.mdoc.util.MDL_NAMESPACE
import org.multipaz.mdoc.util.asBooleanOrNull
import org.multipaz.mdoc.util.isMdlAgeOverElement
import org.multipaz.mdoc.util.isValidMdlAgeOverSubstitution
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPErrorResponseException
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.openid.vp.AuthorizationResponse
import org.multipaz.openid.vp.VpToken
import org.multipaz.openid.vp.computeOpenID4VPSessionTranscript
import org.multipaz.presentment.TransactionData
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.revocation.RevocationStatus
import org.multipaz.sdjwt.DelegatedSdJwt
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.sdjwt.VerifiedDelegatedSdJwt
import org.multipaz.sdjwt.validateSdJwtVcHeaderAndCertChain
import org.multipaz.util.Logger
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.util.toNumericDateInstant
import kotlin.collections.component1
import kotlin.collections.component2
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

private const val TAG = "VerificationUtil"

/**
 * Utility functions for requesting and verifying credentials.
 */
object VerificationUtil {
    private fun validateOpenId4VpExchangeProtocolIdentities(
        exchangeProtocol: String,
        verifierIdentities: List<VerifierIdentity>,
    ) {
        when (exchangeProtocol) {
            "openid4vp-v1-unsigned" -> require(verifierIdentities.isEmpty()) {
                "openid4vp-v1-unsigned requires empty verifierIdentities, got ${verifierIdentities.size}"
            }
            "openid4vp-v1-signed" -> require(verifierIdentities.size == 1) {
                "openid4vp-v1-signed requires exactly 1 verifier identity, got ${verifierIdentities.size}"
            }
            "openid4vp-v1-multisigned" -> require(verifierIdentities.size >= 2) {
                "openid4vp-v1-multisigned requires at least 2 verifier identities, got ${verifierIdentities.size}"
            }
        }
    }
    /**
     * Utility function to generate a W3C Digital Credentials API request for requesting a single ISO mdoc credential.
     *
     * The request can expressed for multiple exchange protocols simultaneously, for example OpenID4VP 1.0 and
     * ISO/IEC 18013:2025 Annex C.
     *
     * The following exchange protocols are supported by this function
     * - org-iso-mdoc
     * - openid4vp-v1-signed
     * - openid4vp-v1-multisigned
     * - openid4vp-v1-unsigned
     *
     * This can be used on the server-side to generate the request. The resulting [JsonObject] can be serialized
     * to a string using [Json.encodeToString] and sent to the browser or requesting app which can pass it to
     * `navigator.credentials.get()` or its native Credential Manager implementation.
     *
     * @param exchangeProtocols a list of W3C Exchange Protocol strings to generate requests for. The order of
     *   requests in the resulting JSON will match the order in this list.
     * @param docType the ISO mdoc document type, e.g. "org.iso.18013.5.1.mDL".
     * @param claims the namespaces and data elements to request.
     * @param nonce the nonce to use. For OpenID4VP, this will be base64url-encoded without padding. For mdoc-api
     *   this will be used as is.
     * @param origin the origin to use.
     * @param responseEncryptionKey the key to encrypt the response against or `null` to not encrypt the response.
     *   Note that in some protocols encryption of the response is mandatory and this will throw [IllegalArgumentException]
     *   if this is `null` for such protocols
     * @param verifierIdentities a list of verifier identities used to sign the request; empty list
     *  for unsigned request
     * @param zkSystemSpecs if non-empty, request a ZK proof using these systems.
     * @param jsonTransactionData JSON-formatted transaction data, *before* base64url encoding,
     *   see OpenID4VP 1.0 section 8.4.
     * @param cborTransactionData CBOR-formatted transaction data
     * @param docRequestOtherInfo additional data to add to `requestInfo` map in ISO 18013-7.
     * @param issuerIdentifiers optional list of issuer Authority Key Identifiers to match against.
     * @param deviceRequestVersion the version to use or `null` to automatically determine which
     *   version to use.
     * @param keyBindingRequired whether cryptographic key binding is required.
     * @param clientMetadata optional OpenID4VP `client_metadata` configuration.
     * @param responseEncryptionKeyId optional JWK `kid` for [responseEncryptionKey] in OpenID4VP.
     * @param expectedOrigins optional list of caller origins for `expected_origins` in signed
     *   OpenID4VP DC API requests.
     * @param responseEncryptionAlg optional OpenID4VP JWE `alg` algorithm ([Algorithm.ECDH_ES] or
     *   a JOSE-HPKE algorithm) when [responseEncryptionKey] is provided; defaults to
     *   [Algorithm.ECDH_ES] for EC keys.
     * @return a [JsonObject] with the request.
     */
    @Throws(CancellationException::class)
    suspend fun generateDcRequestMdoc(
        exchangeProtocols: List<String>,
        docType: String,
        claims: List<MdocRequestedClaim>,
        nonce: ByteString,
        origin: String,
        responseEncryptionKey: PublicKey?,
        verifierIdentities: List<VerifierIdentity>,
        zkSystemSpecs: List<ZkSystemSpec>,
        jsonTransactionData: List<String> = emptyList(),
        cborTransactionData: TransactionsInfo? = null,
        docRequestOtherInfo: Map<String, DataItem> = emptyMap(),
        issuerIdentifiers: List<ByteString> = emptyList(),
        deviceRequestVersion: String? = null,
        keyBindingRequired: Boolean = true,
        clientMetadata: OpenID4VPClientMetadata? = null,
        responseEncryptionKeyId: String? = null,
        expectedOrigins: List<String>? = null,
        responseEncryptionAlg: Algorithm? = null,
    ): JsonObject {
        val requests = exchangeProtocols.map { exchangeProtocol ->
            generateSingleRequest(
                exchangeProtocol = exchangeProtocol,
                docType = docType,
                claims = claims,
                docFormat = null,
                dataElementIdentifierMapping = emptyMap(),
                nonce = nonce,
                origin = origin,
                responseEncryptionKey = responseEncryptionKey,
                verifierIdentities = verifierIdentities,
                zkSystemSpecs = zkSystemSpecs,
                jsonTransactionData = jsonTransactionData,
                cborTransactionData = cborTransactionData,
                docRequestOtherInfo = docRequestOtherInfo,
                issuerIdentifiers = issuerIdentifiers,
                deviceRequestVersion = deviceRequestVersion,
                keyBindingRequired = keyBindingRequired,
                clientMetadata = clientMetadata,
                responseEncryptionKeyId = responseEncryptionKeyId,
                expectedOrigins = expectedOrigins,
                responseEncryptionAlg = responseEncryptionAlg,
            )
        }
        return buildJsonObject {
            put("requests", JsonArray(requests))
        }
    }

    /**
     * Utility function to generate a W3C Digital Credentials API request for requesting credentials.
     *
     * The request can expressed for multiple exchange protocols simultaneously, for example OpenID4VP 1.0 and
     * ISO/IEC 18013:2025 Annex C. In the ISO 18013-5 case the DCQL is converted using the
     * [buildDeviceRequestFromDcql].
     *
     * The following exchange protocols are supported by this function
     * - org-iso-mdoc
     * - openid4vp-v1-signed
     * - openid4vp-v1-multisigned
     * - openid4vp-v1-unsigned
     *
     * This can be used on the server-side to generate the request. The resulting [JsonObject] can be serialized
     * to a string using [Json.encodeToString] and sent to the browser or requesting app which can pass it to
     * `navigator.credentials.get()` or its native Credential Manager implementation.
     *
     * @param exchangeProtocols a list of W3C Exchange Protocol strings to generate requests for. The order of
     *   requests in the resulting JSON will match the order in this list.
     * @param dcql the DCQL to use.
     * @param nonce the nonce to use. For OpenID4VP, this will be base64url-encoded without padding. For mdoc-api
     *   this will be used as is.
     * @param origin the origin to use.
     * @param responseEncryptionKey the key to encrypt the response against or `null` to not encrypt the response.
     *   Note that in some protocols encryption of the response is mandatory and this will throw [IllegalArgumentException]
     *   if this is `null` for such protocols
     * @param verifierIdentities a list of verifier identities used to sign the request; empty list
     *  for unsigned request
     * @param jsonTransactionData JSON-formatted transaction data, *before* base64url encoding,
     *   see OpenID4VP 1.0 section 8.4.
     * @param cborTransactionData transaction data encoded for use in requestInfo map in ISO 18013-5.
     * @param state optional state parameter defined in OpenID4VP and ISO 18013-7 that is then
     *   included in the presentation
     * @param deviceRequestVersion the version to use or `null` to automatically determine which
     *   version to use.
     * @param clientMetadata optional OpenID4VP `client_metadata` configuration.
     * @param responseEncryptionKeyId optional JWK `kid` for [responseEncryptionKey] in OpenID4VP.
     * @param expectedOrigins optional list of caller origins for `expected_origins` in signed
     *   OpenID4VP DC API requests.
     * @param responseEncryptionAlg optional OpenID4VP JWE `alg` algorithm ([Algorithm.ECDH_ES] or
     *   a JOSE-HPKE algorithm) when [responseEncryptionKey] is provided; defaults to
     *   [Algorithm.ECDH_ES] for EC keys.
     * @throws IllegalArgumentException if [dcql] contains features not supported by [DeviceRequest], for
     *   example a request for credentials that aren't ISO mdocs.
     * @return a [JsonObject] with the request.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun generateDcRequestDcql(
        exchangeProtocols: List<String>,
        dcql: JsonObject,
        nonce: ByteString,
        origin: String,
        responseEncryptionKey: PublicKey?,
        verifierIdentities: List<VerifierIdentity>,
        jsonTransactionData: List<String> = emptyList(),
        cborTransactionData: Map<String, TransactionsInfo> = emptyMap(),
        state: String? = null,
        deviceRequestVersion: String? = null,
        clientMetadata: OpenID4VPClientMetadata? = null,
        responseEncryptionKeyId: String? = null,
        expectedOrigins: List<String>? = null,
        responseEncryptionAlg: Algorithm? = null,
    ): JsonObject {
        val requests = exchangeProtocols.map { exchangeProtocol ->
            generateSingleRequestDcql(
                exchangeProtocol = exchangeProtocol,
                dcql = dcql,
                nonce = nonce,
                origin = origin,
                responseEncryptionKey = responseEncryptionKey,
                verifierIdentities = verifierIdentities,
                jsonTransactionData = jsonTransactionData,
                cborTransactionData = cborTransactionData,
                state = state,
                deviceRequestVersion = deviceRequestVersion,
                clientMetadata = clientMetadata,
                responseEncryptionKeyId = responseEncryptionKeyId,
                expectedOrigins = expectedOrigins,
                responseEncryptionAlg = responseEncryptionAlg,
            )
        }
        return buildJsonObject {
            put("requests", JsonArray(requests))
        }
    }

    internal suspend fun generateSingleRequestDcql(
        exchangeProtocol: String,
        dcql: JsonObject,
        nonce: ByteString,
        origin: String,
        responseEncryptionKey: PublicKey?,
        verifierIdentities: List<VerifierIdentity>,
        jsonTransactionData: List<String>,
        cborTransactionData: Map<String, TransactionsInfo>,
        state: String?,
        deviceRequestVersion: String? = null,
        clientMetadata: OpenID4VPClientMetadata? = null,
        responseEncryptionKeyId: String? = null,
        expectedOrigins: List<String>? = null,
        responseEncryptionAlg: Algorithm? = null,
    ): JsonObject = buildJsonObject {
        put("protocol", exchangeProtocol)
        when (exchangeProtocol) {
            "openid4vp-v1-unsigned",
            "openid4vp-v1-signed",
            "openid4vp-v1-multisigned" -> {
                validateOpenId4VpExchangeProtocolIdentities(exchangeProtocol, verifierIdentities)
                put(
                    "data",
                    OpenID4VP.generateRequest(
                        origin = origin,
                        nonce = nonce.toBase64Url(),
                        state = state,
                        responseEncryptionKey = responseEncryptionKey,
                        verifierIdentities = verifierIdentities,
                        responseMode = OpenID4VP.ResponseMode.DC_API,
                        responseUri = null,
                        dcqlQuery = dcql,
                        jsonTransactionData = jsonTransactionData,
                        clientMetadata = clientMetadata,
                        responseEncryptionKeyId = responseEncryptionKeyId,
                        expectedOrigins = expectedOrigins,
                        responseEncryptionAlg = responseEncryptionAlg,
                    )
                )
            }

            "org-iso-mdoc" -> {
                if (responseEncryptionKey == null) {
                    throw IllegalArgumentException("Response encryption is mandatory for org-iso-mdoc")
                }
                require(responseEncryptionKey is EcPublicKey) {
                    "org-iso-mdoc requires an EcPublicKey for response encryption"
                }
                val encryptionInfo = buildCborArray {
                    add("dcapi")
                    addCborMap {
                        put("nonce", nonce)
                        put("recipientPublicKey", responseEncryptionKey.toCoseKey().toDataItem())
                    }
                }
                val base64EncryptionInfo = Cbor.encode(encryptionInfo).toBase64Url()
                val dcapiInfo = buildCborArray {
                    add(base64EncryptionInfo)
                    add(origin)
                }
                val dcapiInfoDigest = Crypto.digest(Algorithm.SHA256, Cbor.encode(dcapiInfo))
                val sessionTranscript = buildCborArray {
                    add(Simple.NULL) // DeviceEngagementBytes
                    add(Simple.NULL) // EReaderKeyBytes
                    addCborArray {
                        add("dcapi")
                        add(dcapiInfoDigest)
                    }
                }
                val isVersion10 = deviceRequestVersion != null && deviceRequestVersion.mdocVersionCompareTo("1.1") < 0
                val encodedDeviceRequest = Cbor.encode(
                    buildDeviceRequestFromDcql(
                        sessionTranscript = sessionTranscript,
                        dcql = dcql,
                        transactions = cborTransactionData,
                        version = deviceRequestVersion,
                    ) {
                        if (isVersion10) {
                            verifierIdentities.firstOrNull()?.let { readerIdentity ->
                                signDocRequests(readerKey = readerIdentity.key)
                            }
                        } else {
                            verifierIdentities.forEach { readerIdentity ->
                                addReaderAuthAll(readerKey = readerIdentity.key)
                            }
                        }
                    }.toDataItem()
                )
                Logger.dCbor(TAG, "deviceRequest", encodedDeviceRequest)
                val dr = DeviceRequest.fromDataItem(Cbor.decode(encodedDeviceRequest))
                dr.verifyReaderAuthentication(sessionTranscript)
                val base64DeviceRequest = encodedDeviceRequest.toBase64Url()
                putJsonObject("data") {
                    put("deviceRequest", base64DeviceRequest)
                    put("encryptionInfo", base64EncryptionInfo)
                }
            }

            else -> throw IllegalArgumentException("Unsupported exchange protocol $exchangeProtocol")
        }
    }

    private suspend fun generateSingleRequest(
        exchangeProtocol: String,
        docType: String,
        claims: List<MdocRequestedClaim>,
        docFormat: String?,
        dataElementIdentifierMapping: Map<String, JsonArray>,
        nonce: ByteString,
        origin: String,
        responseEncryptionKey: PublicKey?,
        verifierIdentities: List<VerifierIdentity>,
        zkSystemSpecs: List<ZkSystemSpec>,
        jsonTransactionData: List<String>,
        cborTransactionData: TransactionsInfo?,
        docRequestOtherInfo: Map<String, DataItem>,
        issuerIdentifiers: List<ByteString> = emptyList(),
        deviceRequestVersion: String? = null,
        keyBindingRequired: Boolean = true,
        clientMetadata: OpenID4VPClientMetadata? = null,
        responseEncryptionKeyId: String? = null,
        expectedOrigins: List<String>? = null,
        responseEncryptionAlg: Algorithm? = null,
    ): JsonObject = buildJsonObject {
        put("protocol", exchangeProtocol)
        when (exchangeProtocol) {
            "openid4vp-v1-unsigned",
            "openid4vp-v1-signed",
            "openid4vp-v1-multisigned"-> {
                validateOpenId4VpExchangeProtocolIdentities(exchangeProtocol, verifierIdentities)
                put(
                    "data",
                    OpenID4VP.generateRequest(
                        origin = origin,
                        nonce = nonce.toBase64Url(),
                        responseEncryptionKey = responseEncryptionKey,
                        verifierIdentities = verifierIdentities,
                        responseMode = OpenID4VP.ResponseMode.DC_API,
                        responseUri = null,
                        dcqlQuery = calcDcqlMdoc(
                            docType = docType,
                            claims = claims,
                            zkSystemSpecs = zkSystemSpecs,
                            issuerIdentifiers = issuerIdentifiers,
                            keyBindingRequired = keyBindingRequired,
                        ),
                        jsonTransactionData = jsonTransactionData,
                        clientMetadata = clientMetadata,
                        responseEncryptionKeyId = responseEncryptionKeyId,
                        expectedOrigins = expectedOrigins,
                        responseEncryptionAlg = responseEncryptionAlg,
                    )
                )
            }

            "org-iso-mdoc" -> {
                if (responseEncryptionKey == null) {
                    throw IllegalArgumentException("Response encryption is mandatory for org-iso-mdoc")
                }
                require(responseEncryptionKey is EcPublicKey) {
                    "org-iso-mdoc requires an EcPublicKey for response encryption"
                }
                val encryptionInfo = buildCborArray {
                    add("dcapi")
                    addCborMap {
                        put("nonce", nonce)
                        put("recipientPublicKey", responseEncryptionKey.toCoseKey().toDataItem())
                    }
                }
                val base64EncryptionInfo = Cbor.encode(encryptionInfo).toBase64Url()
                val dcapiInfo = buildCborArray {
                    add(base64EncryptionInfo)
                    add(origin)
                }
                val dcapiInfoDigest = Crypto.digest(Algorithm.SHA256, Cbor.encode(dcapiInfo))
                val sessionTranscript = buildCborArray {
                    add(Simple.NULL) // DeviceEngagementBytes
                    add(Simple.NULL) // EReaderKeyBytes
                    addCborArray {
                        add("dcapi")
                        add(dcapiInfoDigest)
                    }
                }
                val itemsToRequest = mutableMapOf<String, MutableMap<String, Boolean>>()
                for (claim in claims) {
                    itemsToRequest.getOrPut(claim.namespaceName) { mutableMapOf() }
                        .put(claim.dataElementName, claim.intentToRetain)
                }

                val zkRequest = if (zkSystemSpecs.isNotEmpty()) {
                    ZkRequest(
                        systemSpecs = zkSystemSpecs,
                        zkRequired = false
                    )
                } else {
                    null
                }
                val isVersion10 = deviceRequestVersion != null && deviceRequestVersion.mdocVersionCompareTo("1.1") < 0
                val readerKey = if (isVersion10) verifierIdentities.firstOrNull()?.key else null
                val encodedDeviceRequest = Cbor.encode(buildDeviceRequest(
                    sessionTranscript = sessionTranscript,
                    version = deviceRequestVersion,
                    deviceRequestInfo = if (isVersion10) null else DeviceRequestInfo.fromValues(
                        useCases = listOf(UseCase(
                            mandatory = true,
                            documentSets = listOf(
                                DocumentSet(
                                    docRequestIds = listOf(0)
                                )
                            ),
                            purposeHints = emptyMap()
                        ))
                    )
                ) {
                    addDocRequest(
                        docType = docType,
                        nameSpaces = itemsToRequest,
                        docRequestInfo = if (isVersion10) {
                            if (docRequestOtherInfo.isNotEmpty()) {
                                DocRequestInfo(
                                    otherInfo = docRequestOtherInfo
                                )
                            } else {
                                null
                            }
                        } else {
                            DocRequestInfo(
                                zkRequest = zkRequest,
                                docFormat = docFormat,
                                dataElementIdentifierMapping = dataElementIdentifierMapping,
                                transactionData = cborTransactionData,
                                otherInfo = docRequestOtherInfo,
                                issuerIdentifiers = issuerIdentifiers,
                                nonKeyBoundSupported = if (!keyBindingRequired && zkRequest == null) {
                                    true
                                } else {
                                    null
                                },
                            )
                        },
                        readerKey = readerKey
                    )
                    if (!isVersion10) {
                        verifierIdentities.forEach { readerIdentity ->
                            addReaderAuthAll(readerKey = readerIdentity.key)
                        }
                    }
                }.toDataItem())
                val base64DeviceRequest = encodedDeviceRequest.toBase64Url()
                putJsonObject("data") {
                    put("deviceRequest", base64DeviceRequest)
                    put("encryptionInfo", base64EncryptionInfo)
                }
            }

            else -> throw IllegalArgumentException("Unsupported exchange protocol $exchangeProtocol")
        }
    }

    /**
     * Utility function to generate a W3C Digital Credentials API request for requesting a single SD-JWT credential.
     *
     * The request can be expressed for multiple exchange protocols simultaneously, for example OpenID4VP 1.0 and
     * ISO/IEC 18013:2025 Annex C.
     *
     * The following exchange protocols are supported by this function
     * - org-iso-mdoc
     * - openid4vp-v1-signed
     * - openid4vp-v1-multisigned
     * - openid4vp-v1-unsigned
     *
     * This can be used on the server-side to generate the request. The resulting [JsonObject] can be serialized
     * to a string using [Json.encodeToString] and sent to the browser or requesting app which can pass it to
     * `navigator.credentials.get()` or its native Credential Manager implementation.
     *
     * @param exchangeProtocols a list of W3C Exchange Protocol strings to generate requests for. The order of
     *   requests in the resulting JSON will match the order in this list.
     * @param vct the Verifiable Credential Types to request, e.g. "urn:eudi:pid:1".
     * @param claims the claims to request.
     * @param nonce the nonce to use. For OpenID4VP, this will be base64url-encoded without padding. For mdoc-api
     *   this will be used as is.
     * @param origin the origin to use.
     * @param responseEncryptionKey the key to encrypt the response against or `null` to not encrypt the response.
     *   Note that in some protocols encryption of the response is mandatory and this will throw [IllegalArgumentException]
     *   if this is `null` for such protocols
     * @param verifierIdentities a list of verifier identities used to sign the request; empty list
     *  for unsigned request
     * @param jsonTransactionData JSON-formatted transaction data, *before* base64url encoding,
     *   see OpenID4VP 1.0 section 8.4.
     * @param cborTransactionData transaction data encoded for use in requestInfo map in ISO 18013-5.
     * @param issuerIdentifiers optional list of issuer Authority Key Identifiers to match against.
     * @param deviceRequestVersion the version to use or `null` to automatically determine which
     *   version to use.
     * @param keyBindingRequired whether cryptographic key binding is required.
     * @param clientMetadata optional OpenID4VP `client_metadata` configuration.
     * @param responseEncryptionKeyId optional JWK `kid` for [responseEncryptionKey] in OpenID4VP.
     * @param expectedOrigins optional list of caller origins for `expected_origins` in signed
     *   OpenID4VP DC API requests.
     * @param responseEncryptionAlg optional OpenID4VP JWE `alg` algorithm ([Algorithm.ECDH_ES] or
     *   a JOSE-HPKE algorithm) when [responseEncryptionKey] is provided; defaults to
     *   [Algorithm.ECDH_ES] for EC keys.
     * @return a [JsonObject] with the request.
     */
    @Throws(CancellationException::class)
    suspend fun generateDcRequestSdJwt(
        exchangeProtocols: List<String>,
        vct: List<String>,
        claims: List<JsonRequestedClaim>,
        nonce: ByteString,
        origin: String,
        responseEncryptionKey: PublicKey?,
        verifierIdentities: List<VerifierIdentity>,
        jsonTransactionData: List<String> = emptyList(),
        cborTransactionData: TransactionsInfo? = null,
        issuerIdentifiers: List<ByteString> = emptyList(),
        deviceRequestVersion: String? = null,
        keyBindingRequired: Boolean = true,
        clientMetadata: OpenID4VPClientMetadata? = null,
        responseEncryptionKeyId: String? = null,
        expectedOrigins: List<String>? = null,
        responseEncryptionAlg: Algorithm? = null,
    ): JsonObject {
        val requests = exchangeProtocols.map { exchangeProtocol ->
            buildJsonObject {
                put("protocol", exchangeProtocol)
                when (exchangeProtocol) {
                    "org-iso-mdoc" -> {
                        // TODO: 18013-5 request protocol only supports requesting a single VCT right now
                        require(vct.size == 1) { "Only a single VCT is supported right now" }
                        val docType = vct.first()

                        val mapping = mutableMapOf<String, JsonArray>()
                        val mdocClaims = claims.map { jsonRequestedClaim ->
                            val flattenedPath = jsonRequestedClaim.claimPath.joinToString(separator = "_") { it.jsonPrimitive.content }
                            val dataElementName = "sdjwtvc_$flattenedPath"
                            mapping[dataElementName] = JsonArray(jsonRequestedClaim.claimPath)
                            MdocRequestedClaim(
                                docType = docType,
                                namespaceName = "_",
                                dataElementName = dataElementName,
                                intentToRetain = false,  // TODO: maybe have caller pass a value
                            )
                        }
                        put(
                            "data",
                            generateSingleRequest(
                                exchangeProtocol = exchangeProtocol,
                                docType = docType,
                                claims = mdocClaims,
                                docFormat = "dc+sd-jwt",
                                dataElementIdentifierMapping = mapping,
                                nonce = nonce,
                                origin = origin,
                                responseEncryptionKey = responseEncryptionKey,
                                verifierIdentities = verifierIdentities,
                                zkSystemSpecs = emptyList(),
                                cborTransactionData = cborTransactionData,
                                jsonTransactionData = jsonTransactionData,
                                docRequestOtherInfo = emptyMap(),
                                issuerIdentifiers = issuerIdentifiers,
                                deviceRequestVersion = deviceRequestVersion,
                                keyBindingRequired = keyBindingRequired,
                                expectedOrigins = expectedOrigins,
                            )["data"] as JsonObject
                        )
                    }
                    "openid4vp-v1-unsigned",
                    "openid4vp-v1-signed",
                    "openid4vp-v1-multisigned" -> {
                        validateOpenId4VpExchangeProtocolIdentities(exchangeProtocol, verifierIdentities)
                        put(
                            "data",
                            OpenID4VP.generateRequest(
                                origin = origin,
                                nonce = nonce.toBase64Url(),
                                responseEncryptionKey = responseEncryptionKey,
                                verifierIdentities = verifierIdentities,
                                responseMode = OpenID4VP.ResponseMode.DC_API,
                                responseUri = null,
                                dcqlQuery = calcDcqlSdJwt(
                                    vct = vct,
                                    claims = claims,
                                    issuerIdentifiers = issuerIdentifiers,
                                    keyBindingRequired = keyBindingRequired,
                                ),
                                jsonTransactionData = jsonTransactionData,
                                clientMetadata = clientMetadata,
                                responseEncryptionKeyId = responseEncryptionKeyId,
                                expectedOrigins = expectedOrigins,
                                responseEncryptionAlg = responseEncryptionAlg,
                            )
                        )
                    }
                    else -> throw IllegalArgumentException("Unsupported exchange protocol $exchangeProtocol")
                }
            }
        }
        return buildJsonObject {
            put("requests", JsonArray(requests))
        }
    }

    private fun calcDcqlMdoc(
        docType: String,
        claims: List<MdocRequestedClaim>,
        zkSystemSpecs: List<ZkSystemSpec>,
        issuerIdentifiers: List<ByteString> = emptyList(),
        keyBindingRequired: Boolean = true,
    ) = buildJsonObject {
        putJsonArray("credentials") {
            addJsonObject {
                put("id", JsonPrimitive("cred1"))
                if (zkSystemSpecs.isNotEmpty()) {
                    put("format", JsonPrimitive("mso_mdoc_zk"))
                } else {
                    put("format", JsonPrimitive("mso_mdoc"))
                    if (!keyBindingRequired) {
                        put("require_cryptographic_holder_binding", JsonPrimitive(false))
                    }
                }
                putJsonObject("meta") {
                    put("doctype_value", JsonPrimitive(docType))
                    if (zkSystemSpecs.isNotEmpty()) {
                        putJsonArray("zk_system_type") {
                            for (spec in zkSystemSpecs) {
                                addJsonObject {
                                    put("system", spec.system)
                                    put("id", spec.id)
                                    spec.params.forEach { param ->
                                        put(param.key, param.value.toJson())
                                    }
                                }
                            }
                        }
                    }
                }
                if (issuerIdentifiers.isNotEmpty()) {
                    putJsonArray("trusted_authorities") {
                        addJsonObject {
                            put("type", "aki")
                            putJsonArray("values") {
                                issuerIdentifiers.forEach { aki ->
                                    add(JsonPrimitive(aki.toBase64Url()))
                                }
                            }
                        }
                    }
                }
                putJsonArray("claims") {
                    for (claim in claims) {
                        addJsonObject {
                            putJsonArray("path") {
                                add(JsonPrimitive(claim.namespaceName))
                                add(JsonPrimitive(claim.dataElementName))
                            }
                            put("intent_to_retain", JsonPrimitive(claim.intentToRetain))
                        }
                    }
                }
            }
        }
    }

    private fun calcDcqlSdJwt(
        vct: List<String>,
        claims: List<JsonRequestedClaim>,
        issuerIdentifiers: List<ByteString> = emptyList(),
        keyBindingRequired: Boolean = true,
    ) = buildJsonObject {
        putJsonArray("credentials") {
            addJsonObject {
                put("id", JsonPrimitive("cred1"))
                put("format", JsonPrimitive("dc+sd-jwt"))
                if (!keyBindingRequired) {
                    put("require_cryptographic_holder_binding", JsonPrimitive(false))
                }
                putJsonObject("meta") {
                    put(
                        "vct_values",
                        buildJsonArray {
                            vct.forEach {
                                add(it)
                            }
                        }
                    )
                }
                if (issuerIdentifiers.isNotEmpty()) {
                    putJsonArray("trusted_authorities") {
                        addJsonObject {
                            put("type", "aki")
                            putJsonArray("values") {
                                issuerIdentifiers.forEach { aki ->
                                    add(JsonPrimitive(aki.toBase64Url()))
                                }
                            }
                        }
                    }
                }
                putJsonArray("claims") {
                    for (claim in claims) {
                        addJsonObject {
                            putJsonArray("path") {
                                claim.claimPath.forEach {
                                    add(it)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Injects `trusted_authorities` with the provided [issuerIdentifiers] into each credential in [dcql]
     * that does not already have `trusted_authorities`.
     *
     * @param dcql the DCQL query object to inject issuer identifiers into.
     * @param issuerIdentifiers the list of Authority Key Identifiers to inject.
     * @return the updated DCQL query object with `trusted_authorities` included.
     */
    fun injectIssuerIdentifiersIntoDcql(
        dcql: JsonObject,
        issuerIdentifiers: List<ByteString>
    ): JsonObject {
        if (issuerIdentifiers.isEmpty()) return dcql
        val credentialsArray = dcql["credentials"]?.jsonArray ?: return dcql
        val newCredentials = buildJsonArray {
            for (cred in credentialsArray) {
                val credObj = cred.jsonObject
                if (credObj.containsKey("trusted_authorities")) {
                    add(credObj)
                } else {
                    addJsonObject {
                        for ((k, v) in credObj) {
                            put(k, v)
                        }
                        putJsonArray("trusted_authorities") {
                            addJsonObject {
                                put("type", "aki")
                                putJsonArray("values") {
                                    issuerIdentifiers.forEach { aki ->
                                        add(JsonPrimitive(aki.toBase64Url()))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return buildJsonObject {
            for ((k, v) in dcql) {
                if (k == "credentials") {
                    put("credentials", newCredentials)
                } else {
                    put(k, v)
                }
            }
        }
    }

    /**
     * Injects `"multiple": true` into each credential in a DCQL query if [multiple] is `true` and
     * the credential does not already specify `"multiple"`.
     *
     * @param dcql the DCQL query.
     * @param multiple whether to inject `"multiple": true`.
     * @return the updated DCQL query, or [dcql] unchanged if [multiple] is `false`.
     */
    fun injectMultipleIntoDcql(
        dcql: JsonObject,
        multiple: Boolean
    ): JsonObject {
        if (!multiple) {
            return dcql
        }
        val credentialsArray = dcql["credentials"]?.jsonArray ?: return dcql
        val newCredentials = buildJsonArray {
            for (cred in credentialsArray) {
                val credObj = cred.jsonObject
                if (credObj.containsKey("multiple")) {
                    add(credObj)
                } else {
                    addJsonObject {
                        for ((k, v) in credObj) {
                            put(k, v)
                        }
                        put("multiple", true)
                    }
                }
            }
        }
        return buildJsonObject {
            for ((k, v) in dcql) {
                if (k == "credentials") {
                    put("credentials", newCredentials)
                } else {
                    put(k, v)
                }
            }
        }
    }

    /**
     * Decrypts a W3C Digital Credentials response.
     *
     * @param response the W3C Digital Credentials API response.
     * @param nonce the nonce.
     * @param origin the origin.
     * @param responseEncryptionKey the response encryption or `null` if the response isn't encrypted.
     * @param maxDecompressedSize maximum allowed size in bytes for a compressed JWE response
     *   payload (`zip=DEF`). Defaults to [JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE].
     * @param clientMetadata optional request [OpenID4VPClientMetadata] used to enforce allowed
     *   JWE `enc` algorithms and expected `kid`.
     * @param requireApv if `true`, requires `ECDH-ES` encrypted OpenID4VP JWE responses to include
     *   an `apv` protected header matching [nonce] (JOSE-HPKE responses authenticate [origin] and
     *   [nonce] via OpenID4VP 1.1 Section 8.3.1 `session_info` instead).
     * @param expectedState optional expected OpenID4VP `state` parameter; when non-null, requires
     *   the response's `state` to match exactly.
     * @param expectedAlg optional explicit OpenID4VP JWE `alg` override ([Algorithm.ECDH_ES] or a
     *   JOSE-HPKE algorithm) when [clientMetadata] omits `jwks` or to pin a specific algorithm.
     * @return a [OpenID4VPDcResponse] or [MdocApiDcResponse] with the cleartext response.
     * @throws OpenID4VPErrorResponseException if the wallet returned an OpenID4VP 1.0 Section 8.5
     *   error response.
     * @throws IllegalStateException if [responseEncryptionKey] is `null` for an encrypted `org-iso-mdoc`
     *   response or an OpenID4VP response envelope is invalid.
     * @throws IllegalArgumentException if the exchange protocol is unsupported or the response payload is
     *   malformed.
     */
    suspend fun decryptDcResponse(
        response: JsonObject,
        nonce: ByteString,
        origin: String,
        responseEncryptionKey: AsymmetricKey?,
        maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
        clientMetadata: OpenID4VPClientMetadata? = null,
        requireApv: Boolean = false,
        expectedState: String? = null,
        expectedAlg: Algorithm? = null,
    ): DcResponse {
        when (val exchangeProtocol = response["protocol"]!!.jsonPrimitive.content) {
            "openid4vp-v1-signed",
            "openid4vp-v1-multisigned",
            "openid4vp-v1-unsigned" -> {
                val dataObj = response["data"]!!.jsonObject
                val nonceStr = nonce.toBase64Url()
                val parsed = AuthorizationResponse.parseDcApiDataInternal(
                    data = dataObj,
                    responseEncryptionKey = responseEncryptionKey,
                    expectedNonce = nonceStr,
                    clientMetadata = clientMetadata,
                    expectedState = expectedState,
                    rejectUnexpectedState = false,
                    maxDecompressedSize = maxDecompressedSize,
                    requireApv = requireApv,
                    defaultAllowedEncAlgorithms = null,
                    envelopeError = { msg -> throw IllegalStateException(msg) },
                    mutualExclusionError = { msg -> throw IllegalStateException(msg) },
                    vpTokenTypeError = { msg -> throw IllegalStateException(msg) },
                    unexpectedResponseError = { msg -> throw IllegalStateException(msg) },
                    origin = origin,
                    expectedAlg = expectedAlg,
                )
                val success = when (parsed) {
                    is AuthorizationResponse.Error -> throw parsed.toException()
                    is AuthorizationResponse.Success -> parsed
                }
                val effectiveEncAlg = expectedAlg ?: clientMetadata
                    ?.takeIf { it.jwks.isNotEmpty() }
                    ?.let { meta ->
                        responseEncryptionKey?.publicKey?.let { pk ->
                            meta.findEncryptionKey(pk)?.algorithm
                        }
                    }
                val sessionTranscript = computeOpenID4VPSessionTranscript(
                    requestorId = origin,
                    nonce = nonceStr,
                    responseEncryptionKey = responseEncryptionKey?.publicKey,
                    responseUri = null,
                    responseEncryptionAlg = effectiveEncAlg,
                )
                Logger.dCbor(TAG, "sessionTranscript", sessionTranscript)
                return OpenID4VPDcResponse(
                    vpToken = success.vpToken.toJson(),
                    sessionTranscript = sessionTranscript,
                    state = success.state,
                )
            }

            "org-iso-mdoc" -> {
                if (responseEncryptionKey == null) {
                    throw IllegalStateException("Response is encryption but no key was provided for decryption")
                }
                val encryptionInfo = buildCborArray {
                    add("dcapi")
                    addCborMap {
                        put("nonce", nonce)
                        put("recipientPublicKey", responseEncryptionKey.publicKey.toCoseKey().toDataItem())
                    }
                }
                val base64EncryptionInfo = Cbor.encode(encryptionInfo).toBase64Url()
                val dcapiInfo = buildCborArray {
                    add(base64EncryptionInfo)
                    add(origin)
                }
                val dcapiInfoDigest = Crypto.digest(Algorithm.SHA256, Cbor.encode(dcapiInfo))
                val sessionTranscript = buildCborArray {
                    add(Simple.NULL) // DeviceEngagementBytes
                    add(Simple.NULL) // EReaderKeyBytes
                    addCborArray {
                        add("dcapi")
                        add(dcapiInfoDigest)
                    }
                }
                val encryptedResponseBase64 = response["data"]!!.jsonObject["response"]!!.jsonPrimitive.content
                val array = Cbor.decode(encryptedResponseBase64.fromBase64Url()).asArray
                if (array[0].asTstr != "dcapi") {
                    throw IllegalArgumentException("Excepted dcapi as first array element")
                }
                val encryptionParameters = array[1].asMap
                val enc = encryptionParameters[Tstr("enc")]!!.asBstr
                val ciphertext = encryptionParameters[Tstr("cipherText")]!!.asBstr
                val decrypter = Hpke.getDecrypter(
                    cipherSuite = Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
                    receiverPrivateKey = responseEncryptionKey,
                    encapsulatedKey = enc,
                    info = Cbor.encode(sessionTranscript),
                )
                val encodedDeviceResponse = decrypter.decrypt(
                    ciphertext = ciphertext,
                    aad = ByteString(),
                )
                return MdocApiDcResponse(
                    deviceResponse = Cbor.decode(encodedDeviceResponse),
                    sessionTranscript = sessionTranscript
                )
            }

            else -> throw IllegalArgumentException("Unsupported exchange protocol $exchangeProtocol")
        }
    }

    /**
     * Generates [VerifiedPresentation] from an OpenID4VP response.
     *
     * @param now the current time.
     * @param vpToken the `vp_token` according to OpenID4VP 1.0.
     * @param sessionTranscript the ISO mdoc `SessionTranscript` CBOR, required if there are any
     *  ISO mdoc credentials were presented.
     * @param nonce the nonce used in the request.
     * @param documentTypeRepository a [DocumentTypeRepository] or `null`.
     * @param zkSystemRepository a [ZkSystemRepository] used for verifying ZKP proofs or `null`.
     * @param transactionDataMap maps credential id in the query to the list of transactions
     *  for that credential
     * @param queryData maps credential id in the query to information about the credential query
     *  in the request.
     * @param expectedAudience the expected Key Binding JWT `aud` claim value, or `null` when
     *   [expectedAudiences] is used instead.
     * @param dcqlQuery the parsed [DcqlQuery] from the request to enforce claim and credential-set
     *  constraints.
     * @param vpFormatsSupported optional [OpenID4VPVpFormatsSupported] from `client_metadata`
     *   used to enforce allowed presentation formats and signing algorithms (for `mso_mdoc_zk`,
     *   `issuerauth_alg_values` validates the leaf document-signing key in `msoX5chain` and
     *   `deviceauth_alg_values` fails closed if configured).
     * @param expectedAudiences optional set of allowed Key Binding JWT `aud` claim values (e.g.
     *   derived from multi-origin `expected_origins`). Specify at most one of [expectedAudience]
     *   or [expectedAudiences].
     * @param delegation whether an SD-JWT credential may be returned as a Delegated SD-JWT
     *   (`dSD-JWT` or `dSD-JWT+KB`, see `draft-ietf-oauth-delegate-sd-jwt`), and what kinds of
     *   one are accepted; `null` (the default) refuses delegation, see [verifySdJwtPresentation].
     *   A non-`null` policy applies to **every** SD-JWT credential query in the response, not
     *   only queries whose transaction data holds a delegating type — check
     *   [JsonVerifiedPresentation.delegation] on each returned presentation if delegation is
     *   expected only for some of them.
     * @return a list of [VerifiedPresentation], one for each credential in the response.
     * @throws IllegalStateException if [vpToken] is invalid or presentation verification fails.
     */
    suspend fun verifyOpenID4VPResponse(
        now: Instant,
        vpToken: JsonObject,
        sessionTranscript: DataItem?,
        nonce: String,
        documentTypeRepository: DocumentTypeRepository?,
        zkSystemRepository: ZkSystemRepository?,
        transactionDataMap: Map<String, List<TransactionData<*>>> = emptyMap(),
        queryData: Map<String, QueryData>,
        expectedAudience: String?,
        dcqlQuery: DcqlQuery,
        vpFormatsSupported: OpenID4VPVpFormatsSupported? = null,
        expectedAudiences: Set<String>? = null,
        delegation: DelegationPolicy? = null,
    ): List<VerifiedPresentation> {
        val parsedVpToken = try {
            VpToken.fromJson(vpToken)
        } catch (e: IllegalArgumentException) {
            throw IllegalStateException(e.message ?: "Invalid vp_token", e)
        }
        return parsedVpToken.verifyInternal(
            now = now,
            sessionTranscript = sessionTranscript,
            nonce = nonce,
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            transactionDataMap = transactionDataMap,
            queryData = queryData,
            expectedAudience = expectedAudience,
            dcqlQuery = dcqlQuery,
            vpFormatsSupported = vpFormatsSupported,
            expectedAudiences = expectedAudiences,
            delegation = delegation,
        )
    }

    /**
     * Generates [VerifiedPresentation] from an SD-JWT / SD-JWT+KB presentation.
     *
     * Verifies the issuer JWT `typ` header (`dc+sd-jwt`, `vc+sd-jwt`, `application/dc+sd-jwt`,
     * or `application/vc+sd-jwt`), validates the `x5c` certificate chain at [now] (including
     * leaf `DIGITAL_SIGNATURE` key usage when `keyUsage` is present), verifies the issuer SD-JWT
     * and Key Binding JWT signatures (enforcing [nonce], [expectedAudience] / [expectedAudiences],
     * KB-JWT `iat` drift, credential `nbf`/`exp`, allowed signing algorithms, and transaction data
     * hashes against requested `hashAlgorithms` allowlists).
     *
     * Callers remain responsible for trust-anchor verification (e.g., via `TrustManagerInterface`),
     * certificate/credential revocation checks, and profile-specific `iss`/SAN policies.
     *
     * @param compactSerialization the compact serialization of the SD-JWT or SD-JWT+KB.
     * @param nonce the nonce used in the request.
     * @param documentTypeRepository a [DocumentTypeRepository] or `null`.
     * @param transactionData transaction data associated with the credential query.
     * @param identifier optional VP token credential query identifier.
     * @param now the time at which to evaluate credential, certificate chain, and KB-JWT validity.
     * @param expectedAudience the expected KB-JWT `aud` claim value, or `null` when
     *   [expectedAudiences] is supplied (if both are `null`, key-bound presentations fail closed).
     * @param keyBindingRequired whether a Key Binding JWT is required even if the
     *  credential does not contain a `cnf` claim.
     * @param docRequestIds optional list of `DocRequest` indices satisfied by this presentation.
     * @param allowedSdJwtAlgorithms optional allowlist of JOSE `alg` values permitted for the
     *   issuer-signed SD-JWT.
     * @param allowedKbJwtAlgorithms optional allowlist of JOSE `alg` values permitted for the
     *   Key Binding JWT.
     * @param expectedAudiences optional set of allowed KB-JWT `aud` claim values. Specify at most
     *   one of [expectedAudience] or [expectedAudiences].
     * @param delegation whether a Delegated SD-JWT (`dSD-JWT` or `dSD-JWT+KB`, see
     *   `draft-ietf-oauth-delegate-sd-jwt`) is accepted, and what kinds of one. If `null`
     *   (default), such a presentation is refused. If non-`null`, it is verified with
     *   [DelegatedSdJwt.verify] and the result is available in
     *   [JsonVerifiedPresentation.delegation].
     * @return a [VerifiedPresentation] instance.
     * @throws IllegalStateException if presentation verification fails (for example, unexpected delegated
     *   SD-JWT, missing or disallowed Key Binding JWT, unsupported algorithm, or invalid signature or
     *   certificate chain).
     */
    suspend fun verifySdJwtPresentation(
        compactSerialization: String,
        nonce: String,
        documentTypeRepository: DocumentTypeRepository?,
        transactionData: List<TransactionData<*>>,
        identifier: String? = null,
        now: Instant = Clock.System.now(),
        expectedAudience: String?,
        keyBindingRequired: Boolean = true,
        docRequestIds: List<Int>? = null,
        allowedSdJwtAlgorithms: List<String>? = null,
        allowedKbJwtAlgorithms: List<String>? = null,
        expectedAudiences: Set<String>? = null,
        delegation: DelegationPolicy? = null,
    ): VerifiedPresentation {
        require(expectedAudience == null || expectedAudiences == null) {
            "Specify at most one of expectedAudience or expectedAudiences"
        }
        val resolvedAudiences = expectedAudiences ?: expectedAudience?.let { setOf(it) }
        if (compactSerialization.contains("~~")) {
            check(delegation != null) {
                "Delegated SD-JWT presentation was not expected; pass a DelegationPolicy to accept one"
            }
            return verifyDelegatedSdJwtPresentation(
                delegatedSdJwt = DelegatedSdJwt.fromCompactSerialization(compactSerialization),
                nonce = nonce,
                documentTypeRepository = documentTypeRepository,
                transactionData = transactionData,
                identifier = identifier,
                now = now,
                resolvedAudiences = resolvedAudiences,
                docRequestIds = docRequestIds,
                allowedSdJwtAlgorithms = allowedSdJwtAlgorithms,
                allowedKbJwtAlgorithms = allowedKbJwtAlgorithms,
                delegation = delegation,
            )
        }
        val (sdJwt, sdJwtKb) = if (compactSerialization.endsWith("~")) {
            Pair(SdJwt.fromCompactSerialization(compactSerialization), null)
        } else {
            val sdJwtKb = SdJwtKb.fromCompactSerialization(compactSerialization)
            Pair(sdJwtKb.sdJwt, sdJwtKb)
        }

        if (sdJwtKb == null) {
            if (sdJwt.jwtBody.containsKey("cnf")) {
                throw IllegalStateException("`cnf` claim present in SD-JWT, but no Key Binding JWT was provided")
            }
            if (keyBindingRequired) {
                throw IllegalStateException(
                    "Key binding is required, but no Key Binding JWT was provided"
                )
            }
            if (transactionData.isNotEmpty()) {
                throw IllegalStateException(
                    "Transaction data is not supported with keyless SD-JWT VC"
                )
            }
        }

        val issuerCertChain = validateSdJwtVcHeaderAndCertChain(sdJwt = sdJwt, atTime = now)
        val issuerPublicKey = issuerCertChain.certificates.first().publicKey
        if (allowedSdJwtAlgorithms != null) {
            val issuerAlg = (sdJwt.jwtHeader["alg"] as? JsonPrimitive)
                ?.takeIf { it.isString }?.content
                ?: throw IllegalStateException("Missing or invalid 'alg' header in SD-JWT")
            if (!OpenID4VPVpFormatsSupported.matchesJoseAlgorithm(
                    wireAlg = issuerAlg,
                    publicKey = issuerPublicKey,
                    allowedAlgs = allowedSdJwtAlgorithms,
                )
            ) {
                throw IllegalStateException(
                    "SD-JWT issuer algorithm '$issuerAlg' is not in allowed sd-jwt_alg_values " +
                        "$allowedSdJwtAlgorithms"
                )
            }
        }
        if (sdJwtKb != null && allowedKbJwtAlgorithms != null) {
            val kbAlg = (sdJwtKb.jwtHeader["alg"] as? JsonPrimitive)
                ?.takeIf { it.isString }?.content
                ?: throw IllegalStateException("Missing or invalid 'alg' header in KB-JWT")
            val kbKey = sdJwt.kbKey
                ?: throw IllegalStateException("SD-JWT does not contain a key-binding key in 'cnf'")
            if (!OpenID4VPVpFormatsSupported.matchesJoseAlgorithm(
                    wireAlg = kbAlg,
                    publicKey = kbKey,
                    allowedAlgs = allowedKbJwtAlgorithms,
                )
            ) {
                throw IllegalStateException(
                    "KB-JWT algorithm '$kbAlg' is not in allowed kb-jwt_alg_values $allowedKbJwtAlgorithms"
                )
            }
        }
        val processedPayload = if (sdJwtKb != null) {
            sdJwtKb.verify(
                issuerKey = issuerPublicKey,
                checkNonce = { nonceInCredential -> nonceInCredential == nonce },
                checkAudience = { audienceInCredential ->
                    resolvedAudiences != null && audienceInCredential in resolvedAudiences
                },
                checkCreationTime = { creationTime ->
                    val drift = (now - creationTime).absoluteValue
                    drift < 5.minutes
                },
                transactionData = transactionData
            )
        } else {
            sdJwt.verify(
                issuerKey = issuerPublicKey
            )
        }
        if (sdJwtKb == null && processedPayload.containsKey("cnf")) {
            throw IllegalStateException("`cnf` claim present in SD-JWT, but no Key Binding JWT was provided")
        }

        return buildJsonVerifiedPresentation(
            issuerCertChain = issuerCertChain,
            processedPayload = processedPayload,
            revocationStatus = sdJwt.revocationStatus,
            holderBody = sdJwtKb?.jwtBody,
            delegation = null,
            documentTypeRepository = documentTypeRepository,
            transactionData = transactionData,
            identifier = identifier,
            now = now,
            docRequestIds = docRequestIds,
        )
    }

    /**
     * Checks that a signed segment's `alg` header is in an allowlist of JOSE algorithms, against
     * the public key that signed it.
     */
    private fun checkAlgInAllowlist(
        alg: String,
        signerKey: PublicKey,
        allowedAlgorithms: List<String>,
        segmentName: String,
    ) {
        if (!OpenID4VPVpFormatsSupported.matchesJoseAlgorithm(
                wireAlg = alg,
                publicKey = signerKey,
                allowedAlgs = allowedAlgorithms,
            )
        ) {
            throw IllegalStateException(
                "$segmentName algorithm '$alg' is not in allowed kb-jwt_alg_values " +
                    "$allowedAlgorithms"
            )
        }
    }

    /**
     * Verifies a Delegated SD-JWT (`dSD-JWT` or `dSD-JWT+KB`) and generates the
     * [VerifiedPresentation] for it.
     *
     * Open delegation and several mandates in the final hop are accepted only if the caller's
     * [DelegationPolicy] says so.
     */
    private suspend fun verifyDelegatedSdJwtPresentation(
        delegatedSdJwt: DelegatedSdJwt,
        nonce: String,
        documentTypeRepository: DocumentTypeRepository?,
        transactionData: List<TransactionData<*>>,
        identifier: String?,
        now: Instant,
        resolvedAudiences: Set<String>?,
        docRequestIds: List<Int>?,
        allowedSdJwtAlgorithms: List<String>?,
        allowedKbJwtAlgorithms: List<String>?,
        delegation: DelegationPolicy,
    ): VerifiedPresentation {
        val rootSdJwt = delegatedSdJwt.rootSdJwt
        val issuerCertChain = validateSdJwtVcHeaderAndCertChain(sdJwt = rootSdJwt, atTime = now)
        val issuerPublicKey = issuerCertChain.certificates.first().publicKey
        if (allowedSdJwtAlgorithms != null) {
            val issuerAlg = (rootSdJwt.jwtHeader["alg"] as? JsonPrimitive)
                ?.takeIf { it.isString }?.content
                ?: throw IllegalStateException("Missing or invalid 'alg' header in SD-JWT")
            if (!OpenID4VPVpFormatsSupported.matchesJoseAlgorithm(
                    wireAlg = issuerAlg,
                    publicKey = issuerPublicKey,
                    allowedAlgs = allowedSdJwtAlgorithms,
                )
            ) {
                throw IllegalStateException(
                    "SD-JWT issuer algorithm '$issuerAlg' is not in allowed sd-jwt_alg_values " +
                        "$allowedSdJwtAlgorithms"
                )
            }
        }
        val verified = delegatedSdJwt.verify(
            issuerKey = issuerPublicKey,
            checkNonce = { nonceInCredential -> nonceInCredential == nonce },
            checkAudience = { audienceInCredential ->
                resolvedAudiences != null && audienceInCredential in resolvedAudiences
            },
            checkCreationTime = { creationTime ->
                val drift = (now - creationTime).absoluteValue
                drift < 5.minutes
            },
            transactionData = transactionData,
            allowOpenDelegation = delegation.allowOpenDelegation,
            allowMultipleDelegatePayloads = delegation.allowMultipleDelegatePayloads,
            // The `kb-jwt_alg_values` allowlist is enforced on every key-binding segment,
            // against the exact key that signs it as the chain resolves the key: a hop's `cnf`
            // is disclosed in its `delegate_payload`, not at the top level of its body, so the
            // keys cannot be read off the hops directly.
            checkKbAlg = allowedKbJwtAlgorithms?.let { allowedAlgorithms ->
                { alg, signerKey, segmentName ->
                    checkAlgInAllowlist(alg, signerKey, allowedAlgorithms, segmentName)
                }
            },
        )
        return buildJsonVerifiedPresentation(
            issuerCertChain = issuerCertChain,
            processedPayload = verified.rootPayload,
            revocationStatus = rootSdJwt.revocationStatus,
            // The holder's signed claims are in the final KB-JWT if there is one, else in the
            // final KB-SD-JWT.
            holderBody = verified.keyBindingBody ?: delegatedSdJwt.delegations.last().jwtBody,
            delegation = verified,
            documentTypeRepository = documentTypeRepository,
            transactionData = transactionData,
            identifier = identifier,
            now = now,
            docRequestIds = docRequestIds,
        )
    }

    /**
     * Generates a [JsonVerifiedPresentation] from an already verified SD-JWT presentation.
     *
     * @param processedPayload the processed payload of the issuer-signed SD-JWT.
     * @param revocationStatus the revocation status of the issuer-signed SD-JWT, which is the root
     *  of a delegation.
     * @param holderBody the claims signed by the holder (the body of the KB-JWT, or of the final
     *  KB-SD-JWT of a delegation) or `null` if the presentation is not key bound.
     * @param delegation the verified delegation chain or `null` if it is not a delegation.
     */
    private suspend fun buildJsonVerifiedPresentation(
        issuerCertChain: X509CertChain,
        processedPayload: JsonObject,
        revocationStatus: RevocationStatus?,
        holderBody: JsonObject?,
        delegation: VerifiedDelegatedSdJwt?,
        documentTypeRepository: DocumentTypeRepository?,
        transactionData: List<TransactionData<*>>,
        identifier: String?,
        now: Instant,
        docRequestIds: List<Int>?,
    ): JsonVerifiedPresentation {
        val vct = processedPayload["vct"]!!.jsonPrimitive.content
        val validFrom = processedPayload["nbf"]?.toNumericDateInstant("nbf")
        val validUntil = processedPayload["exp"]?.toNumericDateInstant("exp")
        val signedAt = processedPayload["iat"]?.toNumericDateInstant("iat")
        if (validFrom != null && now < validFrom) {
            throw IllegalStateException("SD-JWT is not yet valid")
        }
        if (validUntil != null && now >= validUntil) {
            throw IllegalStateException("SD-JWT is not valid anymore")
        }
        val dt = documentTypeRepository?.getDocumentTypeForJson(vct)

        val claims = mutableListOf<JsonClaim>()
        for ((claimName, claimValue) in processedPayload) {
            val jsonAttr = dt?.jsonDocumentType?.getDocumentAttribute(claimName)
            claims.add(JsonClaim(
                displayName = jsonAttr?.displayName ?: claimName,
                attribute = jsonAttr,
                vct = vct,
                claimPath = JsonArray(listOf(JsonPrimitive(claimName))),
                value = claimValue
            ))
        }

        val transactionResults = if (transactionData.isEmpty() || holderBody == null) {
            null
        } else {
            buildMap<String, JsonElement> {
                for (transaction in transactionData) {
                    val responseClaims = holderBody[transaction.type.kbJwtResponseClaimName]?.jsonObject ?: emptyMap()
                    transaction.verifySdJwtResponse(responseClaims)
                    holderBody[transaction.type.kbJwtResponseClaimName]?.let {
                        put(transaction.type.identifier, it)
                    }
                }
            }
        }

        val deviceSignedClaims = mutableListOf<JsonClaim>()
        if (holderBody != null) {
            for ((claimName, claimValue) in holderBody) {
                val jsonAttr = dt?.jsonDocumentType?.getDocumentAttribute(claimName)
                // TODO: should we pass claims that we know were transaction results? Right now
                //  we pass everything.
                // KB-JWT claims are signed by the holder, not the issuer.
                deviceSignedClaims.add(JsonClaim(
                    displayName = jsonAttr?.displayName ?: claimName,
                    attribute = jsonAttr,
                    vct = vct,
                    claimPath = JsonArray(listOf(JsonPrimitive(claimName))),
                    value = claimValue
                ))
            }
        }

        return JsonVerifiedPresentation(
            documentSignerCertChain = issuerCertChain,
            issuerSignedClaims = claims,
            deviceSignedClaims = deviceSignedClaims,
            zkpUsed = false,
            validFrom = validFrom,
            validUntil = validUntil,
            signedAt = signedAt,
            expectedUpdate = null,  // Not defined for SD-JWT
            vct = vct,
            transactionResponses = transactionResults,
            vpTokenIdentifier = identifier,
            transactionData = transactionData,
            revocationStatus = revocationStatus,
            docRequestIds = docRequestIds,
            keyBound = holderBody != null,
            delegation = delegation,
        )
    }

    /**
     * Generates [VerifiedPresentation] from an ISO 18013-5 response.
     *
     * Note that this method does not check X.509 CRL/OCSP revocation on issuer certificate chains
     * or MSO/status-list credential revocation via [VerifiedPresentation.revocationStatus]; the
     * caller is expected to check issuer trust, certificate revocation, and credential revocation
     * status separately when required.
     *
     * @param now the current time.
     * @param deviceResponse the `DeviceResponse` CBOR.
     * @param sessionTranscript the ISO mdoc `SessionTranscript` CBOR.
     * @param eReaderKey the ephemeral reader key, if 18013-5 session encryption is used.
     * @param documentTypeRepository a [DocumentTypeRepository] or `null`.
     * @param zkSystemRepository a [ZkSystemRepository] used for verifying ZKP proofs or `null`.
     * @param request request that produced this response, required if the response contains
     *  `dc+sd-jwt` `OtherDocument`s or if transaction data was sent in the request.
     * @param delegation whether an SD-JWT VC in an `OtherDocument` may be a Delegated SD-JWT
     *  (`draft-ietf-oauth-delegate-sd-jwt`), and what kinds of one are accepted; `null` (the
     *  default) refuses delegation, see [verifySdJwtPresentation]. A non-`null` policy applies
     *  to every `dc+sd-jwt` document in the response, not only ones answering a delegating
     *  type — check [JsonVerifiedPresentation.delegation] on each returned presentation if
     *  delegation is expected only for some of them.
     * @return a list of [VerifiedPresentation], one for each document in the response.
     * @throws IllegalStateException if `deviceResponse` status is not [DeviceResponse.STATUS_OK],
     *   contains unexpected encrypted documents, fails cryptographic verification, or does not satisfy
     *   [request].
     */
    suspend fun verifyMdocDeviceResponse(
        now: Instant,
        deviceResponse: DataItem,
        sessionTranscript: DataItem,
        eReaderKey: AsymmetricKey?,
        documentTypeRepository: DocumentTypeRepository?,
        zkSystemRepository: ZkSystemRepository?,
        request: DeviceRequest?,
        delegation: DelegationPolicy? = null,
    ): List<VerifiedPresentation> {
        val deviceResponse = DeviceResponse.fromDataItem(deviceResponse)
        if (deviceResponse.status != DeviceResponse.STATUS_OK) {
            throw IllegalStateException(
                "DeviceResponse status is ${deviceResponse.status}, expected ${DeviceResponse.STATUS_OK}"
            )
        }
        deviceResponse.verify(
            sessionTranscript = sessionTranscript,
            eReaderKey = eReaderKey,
            deviceRequest = request,
            documentTypeRepository = documentTypeRepository,
            atTime = now,
            delegation = delegation,
        )
        val presentations = createVerifiedPresentationList(
            now = now,
            deviceResponse = deviceResponse,
            sessionTranscript = sessionTranscript,
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            request = request,
            delegation = delegation,
        )
        if (request != null) {
            checkDeviceRequestSatisfied(
                request = request,
                presentations = presentations,
                documentTypeRepository = documentTypeRepository,
                requireDocRequestIds = deviceResponse.version.mdocVersionCompareTo("1.1") >= 0,
            )
        }
        return presentations
    }

    /**
     * Generates [VerifiedPresentation] from an ISO 18013-5 response.
     *
     * Note that this method does not check X.509 CRL/OCSP revocation on issuer certificate chains
     * or MSO/status-list credential revocation via [VerifiedPresentation.revocationStatus]; the
     * caller is expected to check issuer trust, certificate revocation, and credential revocation
     * status separately when required.
     *
     * @param now the current time.
     * @param deviceResponse the `DeviceResponse` CBOR.
     * @param sessionTranscript the ISO mdoc `SessionTranscript` CBOR.
     * @param documentTypeRepository a [DocumentTypeRepository] or `null`.
     * @param zkSystemRepository a [ZkSystemRepository] used for verifying ZKP proofs or `null`.
     * @return a list of [VerifiedPresentation], one for each document in the response.
     */
    internal suspend fun verifySingleDocMdocDeviceResponse(
        now: Instant,
        deviceResponse: DataItem,
        sessionTranscript: DataItem,
        documentTypeRepository: DocumentTypeRepository?,
        zkSystemRepository: ZkSystemRepository?,
        transactionData: List<TransactionData<*>>,
        vpTokenIdentifier: String,
        keyBindingRequired: Boolean = true,
        mdocFormat: OpenID4VPVpFormatsSupported.MsoMdocFormat? = null,
    ): List<VerifiedPresentation> {
        val deviceResponse = DeviceResponse.fromDataItem(deviceResponse)
        if (deviceResponse.status != DeviceResponse.STATUS_OK) {
            throw IllegalStateException(
                "DeviceResponse status is ${deviceResponse.status}, expected ${DeviceResponse.STATUS_OK}"
            )
        }
        mdocFormat?.let { deviceResponse.checkSingleDocVpFormat(it) }
        deviceResponse.verifySingleDoc(
            sessionTranscript = sessionTranscript,
            transactionData = transactionData,
            atTime = now,
            keyBindingRequired = keyBindingRequired,
        )
        return createVerifiedPresentationList(
            now = now,
            deviceResponse = deviceResponse,
            sessionTranscript = sessionTranscript,
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            vpTokenIdentifier = vpTokenIdentifier
        )
    }

    private fun checkDeviceRequestSatisfied(
        request: DeviceRequest,
        presentations: List<VerifiedPresentation>,
        documentTypeRepository: DocumentTypeRepository?,
        requireDocRequestIds: Boolean = false,
    ) {
        val counts = IntArray(request.docRequests.size)
        val unassignedMatchingIndices = mutableListOf<List<Int>>()

        for (presentation in presentations) {
            val explicitIds = presentation.docRequestIds
            if (explicitIds != null) {
                if (explicitIds.isEmpty() || explicitIds.distinct().size != explicitIds.size) {
                    throw IllegalStateException("Invalid docRequestIds $explicitIds in VerifiedPresentation")
                }
                for (reqIndex in explicitIds) {
                    if (reqIndex !in request.docRequests.indices) {
                        throw IllegalStateException("Invalid docRequestId $reqIndex in VerifiedPresentation")
                    }
                    if (!presentationMatchesDocRequest(presentation, reqIndex, request, documentTypeRepository)) {
                        throw IllegalStateException(
                            "Presented credential does not satisfy declared DocRequest at index $reqIndex"
                        )
                    }
                    val allowMultiple = request.docRequests[reqIndex].docRequestInfo?.uniqueDocSetRequired == false
                    if (!allowMultiple && counts[reqIndex] >= 1) {
                        throw IllegalStateException("DeviceResponse does not satisfy DeviceRequest constraints")
                    }
                    counts[reqIndex] += 1
                }
            } else {
                if (requireDocRequestIds) {
                    throw IllegalStateException(
                        "Missing mandatory 'docRequestIds' in VerifiedPresentation for DeviceResponse version '1.1'"
                    )
                }
                val indices = request.docRequests.indices.filter { reqIndex ->
                    presentationMatchesDocRequest(presentation, reqIndex, request, documentTypeRepository)
                }
                if (indices.isEmpty()) {
                    throw IllegalStateException(
                        "Presented credential does not satisfy any requested DocRequest in DeviceRequest"
                    )
                }
                unassignedMatchingIndices.add(indices)
            }
        }

        fun areUseCasesSatisfied(): Boolean {
            val useCases = request.deviceRequestInfo?.useCases
            if (useCases.isNullOrEmpty()) {
                return counts.all { it >= 1 }
            }
            fun isUseCaseSatisfied(useCase: UseCase): Boolean =
                useCase.documentSets.any { docSet ->
                    docSet.docRequestIds.all { reqId -> reqId in counts.indices && counts[reqId] >= 1 }
                }
            return useCases.all { !it.mandatory || isUseCaseSatisfied(it) } &&
                useCases.any { isUseCaseSatisfied(it) }
        }

        fun assign(presIndex: Int): Boolean {
            if (presIndex == unassignedMatchingIndices.size) {
                return areUseCasesSatisfied()
            }
            for (reqIndex in unassignedMatchingIndices[presIndex]) {
                val allowMultiple = request.docRequests[reqIndex].docRequestInfo?.uniqueDocSetRequired == false
                if (!allowMultiple && counts[reqIndex] >= 1) {
                    continue
                }
                counts[reqIndex] += 1
                if (assign(presIndex + 1)) {
                    return true
                }
                counts[reqIndex] -= 1
            }
            return false
        }

        if (!assign(0)) {
            throw IllegalStateException("DeviceResponse does not satisfy DeviceRequest constraints")
        }
    }

    private fun presentationMatchesDocRequest(
        presentation: VerifiedPresentation,
        reqIndex: Int,
        request: DeviceRequest,
        documentTypeRepository: DocumentTypeRepository?,
    ): Boolean {
        val req = request.docRequests[reqIndex]
        if (!presentation.keyBound && !req.allowsKeyless(request)) {
            return false
        }
        val docFormat = req.docRequestInfo?.docFormat ?: "mso_mdoc"
        when (docFormat) {
            "dc+sd-jwt" -> {
                if (presentation !is JsonVerifiedPresentation) {
                    return false
                }
                val isAllowedAlias = documentTypeRepository?.vctMatches(presentation.vct, req.docType) == true &&
                    request.docRequests.none {
                        it.docRequestInfo?.docFormat == "dc+sd-jwt" && it.docType == presentation.vct
                    }
                if (presentation.vct != req.docType && !isAllowedAlias) {
                    return false
                }
                val candidateClaims = presentation.issuerSignedClaims
                fun hasElement(namespace: String, elementName: String): Boolean {
                    if (namespace == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                        return presentation.transactionData.any { it.type.identifier == elementName }
                    }
                    if (namespace != "_") {
                        return false
                    }
                    val path = req.docRequestInfo?.dataElementIdentifierMapping?.get(elementName)
                        ?: JsonArray(listOf(JsonPrimitive(elementName)))
                    val requestedClaim = JsonRequestedClaim(
                        vctValues = listOf(presentation.vct),
                        claimPath = path,
                    )
                    return candidateClaims.findMatchingClaim(requestedClaim) != null
                }
                for ((namespace, dataElements) in req.nameSpaces) {
                    if (namespace == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                        continue
                    }
                    for ((elementName, _) in dataElements) {
                        if (hasElement(namespace, elementName)) {
                            continue
                        }
                        val alternatives = req.docRequestInfo?.alternativeDataElements?.find {
                            it.requestedElement.namespace == namespace &&
                                it.requestedElement.dataElement == elementName
                        }
                        val altSatisfied = alternatives?.alternativeElementSets?.any { altSet ->
                            altSet.all { hasElement(it.namespace, it.dataElement) }
                        } == true
                        if (!altSatisfied) {
                            return false
                        }
                    }
                }
                return true
            }

            "mso_mdoc", "mso_mdoc_zk" -> {
                if (presentation !is MdocVerifiedPresentation || presentation.docType != req.docType) {
                    return false
                }
                if (!presentation.keyBound && presentation.docType == "org.iso.18013.5.1.mDL") {
                    return false
                }
                val zkRequest = req.docRequestInfo?.zkRequest
                if (presentation.zkpUsed) {
                    if (zkRequest == null || zkRequest.systemSpecs.none { it.id == presentation.zkSystemSpecId }) {
                        return false
                    }
                } else {
                    if (docFormat == "mso_mdoc_zk" || zkRequest?.zkRequired == true) {
                        return false
                    }
                }
                val candidateClaims = presentation.issuerSignedClaims + presentation.deviceSignedClaims
                fun hasElement(namespace: String, elementName: String): Boolean {
                    if (namespace == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                        return presentation.transactionData.any { it.type.identifier == elementName }
                    }
                    if (isMdlAgeOverElement(presentation.docType, namespace, elementName)) {
                        return presentation.issuerSignedClaims.any { claim ->
                            if (claim.namespaceName != MDL_NAMESPACE) return@any false
                            val boolValue = claim.value.asBooleanOrNull() ?: return@any false
                            isValidMdlAgeOverSubstitution(elementName, claim.dataElementName, boolValue)
                        }
                    }
                    val requestedClaim = MdocRequestedClaim(
                        docType = presentation.docType,
                        namespaceName = namespace,
                        dataElementName = elementName,
                        intentToRetain = false,
                    )
                    return candidateClaims.findMatchingClaim(requestedClaim) != null
                }
                var mdlAgeOverChecked = 0
                for ((namespace, dataElements) in req.nameSpaces) {
                    if (namespace == ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                        continue
                    }
                    for ((elementName, _) in dataElements) {
                        if (isMdlAgeOverElement(presentation.docType, namespace, elementName)) {
                            if (mdlAgeOverChecked >= MAX_MDL_AGE_OVER_ELEMENTS) {
                                continue
                            }
                            mdlAgeOverChecked++
                        }
                        if (hasElement(namespace, elementName)) {
                            continue
                        }
                        val alternatives = req.docRequestInfo?.alternativeDataElements?.find {
                            it.requestedElement.namespace == namespace &&
                                it.requestedElement.dataElement == elementName
                        }
                        val altSatisfied = alternatives?.alternativeElementSets?.any { altSet ->
                            altSet.all { hasElement(it.namespace, it.dataElement) }
                        } == true
                        if (!altSatisfied) {
                            return false
                        }
                    }
                }
                return true
            }

            else -> return false
        }
    }

    private suspend fun createVerifiedPresentationList(
        now: Instant,
        deviceResponse: DeviceResponse,
        sessionTranscript: DataItem,
        documentTypeRepository: DocumentTypeRepository?,
        zkSystemRepository: ZkSystemRepository?,
        vpTokenIdentifier: String? = null,
        request: DeviceRequest? = null,
        delegation: DelegationPolicy? = null,
    ): List<VerifiedPresentation> {
        if (deviceResponse.encryptedDocuments.isNotEmpty()) {
            throw IllegalStateException("Unexpected encryptedDocuments in DeviceResponse")
        }
        val verifiedPresentations = mutableListOf<VerifiedPresentation>()
        for (document in deviceResponse.documents) {
            val transactionResponses = document.transactionResponse
            val dt = documentTypeRepository?.getDocumentTypeForMdoc(document.docType)
            val issuerSignedClaims = mutableListOf<MdocClaim>()
            document.issuerNamespaces.data.forEach { (namespaceName, issuerSignedItemsMap) ->
                issuerSignedItemsMap.forEach { (dataElementName, issuerSignedItem) ->
                    val mdocAttr = dt?.mdocDocumentType?.namespaces?.get(namespaceName)?.dataElements?.get(dataElementName)
                    issuerSignedClaims.add(
                        MdocClaim(
                            displayName = mdocAttr?.attribute?.displayName ?: dataElementName,
                            attribute = mdocAttr?.attribute,
                            docType = document.docType,
                            namespaceName = namespaceName,
                            dataElementName = dataElementName,
                            value = issuerSignedItem.dataElementValue,
                        )
                    )
                }
            }

            val deviceSignedClaims = mutableListOf<MdocClaim>()
            document.deviceNamespaces.data.forEach { (namespaceName, dataElementsMap) ->
                dataElementsMap.forEach { (dataElementName, dataElementValue) ->
                    val mdocAttr = dt?.mdocDocumentType?.namespaces?.get(namespaceName)?.dataElements?.get(dataElementName)
                    deviceSignedClaims.add(
                        MdocClaim(
                            displayName = mdocAttr?.attribute?.displayName ?: dataElementName,
                            attribute = mdocAttr?.attribute,
                            docType = document.docType,
                            namespaceName = namespaceName,
                            dataElementName = dataElementName,
                            value = dataElementValue
                        )
                    )
                }
            }
            verifiedPresentations.add(
                MdocVerifiedPresentation(
                    documentSignerCertChain = document.issuerCertChain,
                    issuerSignedClaims = issuerSignedClaims,
                    deviceSignedClaims = deviceSignedClaims,
                    zkpUsed = false,
                    validFrom = document.mso.validFrom,
                    validUntil = document.mso.validUntil,
                    expectedUpdate = document.mso.expectedUpdate,
                    signedAt = document.mso.signedAt,
                    docType = document.docType,
                    transactionResponses = transactionResponses.ifEmpty { null },
                    vpTokenIdentifier = vpTokenIdentifier,
                    transactionData = document.transactionData,
                    revocationStatus = document.mso.revocationStatus,
                    docRequestIds = document.docRequestIds,
                    keyBound = document.deviceAuth != null,
                )
            )
        }
        for (zkDocument in deviceResponse.zkDocuments) {
            if ((now - zkDocument.documentData.timestamp).absoluteValue > 5.minutes) {
                throw ProofVerificationFailureException(
                    "ZK document timestamp ${zkDocument.documentData.timestamp} is outside allowed 5m drift from $now"
                )
            }
            val msoX5chain = zkDocument.documentData.msoX5chain
                ?: throw IllegalStateException("Expected x5chain for the issuer")
            if (msoX5chain.certificates.isEmpty()) {
                throw IllegalStateException("ZK document msoX5chain must not be empty")
            }
            try {
                msoX5chain.validate(validateValidity = false, validateCaValidity = false)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException("ZK document msoX5chain validation failed", e)
            }
            val dsCert = msoX5chain.certificates.first()
            if (X509KeyUsage.DIGITAL_SIGNATURE !in dsCert.keyUsage) {
                throw IllegalStateException("DS certificate in ZK document does not have digitalSignature key usage")
            }
            if (zkDocument.documentData.docType == "org.iso.18013.5.1.mDL") {
                if (OID.ISO_18013_5_MDL_DS.oid !in dsCert.extendedKeyUsage) {
                    throw IllegalStateException("mDL DS certificate in ZK document is missing mDL DS Extended Key Usage")
                }
                val mdlElements = zkDocument.documentData.issuerSigned["org.iso.18013.5.1"].orEmpty() +
                    zkDocument.documentData.deviceSigned["org.iso.18013.5.1"].orEmpty()
                mdlElements["issuing_country"]?.let { countryItem ->
                    val issuingCountry = countryItem.asTstr
                    if (dsCert.subject.countryName == null || issuingCountry != dsCert.subject.countryName) {
                        throw IllegalStateException(
                            "mDL issuing_country '$issuingCountry' does not match DS certificate countryName '${dsCert.subject.countryName}'"
                        )
                    }
                }
                mdlElements["issuing_jurisdiction"]?.let { jurisdictionItem ->
                    val issuingJurisdiction = jurisdictionItem.asTstr
                    val dsState = dsCert.subject.stateOrProvinceName
                    if (dsState != null && issuingJurisdiction != dsState) {
                        throw IllegalStateException(
                            "mDL issuing_jurisdiction '$issuingJurisdiction' does not match DS certificate stateOrProvinceName '$dsState'"
                        )
                    }
                }
            }
            val requestZkSystemSpec = request?.docRequests
                ?.mapNotNull { it.docRequestInfo?.zkRequest }
                ?.flatMap { it.systemSpecs }
                ?.find { it.id == zkDocument.documentData.zkSystemSpecId }
            val zkSystemSpec = requestZkSystemSpec ?: zkSystemRepository?.getAllZkSystemSpecs()?.find {
                it.id == zkDocument.documentData.zkSystemSpecId
            } ?: throw IllegalStateException("Zk System '${zkDocument.documentData.zkSystemSpecId}' was not found.")
            zkSystemRepository?.lookup(zkSystemSpec.system)
                ?.verifyProof(
                    zkDocument = zkDocument,
                    zkSystemSpec = zkSystemSpec,
                    sessionTranscript = sessionTranscript,
                    atTime = now,
                )
                ?: throw IllegalStateException("Zk System '${zkSystemSpec.system}' was not found.")

            val dt = documentTypeRepository?.getDocumentTypeForMdoc(zkDocument.documentData.docType)

            val issuerSignedClaims = mutableListOf<MdocClaim>()
            for ((namespaceName, dataElements) in zkDocument.documentData.issuerSigned) {
                for ((dataElementName, value) in dataElements) {
                    val mdocAttr = dt?.mdocDocumentType?.namespaces?.get(namespaceName)?.dataElements?.get(dataElementName)
                    issuerSignedClaims.add(
                        MdocClaim(
                            displayName = mdocAttr?.attribute?.displayName ?: dataElementName,
                            attribute = mdocAttr?.attribute,
                            docType = zkDocument.documentData.docType,
                            namespaceName = namespaceName,
                            dataElementName = dataElementName,
                            value = value,
                        )
                    )
                }
            }

            val deviceSignedClaims = mutableListOf<MdocClaim>()
            for ((namespaceName, dataElements) in zkDocument.documentData.deviceSigned) {
                for ((dataElementName, value) in dataElements) {
                    val mdocAttr = dt?.mdocDocumentType?.namespaces?.get(namespaceName)?.dataElements?.get(dataElementName)
                    deviceSignedClaims.add(
                        MdocClaim(
                            displayName = mdocAttr?.attribute?.displayName ?: dataElementName,
                            attribute = mdocAttr?.attribute,
                            docType = zkDocument.documentData.docType,
                            namespaceName = namespaceName,
                            dataElementName = dataElementName,
                            value = value
                        )
                    )
                }
            }

            verifiedPresentations.add(
                MdocVerifiedPresentation(
                    documentSignerCertChain = zkDocument.documentData.msoX5chain,
                    issuerSignedClaims = issuerSignedClaims,
                    deviceSignedClaims = deviceSignedClaims,
                    zkpUsed = true,
                    validFrom = null,
                    validUntil = null,
                    expectedUpdate = null,
                    signedAt = null,
                    docType = zkDocument.documentData.docType,
                    transactionResponses = null,
                    vpTokenIdentifier = vpTokenIdentifier,
                    transactionData = listOf(),  // No transactions for ZKP
                    zkSystemSpecId = zkDocument.documentData.zkSystemSpecId,
                    docRequestIds = zkDocument.docRequestIds,
                )
            )
        }

        for (document in deviceResponse.otherDocuments) {
            if (document.docFormat != "dc+sd-jwt") {
                throw IllegalStateException("Unsupported OtherDocument format '${document.docFormat}'")
            }
            // A delegation was verified where the document was — DeviceResponse.verify() for
            // a document in the clear, EncryptedDocuments.decrypt() for an encrypted one —
            // and the result is kept on the document: build the presentation from it,
            // without verifying the delegation again. A transaction type's verifier hook
            // may carry state (a replay guard, say), and a second verification would refuse
            // every valid presentation.
            val verifiedDelegation = document.verifiedDelegation
            if (verifiedDelegation != null) {
                verifiedPresentations.add(
                    buildJsonVerifiedPresentation(
                        issuerCertChain = verifiedDelegation.issuerCertChain,
                        processedPayload = verifiedDelegation.verified.rootPayload,
                        revocationStatus = verifiedDelegation.revocationStatus,
                        // The holder's signed claims are in the final KB-JWT if there is
                        // one, else in the final KB-SD-JWT.
                        holderBody = verifiedDelegation.verified.keyBindingBody
                            ?: verifiedDelegation.verified.delegations.last().kbSdJwt.jwtBody,
                        delegation = verifiedDelegation.verified,
                        documentTypeRepository = documentTypeRepository,
                        transactionData = document.transactionData,
                        identifier = null,
                        now = now,
                        docRequestIds = document.docRequestIds,
                    )
                )
                continue
            }
            val sdJwtKbCompactSerialization = document.decompressData().decodeToString()

            val sessionTranscriptBytes = Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(sessionTranscript))
            )
            val nonce = Crypto.digest(Algorithm.SHA256, Cbor.encode(sessionTranscriptBytes))

            // TODO: the ordinary (non-delegated) path still verifies here; we want this
            //  routine (createVerifiedPresentationList) to just extract the data, rather
            //  than deal with all verification details (including transactions), like we
            //  do for mdoc and zkp, we will need to split verifySdJwtPresentation into
            //  verification and and data extraction for this
            verifiedPresentations.add(
                verifySdJwtPresentation(
                    compactSerialization = sdJwtKbCompactSerialization,
                    nonce = nonce.toBase64Url(),
                    documentTypeRepository = documentTypeRepository,
                    transactionData = document.transactionData,
                    now = now,
                    expectedAudience = document.expectedAudience,
                    keyBindingRequired = document.keyBindingRequired,
                    docRequestIds = document.docRequestIds,
                    delegation = delegation,
                )
            )
        }

        return verifiedPresentations
    }

    /**
     * Makes a request for credential presentation using
     * [W3C Digital Credentials API](https://www.w3.org/TR/digital-credentials)
     *
     * Single DC request can contain sections for several protocols, the response always
     * comes using only one of the requested protocols.
     *
     * @param requestTypes list of request types that should be created; multiple requests can
     *  be created and sent, typically only one of these requests will be responded to
     * @param dcql DCQL representation of the request, this gives the list of needed credentials
     *   and which claims are needed from each credential
     * @param verifierIdentities a list of verifier identities used to sign the request; empty list
     *  for unsigned request
     * @param origin protocol and authority of the server that makes the request (e.g.
     *   `https://example.com:8000`) or an appropriate platform-specific origin for
     *   app-to-app requests
     * @param transactionData transaction data in OpenID4VP JSON format
     *   (before Base64Url encoding), note that credentialId uses credential ids used in DCQL
     * @param nonce nonce to use, for OpenID4VP it will be Base64Url encoded
     * @param encryptResponse true if response must be encrypted
     * @param responseUri optional `response_uri` for `OPENID4VP_URI_SCHEME` (`direct_post` response
     *   endpoint); required when [VerificationSession.RequestType.OPENID4VP_URI_SCHEME] is requested.
     * @param documentTypeRepository repository that contains all transaction types for
     *   transaction data that are used in the request; if no transaction data is used it can
     *   be `null`
     * @param deviceEngagement ISO 18013-5 device engagement data
     * @param handover ISO 18013-5 handover data
     * @param eReaderKey optional ephemeral reader private key for ISO 18013-5 proximity requests;
     *   required when [VerificationSession.RequestType.ISO_18013_PROXIMITY] is requested.
     * @param state optional state parameter for OpenID4VP protocol
     * @param uniqueDocSetRequired whether `uniqueDocSetRequired` is set on ISO 18013-5 requests
     * @param multiple whether `multiple` is set on OpenID4VP DCQL requests
     * @param deviceRequestVersion the version to use for ISO 18013-5 `DeviceRequest`, or `null` to
     *   automatically determine which version to use
     * @param clientMetadata optional OpenID4VP `client_metadata` configuration (`jwks` must be empty
     *   since this method generates the response encryption key)
     * @param responseEncryptionKeyId optional JWK `kid` for the generated response encryption key
     * @param responseEncryptionKeyCurve elliptic curve for the generated response encryption key
     *   when [responseEncryptionAlg] is [Algorithm.ECDH_ES] (must support key agreement; defaults
     *   to [EcCurve.P256]). Ignored when [responseEncryptionAlg] is a JOSE-HPKE algorithm, whose
     *   KEM determines the key type and curve.
     * @param expectedOrigins optional list of caller origins for `expected_origins` on signed
     *   `DC_OPENID4VP` requests (defaults to `listOf(origin)` when `null`)
     * @param responseEncryptionAlg JWE `alg` algorithm for OpenID4VP response encryption
     *   ([Algorithm.ECDH_ES] or a supported JOSE-HPKE algorithm; defaults to [Algorithm.ECDH_ES]).
     *   Only applies to OpenID4VP requests; `DC_ISO_18013` always uses P-256 HPKE.
     * @return a pair of the DC request and the session that is needed to process the response
     *  to that request
     * @throws IllegalArgumentException if any request type configuration, algorithm, curve, origin,
     *   `expectedOrigins`, `verifierIdentities`, `responseUri`, or `clientMetadata` is invalid or
     *   incompatible.
     */
    suspend fun generateVerificationSessionForDcql(
        requestTypes: Collection<VerificationSession.RequestType>,
        dcql: String,
        verifierIdentities: List<VerifierIdentity> = listOf(),
        origin: String? = null,
        transactionData: List<String>? = null,
        nonce: ByteString = ByteString(Crypto.secureRandom.nextBytes(18)),
        encryptResponse: Boolean = true,
        responseUri: String? = null,
        documentTypeRepository: DocumentTypeRepository? = null,
        deviceEngagement: ByteString? = null,
        handover: DataItem? = null,
        eReaderKey: EcPrivateKey? = null,
        state: String? = null,
        uniqueDocSetRequired: Boolean = true,
        multiple: Boolean = false,
        deviceRequestVersion: String? = null,
        clientMetadata: OpenID4VPClientMetadata? = null,
        responseEncryptionKeyId: String? = null,
        responseEncryptionKeyCurve: EcCurve = EcCurve.P256,
        expectedOrigins: List<String>? = null,
        responseEncryptionAlg: Algorithm = Algorithm.ECDH_ES,
    ): VerificationSession {
        require(responseEncryptionAlg == Algorithm.ECDH_ES || responseEncryptionAlg.isJoseHpke) {
            "Unsupported responseEncryptionAlg $responseEncryptionAlg (expected ECDH-ES or JOSE-HPKE)"
        }
        val hasOpenId4VpRequest = VerificationSession.RequestType.DC_OPENID4VP in requestTypes ||
            VerificationSession.RequestType.OPENID4VP_URI_SCHEME in requestTypes
        if (responseEncryptionAlg == Algorithm.ECDH_ES) {
            require(responseEncryptionKeyCurve.supportsKeyAgreement) {
                "responseEncryptionKeyCurve $responseEncryptionKeyCurve does not support key agreement"
            }
            require(
                responseEncryptionKeyCurve == EcCurve.P256 ||
                    VerificationSession.RequestType.DC_ISO_18013 !in requestTypes
            ) {
                "DC_ISO_18013 requires EcCurve.P256 for response encryption"
            }
        } else if (encryptResponse) {
            require(hasOpenId4VpRequest) {
                "responseEncryptionAlg $responseEncryptionAlg is only supported for OpenID4VP requests"
            }
            require(responseEncryptionAlg in JsonWebEncryption.supportedHpkeAlgorithms()) {
                "JOSE-HPKE algorithm ${responseEncryptionAlg.joseAlgorithmIdentifier} is not supported on this platform"
            }
        }
        require(clientMetadata == null || clientMetadata.jwks.isEmpty()) {
            "clientMetadata.jwks must be empty because generateVerificationSessionForDcql " +
                "generates the response encryption key"
        }
        if (expectedOrigins != null) {
            require(VerificationSession.RequestType.DC_OPENID4VP in requestTypes) {
                "expectedOrigins requires VerificationSession.RequestType.DC_OPENID4VP"
            }
            require(verifierIdentities.isNotEmpty()) {
                "expectedOrigins is only supported for signed DC_OPENID4VP requests"
            }
            if (origin != null) {
                require(origin in expectedOrigins) {
                    "origin '$origin' must be included in expectedOrigins"
                }
            }
        }
        val openId4VpEncryptionPrivateKey: PrivateKey? = if (!encryptResponse) {
            null
        } else if (responseEncryptionAlg == Algorithm.ECDH_ES) {
            Crypto.createEcPrivateKey(responseEncryptionKeyCurve)
        } else {
            val kem = responseEncryptionAlg.hpkeCipherSuite!!.kem
            when {
                kem.curve != null -> Crypto.createEcPrivateKey(kem.curve)
                kem.kemAlgorithm?.isMlKem == true -> Crypto.createMlKemPrivateKey(kem.kemAlgorithm)
                kem.kemAlgorithm?.isHybridKem == true -> Crypto.createHybridKemPrivateKey(kem.kemAlgorithm)
                else -> throw IllegalArgumentException("Unsupported JOSE-HPKE KEM $kem")
            }
        }
        val iso18013EncryptionPrivateKey: EcPrivateKey? = if (
            !encryptResponse || VerificationSession.RequestType.DC_ISO_18013 !in requestTypes
        ) {
            null
        } else if (responseEncryptionAlg == Algorithm.ECDH_ES) {
            openId4VpEncryptionPrivateKey as EcPrivateKey
        } else {
            Crypto.createEcPrivateKey(EcCurve.P256)
        }
        val dcqlJson = Json.parseToJsonElementBounded(dcql).jsonObject
        val openIDDcqlJson = injectMultipleIntoDcql(dcqlJson, multiple)
        val iso18013DcqlJson = injectMultipleIntoDcql(dcqlJson, !uniqueDocSetRequired)
        val nonceStr = nonce.toBase64Url()

        val docRequestTransactions = if (transactionData.isNullOrEmpty()) {
            null
        } else {
            lazy {
                documentTypeRepository!!.parseJsonTransactions(transactionData.map {
                    it.encodeToByteString().toBase64Url()
                }).mapValues { (_, transactionData) ->
                    TransactionsInfo(
                        data = transactionData.associate { data ->
                            data.type.iso18013RequestInfoIdentifier to data.serializeIso18013Request()
                        }
                    )
                }
            }
        }

        suspend fun createOpenIDRequest(
            responseMode: OpenID4VP.ResponseMode,
            responseUri: String? = null,
            verifierIdentities: List<VerifierIdentity>,
            requestExpectedOrigins: List<String>? = null,
        ): String = OpenID4VP.generateRequest(
            dcqlQuery = openIDDcqlJson,
            jsonTransactionData = transactionData ?: emptyList(),
            nonce = nonceStr,
            state = state,
            origin = when (responseMode) {
                OpenID4VP.ResponseMode.DIRECT_POST -> origin ?: ""
                OpenID4VP.ResponseMode.DC_API -> origin
                    ?: throw IllegalArgumentException("'origin' is required for OpenID4VP")
            },
            responseEncryptionKey = openId4VpEncryptionPrivateKey?.publicKey,
            verifierIdentities = verifierIdentities,
            responseMode = responseMode,
            responseUri = responseUri,
            clientMetadata = clientMetadata,
            responseEncryptionKeyId = responseEncryptionKeyId,
            expectedOrigins = requestExpectedOrigins,
            responseEncryptionAlg = if (openId4VpEncryptionPrivateKey != null) responseEncryptionAlg else null,
        ).toString()

        val isVersion10 =
            deviceRequestVersion != null && deviceRequestVersion.mdocVersionCompareTo("1.1") < 0
        suspend fun createIso18013Request(
            sessionTranscript: DataItem
        ): DataItem = buildDeviceRequestFromDcql(
            sessionTranscript = sessionTranscript,
            dcql = if (isVersion10) dcqlJson else iso18013DcqlJson,
            transactions = docRequestTransactions?.value ?: emptyMap(),
            version = deviceRequestVersion,
        ) {
            if (isVersion10) {
                verifierIdentities.firstOrNull()?.let { signDocRequests(readerKey = it.key) }
            } else {
                verifierIdentities.forEach { addReaderAuthAll(readerKey = it.key) }
            }
        }.toDataItem()

        val requests = requestTypes.map { requestType ->
            when (requestType) {
                VerificationSession.RequestType.DC_OPENID4VP ->
                    VerificationSession.DcOpenID4VPRequest(
                        requestorId = origin
                            ?: throw IllegalArgumentException("'origin' is required for DC API"),
                        responseEncryptionKey = openId4VpEncryptionPrivateKey,
                        openID4VPRequest = createOpenIDRequest(
                            responseMode = OpenID4VP.ResponseMode.DC_API,
                            verifierIdentities = verifierIdentities,
                            requestExpectedOrigins = expectedOrigins,
                        )
                    )

                VerificationSession.RequestType.OPENID4VP_URI_SCHEME -> {
                    require(verifierIdentities.isNotEmpty()) {
                        "verifierIdentities must not be empty for OPENID4VP_URI_SCHEME"
                    }
                    VerificationSession.OpenID4VPUriSchemeRequest(
                        requestorId = verifierIdentities.first().clientId
                            ?: throw IllegalArgumentException("clientId is required for OPENID4VP_URI_SCHEME"),
                        responseEncryptionKey = openId4VpEncryptionPrivateKey,
                        openID4VPRequest = createOpenIDRequest(
                            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                            responseUri = responseUri
                                ?: throw IllegalArgumentException("responseUri must be specified"),
                            verifierIdentities = verifierIdentities.subList(0, 1)
                        )
                    )
                }

                VerificationSession.RequestType.DC_ISO_18013 -> {
                    if (iso18013EncryptionPrivateKey == null) {
                        throw IllegalArgumentException("encryptResponse must be true")
                    }
                    val encryptionInfo = buildCborArray {
                        add("dcapi")
                        addCborMap {
                            put("nonce", nonce)
                            put("recipientPublicKey", iso18013EncryptionPrivateKey.publicKey.toCoseKey().toDataItem())
                        }
                    }
                    VerificationSession.DcIso18013Request(
                        origin = origin
                            ?: throw IllegalArgumentException("'origin' is required for DC API"),
                        responseEncryptionKey = iso18013EncryptionPrivateKey,
                        deviceRequest = createIso18013Request(
                            sessionTranscript = dcSessionTranscript(
                                encryptionInfo,
                                origin
                            )
                        ),
                        encryptionInfo = encryptionInfo
                    )
                }

                VerificationSession.RequestType.ISO_18013_PROXIMITY -> {
                    val sessionTranscript = proximitySessionTranscript(
                        deviceEngagement = deviceEngagement!!,
                        handover = handover!!,
                        eReaderKey = eReaderKey!!.publicKey
                    )
                    VerificationSession.Iso18013ProximityRequest(
                        deviceEngagement = deviceEngagement,
                        handover = handover,
                        eDeviceKey = eReaderKey,
                        deviceRequest = createIso18013Request(
                            sessionTranscript = sessionTranscript
                        )
                    )
                }
            }
        }

        return VerificationSession(requests)
    }

    internal fun proximitySessionTranscript(
        deviceEngagement: ByteString,
        eReaderKey: EcPublicKey,
        handover: DataItem
    ): DataItem {
        val encodedEReaderKey = Cbor.encode(eReaderKey.toCoseKey().toDataItem())
        return buildCborArray {
            add(Tagged(Tagged.ENCODED_CBOR, deviceEngagement.toDataItem()))
            add(Tagged(Tagged.ENCODED_CBOR, encodedEReaderKey.toDataItem()))
            add(handover)
        }
    }

    internal suspend fun dcSessionTranscript(
        encryptionInfo: DataItem,
        origin: String
    ): DataItem {
        val encodedEncryptionInfo = Cbor.encode(encryptionInfo)
        val dcapiInfo = buildCborArray {
            add(encodedEncryptionInfo.toBase64Url())
            add(origin)
        }
        val dcapiInfoDigest = Crypto.digest(Algorithm.SHA256, Cbor.encode(dcapiInfo))
        return buildCborArray {
            add(Simple.NULL) // DeviceEngagementBytes
            add(Simple.NULL) // EReaderKeyBytes
            addCborArray {
                add("dcapi")
                add(dcapiInfoDigest)
            }
        }
    }

    internal suspend fun vpSessionTranscript(
        encryptionPrivateKey: PrivateKey?,
        requestorId: String,
        nonce: String,
        responseUri: String?,
        responseEncryptionAlg: Algorithm? = null,
    ): DataItem = computeOpenID4VPSessionTranscript(
        requestorId = requestorId,
        nonce = nonce,
        responseEncryptionKey = encryptionPrivateKey?.publicKey,
        responseUri = responseUri,
        responseEncryptionAlg = responseEncryptionAlg,
    )
}
