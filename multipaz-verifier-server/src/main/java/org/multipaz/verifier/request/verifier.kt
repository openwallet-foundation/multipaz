package org.multipaz.verifier.request

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.receive
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import net.minidev.json.JSONObject
import net.minidev.json.JSONStyle
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.DiagnosticOption
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborMap
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.Hpke
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.X509Cert
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.SingleDocumentCannedRequest
import org.multipaz.documenttype.knowntypes.addKnownTypes
import org.multipaz.documenttype.knowntypes.wellKnownMultipleDocumentRequests
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.buildDeviceRequestFromDcql
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.openid.OpenID4VP
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.rpc.backend.Configuration
import org.multipaz.rpc.backend.getTable
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.server.common.baseUrl
import org.multipaz.server.common.getBaseUrl
import org.multipaz.server.enrollment.ServerIdentity
import org.multipaz.server.enrollment.getServerIdentityCertified
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustManagerInterface
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.Constants
import org.multipaz.util.Logger
import org.multipaz.util.UUID
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHexByteString
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.utopia.knowntypes.addUtopiaTypes
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifierIdentity
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

private const val TAG = "VerifierServlet"

suspend fun verifierPost(call: ApplicationCall, command: String) {
    val requestData = call.receive<ByteArray>()
    when (command) {
        "getAvailableRequests" -> handleGetAvailableRequests(call, requestData)
        "openid4vpBegin" -> handleOpenID4VPBegin(call, requestData)
        "openid4vpGetData" -> handleOpenID4VPGetData(call, requestData)
        "openid4vpResponse" -> handleOpenID4VPResponse(call, requestData)
        "dcBegin" -> handleDcBegin(call, requestData)
        "dcBeginRawDcql" -> handleDcBeginRawDcql(call, requestData)
        "dcGetData" -> handleDcGetData(call, requestData)
        "annexABegin" -> handleAnnexABegin(call, requestData)
        "annexARequest" -> handleAnnexARequest(call, requestData)
        "annexAGetData" -> handleAnnexAGetData(call, requestData)
        else -> throw InvalidRequestException("Unknown command: $command")
    }
}

suspend fun verifierGet(call: ApplicationCall, command: String) {
    when (command) {
        "openid4vpRequest" -> handleOpenID4VPRequest(call)
        "readerRootCert" -> handleGetReaderRootCert(call)
        else -> throw InvalidRequestException("Unknown command: $command")
    }
}

enum class Protocol {
    W3C_DC_MDOC_API,
    W3C_DC_OPENID4VP_24,
    W3C_DC_OPENID4VP_29,
    W3C_DC_OPENID4VP_29_AND_MDOC_API,
    W3C_DC_OPENID4VP_24_AND_MDOC_API,
    W3C_DC_MDOC_API_AND_OPENID4VP_29,
    W3C_DC_MDOC_API_AND_OPENID4VP_24,
    URI_SCHEME_OPENID4VP_29,
    URI_SCHEME_ANNEX_A,
}

private fun parseIssuerIdentifiers(input: String?): List<ByteString> {
    if (input.isNullOrBlank()) return emptyList()
    return input.split(",")
        .map { it.filterNot { c -> c.isWhitespace() } }
        .filter { it.isNotEmpty() }
        .map { it.fromHexByteString() }
}

@Serializable
private data class OpenID4VPBeginRequest(
    val format: String,
    val docType: String,
    val requestId: String,
    val rawDcql: String,
    val multiDocumentRequestId: String,
    val protocol: String,
    val origin: String,
    val host: String,
    val scheme: String,
    val signRequest: Boolean,
    val encryptResponse: Boolean,
    val issuerIdentifiers: String = "",
    val multiple: Boolean = false,
)

@Serializable
private data class AnnexABeginRequest(
    val format: String,
    val docType: String,
    val requestId: String,
    val rawDcql: String,
    val multiDocumentRequestId: String,
    val protocol: String,
    val origin: String,
    val host: String,
    val issuerIdentifiers: String = "",
    val deviceRequestVersion: String? = null,
    val uniqueDocSetRequired: Boolean = true,
)

@Serializable
private data class AnnexABeginResponse(
    val uri: String,
    val sessionId: String
)

@Serializable
private data class OpenID4VPBeginResponse(
    val uri: String
)

@Serializable
private data class OpenID4VPRedirectUriResponse(
    val redirect_uri: String
)

@Serializable
private data class OpenID4VPGetData(
    val sessionId: String
)

@Serializable
private data class OpenID4VPResultData(
    val pages: List<ResultPage>
)

@Serializable
internal data class ResultPage(
    val lines: List<ResultLine>
)

@Serializable
internal data class ResultLine(
    val key: String,
    val value: String
)

@CborSerializable
data class Session(
    val requestFormat: String,      // "mdoc" or "vc"
    val requestDocType: String,     // mdoc DocType or VC vct
    val requestId: String,          // DocumentWellKnownRequest.id
    val rawDcql: String,
    val multiDocumentRequestId: String,
    val protocol: Protocol,
    val nonce: ByteString,
    val origin: String,             // e.g. https://ws.davidz25.net
    val host: String,               // e.g. ws.davidz25.net
    val encryptionKey: EcPrivateKey,
    val signRequest: Boolean = true,
    val encryptResponse: Boolean = true,
    val issuerIdentifiers: List<ByteString> = emptyList(),
    val deviceRequestVersion: String? = null,
    val uniqueDocSetRequired: Boolean = true,
    val multiple: Boolean = false,
    var responseUri: String? = null,
    var deviceResponses: MutableList<ByteArray> = mutableListOf(),
    var verifiablePresentations: MutableList<String> = mutableListOf(),
    var sessionTranscript: ByteArray? = null,
    var deviceRequest: ByteArray? = null,
    var offeredDcProtocols: List<String> = emptyList(),
    var responseWasEncrypted: Boolean = false,
    var readerEngagementEncodedBase64: String? = null,
    var annexAMessageCounter: Int = 0,
    var annexADeviceEngagementEncodedBase64: String? = null,
) : AutoCloseable {
    override fun close() {
        encryptionKey.close()
    }

    companion object
}

@Serializable
private data class AvailableRequests(
    val documentTypesWithRequests: List<DocumentTypeWithRequests>,
    val multiDocumentRequests: List<MultiDocumentRequest>
)

@Serializable
private data class MultiDocumentRequest(
    val id: String,
    val displayName: String
)

@Serializable
private data class DocumentTypeWithRequests(
    val documentDisplayName: String,
    val mdocDocType: String?,
    val vcVct: String?,
    val sampleRequests: List<SampleRequest>
)

@Serializable
private data class SampleRequest(
    val id: String,
    val displayName: String,
    val supportsMdoc: Boolean,
    val supportsVc: Boolean
)

@Serializable
private data class DCBeginRequest(
    val format: String,
    val docType: String,
    val requestId: String,
    val rawDcql: String,
    val multiDocumentRequestId: String,
    val protocol: String,
    val origin: String,
    val host: String,
    val signRequest: Boolean,
    val encryptResponse: Boolean,
    val issuerIdentifiers: String = "",
    val deviceRequestVersion: String? = null,
    val uniqueDocSetRequired: Boolean = true,
    val multiple: Boolean = false,
)

@Serializable
private data class DCBeginRawDcqlRequest(
    val rawDcql: String,
    val protocol: String,
    val origin: String,
    val host: String,
    val signRequest: Boolean,
    val encryptResponse: Boolean,
    val issuerIdentifiers: String = "",
    val multiple: Boolean = false,
)

@Serializable
internal data class DCBeginResponse(
    val sessionId: String,
    val dcRequestProtocol: String,
    val dcRequestString: String,
    val dcRequestProtocol2: String?,
    val dcRequestString2: String?,
    val error: String? = null
)

@Serializable
private data class AnnexAGetDataRequest(
    val sessionId: String,
)

@Serializable
private data class DCGetDataRequest(
    val sessionId: String,
    val credentialProtocol: String,
    val credentialResponse: String
)

@OptIn(ExperimentalSerializationApi::class)
val prettyJson = Json {
    prettyPrint = true
    prettyPrintIndent = "  "
}

val SESSION_EXPIRATION_INTERVAL = 1.days

private val verifierSessionTableSpec = StorageTableSpec(
    name = "VerifierSessions",
    supportPartitions = false,
    supportExpiration = true
)

val documentTypeRepo: DocumentTypeRepository by lazy {
    val repo =  DocumentTypeRepository()
    repo.addKnownTypes()
    repo.addUtopiaTypes()
    repo
}


private var zkRepo: ZkSystemRepository? = null

private suspend fun getZkSystemRepository(): ZkSystemRepository {
    if (zkRepo != null) {
        return zkRepo!!
    }
    val repo = ZkSystemRepository()
    val longfellowSystem = LongfellowZkSystem()
    longfellowSystem.addDefaultCircuits()
    repo.add(longfellowSystem)
    zkRepo = repo
    return zkRepo!!
}

private suspend fun clientId(): String {
    val configuration = BackendEnvironment.getInterface(Configuration::class)!!
    var ret = configuration.getValue("verifier_client_id")
    if (ret.isNullOrEmpty()) {
        // Remove the http:// or https:// from the baseUrl.
        val baseUrl = configuration.baseUrl
        val startIndex = baseUrl.findAnyOf(listOf("://"))?.first
        ret = if (startIndex == null) baseUrl else baseUrl.removeRange(0, startIndex+3)
    }
    return "x509_san_dns:$ret"
}

private suspend fun getReaderIdentity(): AsymmetricKey.X509Certified =
    getServerIdentityCertified(ServerIdentity.VERIFIER)

private suspend fun handleGetAvailableRequests(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val requests = mutableListOf<DocumentTypeWithRequests>()
    for (dt in documentTypeRepo.documentTypes) {
        if (dt.cannedRequests.isNotEmpty()) {
            val sampleRequests = mutableListOf<SampleRequest>()
            var dtSupportsMdoc = false
            var dtSupportsVc = false
            for (sr in dt.cannedRequests) {
                if (sr.transactionData.isNotEmpty()) {
                    // Not supported
                    continue
                }
                sampleRequests.add(SampleRequest(
                    sr.id,
                    sr.displayName,
                    sr.mdocRequest != null,
                    sr.jsonRequest != null,
                ))
                if (sr.mdocRequest != null) {
                    dtSupportsMdoc = true
                }
                if (sr.jsonRequest != null) {
                    dtSupportsVc = true
                }
            }
            requests.add(DocumentTypeWithRequests(
                dt.displayName,
                if (dtSupportsMdoc) dt.mdocDocumentType!!.docType else null,
                if (dtSupportsVc) dt.jsonDocumentType!!.vct else null,
                sampleRequests
            ))
        }
    }
    val multiDocumentRequests = wellKnownMultipleDocumentRequests.map { mdr ->
        MultiDocumentRequest(
            id = mdr.id,
            displayName = mdr.displayName
        )
    }

    val json = Json { ignoreUnknownKeys = true }
    val responseString = json.encodeToString(AvailableRequests(requests, multiDocumentRequests))
    call.respondText(
        status = HttpStatusCode.OK,
        contentType = ContentType.Application.Json,
        text = responseString
    )
}

private fun lookupWellknownRequest(
    format: String,
    docType: String,
    requestId: String
): SingleDocumentCannedRequest {
    return when (format) {
        "mdoc" -> documentTypeRepo.getDocumentTypeForMdoc(docType)!!.cannedRequests.first {
            it.id == requestId && it.mdocRequest != null
        }
        "vc" -> documentTypeRepo.getDocumentTypeForJson(docType)!!.cannedRequests.first {
            it.id == requestId && it.jsonRequest != null
        }
        else -> throw IllegalArgumentException("Unknown format $format")
    }
}

private suspend fun handleDcBegin(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val requestString = String(requestData, 0, requestData.size, Charsets.UTF_8)
    val request = Json.decodeFromStringBounded(DCBeginRequest.serializer(), requestString)
    Logger.i(TAG, "format ${request.format} protocol ${request.protocol}")

    val protocol = when (request.protocol) {
        // Keep in sync with verifier.html
        "w3c_dc_mdoc_api" -> Protocol.W3C_DC_MDOC_API
        "w3c_dc_openid4vp_24" -> Protocol.W3C_DC_OPENID4VP_24
        "w3c_dc_openid4vp_29" -> Protocol.W3C_DC_OPENID4VP_29
        "w3c_dc_openid4vp_29_and_mdoc_api" -> Protocol.W3C_DC_OPENID4VP_29_AND_MDOC_API
        "w3c_dc_openid4vp_24_and_mdoc_api" -> Protocol.W3C_DC_OPENID4VP_24_AND_MDOC_API
        "w3c_dc_mdoc_api_and_openid4vp_29" -> Protocol.W3C_DC_MDOC_API_AND_OPENID4VP_29
        "w3c_dc_mdoc_api_and_openid4vp_24" -> Protocol.W3C_DC_MDOC_API_AND_OPENID4VP_24
        "uri_scheme_openid4vp_29" -> Protocol.URI_SCHEME_OPENID4VP_29
        else -> throw InvalidRequestException("Unknown protocol '$request.protocol'")
    }

    // Create a new session
    val issuerIdentifiers = parseIssuerIdentifiers(request.issuerIdentifiers)
    val session = Session(
        nonce = ByteString(Crypto.secureRandom.nextBytes(16)),
        origin = request.origin,
        host = request.host,
        encryptionKey = Crypto.createEcPrivateKey(EcCurve.P256),
        requestFormat = request.format,
        requestDocType = request.docType,
        requestId = request.requestId,
        rawDcql = request.rawDcql,
        multiDocumentRequestId = request.multiDocumentRequestId,
        protocol = protocol,
        signRequest = request.signRequest,
        encryptResponse = request.encryptResponse,
        issuerIdentifiers = issuerIdentifiers,
        deviceRequestVersion = request.deviceRequestVersion,
        uniqueDocSetRequired = request.uniqueDocSetRequired,
        multiple = request.multiple,
    )
    val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
    val sessionId = verifierSessionTable.insert(
        key = null,
        data = ByteString(session.toCbor()),
        expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
    )

    try {
        val readerAuthKey = getReaderIdentity()

        // Uncomment when making test vectors...
        //Logger.iCbor(TAG, "readerKey: ", Cbor.encode(session.encryptionKey.toCoseKey().toDataItem()))

        // Prefer using new VerificationUtil.generateDcRequestMdoc() and generateDcRequestSdJwt() functions
        // if possible...
        val openid29 = if (request.signRequest) "openid4vp-v1-signed" else "openid4vp-v1-unsigned"
        val exchangeProtocols = when (request.protocol) {
            // Keep in sync with verifier.html
            "w3c_dc_mdoc_api" -> listOf("org-iso-mdoc")
            "w3c_dc_openid4vp_24" -> listOf("openid4vp")
            "w3c_dc_openid4vp_29" -> listOf(openid29)
            "w3c_dc_openid4vp_29_and_mdoc_api" -> listOf(openid29, "org-iso-mdoc")
            "w3c_dc_openid4vp_24_and_mdoc_api" -> listOf("openid4vp", "org-iso-mdoc")
            "w3c_dc_mdoc_api_and_openid4vp_29" -> listOf("org-iso-mdoc", openid29)
            "w3c_dc_mdoc_api_and_openid4vp_24" -> listOf("org-iso-mdoc", "openid4vp")
            else -> null
        }
        val beginResponse = if (exchangeProtocols != null) {
            if (request.multiDocumentRequestId.isNotEmpty()) {
                val dcqlForMdr = wellKnownMultipleDocumentRequests.find { it.id == request.multiDocumentRequestId }!!
                calcDcRequestNewRawDcql(
                    dcqlForMdr.dcqlString,
                    exchangeProtocols,
                    sessionId,
                    documentTypeRepo,
                    session,
                    session.nonce,
                    session.origin,
                    session.encryptionKey,
                    session.encryptionKey.publicKey as EcPublicKeyDoubleCoordinate,
                    readerAuthKey,
                    request.signRequest,
                    request.encryptResponse,
                )
            } else if (request.rawDcql.isNotEmpty()) {
                calcDcRequestNewRawDcql(
                    request.rawDcql,
                    exchangeProtocols,
                    sessionId,
                    documentTypeRepo,
                    session,
                    session.nonce,
                    session.origin,
                    session.encryptionKey,
                    session.encryptionKey.publicKey as EcPublicKeyDoubleCoordinate,
                    readerAuthKey,
                    request.signRequest,
                    request.encryptResponse,
                )
            } else {
                calcDcRequestNew(
                    exchangeProtocols,
                    sessionId,
                    documentTypeRepo,
                    request.format,
                    session,
                    lookupWellknownRequest(session.requestFormat, session.requestDocType, session.requestId),
                    session.protocol,
                    session.nonce,
                    session.origin,
                    session.encryptionKey,
                    session.encryptionKey.publicKey as EcPublicKeyDoubleCoordinate,
                    readerAuthKey,
                    request.signRequest,
                    request.encryptResponse,
                )
            }
        } else {
            calcDcRequest(
                sessionId,
                documentTypeRepo,
                request.format,
                session,
                lookupWellknownRequest(session.requestFormat, session.requestDocType, session.requestId),
                session.protocol,
                session.nonce,
                session.origin,
                session.encryptionKey,
                session.encryptionKey.publicKey as EcPublicKeyDoubleCoordinate,
                readerAuthKey,
                request.signRequest,
                request.encryptResponse,
            )
        }
        Logger.i(TAG, "beginResponse: $beginResponse")
        session.offeredDcProtocols = listOfNotNull(
            beginResponse.dcRequestProtocol.takeIf { it.isNotEmpty() },
            beginResponse.dcRequestProtocol2?.takeIf { it.isNotEmpty() }
        )
        verifierSessionTable.update(
            key = sessionId,
            data = ByteString(session.toCbor()),
            expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
        )
        val json = Json { ignoreUnknownKeys = true }
        call.respondText(
            contentType = ContentType.Application.Json,
            text = json.encodeToString(beginResponse)
        )
    } catch (e: Exception) {
        if (e is CancellationException) throw e
        val beginResponse = DCBeginResponse(
            sessionId = sessionId,
            dcRequestProtocol = "",
            dcRequestString = "",
            dcRequestProtocol2 = null,
            dcRequestString2 = null,
            error = "${e.message}\n\n${e.stackTraceToString()}"
        )
        val json = Json { ignoreUnknownKeys = true }
        call.respondText(
            contentType = ContentType.Application.Json,
            text = json.encodeToString(beginResponse)
        )
    } finally {
        session.close()
    }
}

private suspend fun handleDcBeginRawDcql(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val requestString = String(requestData, 0, requestData.size, Charsets.UTF_8)
    val request = Json.decodeFromStringBounded(DCBeginRawDcqlRequest.serializer(), requestString)
    Logger.i(TAG, "rawDcql ${request.protocol} ${request.rawDcql}")

    val (protocol, version) = when (request.protocol) {
        // Keep in sync with verifier.html
        "w3c_dc_openid4vp_24" -> Pair(Protocol.W3C_DC_OPENID4VP_24, OpenID4VP.Version.DRAFT_24)
        "w3c_dc_openid4vp_29" -> Pair(Protocol.W3C_DC_OPENID4VP_29, OpenID4VP.Version.DRAFT_29)
        else -> throw InvalidRequestException("Unknown protocol '$request.protocol'")
    }
    Logger.i(TAG, "version $version")

    // Create a new session
    val issuerIdentifiers = parseIssuerIdentifiers(request.issuerIdentifiers)
    val session = Session(
        nonce = ByteString(Crypto.secureRandom.nextBytes(16)),
        origin = request.origin,
        host = request.host,
        encryptionKey = Crypto.createEcPrivateKey(EcCurve.P256),
        requestFormat = "",
        requestDocType = "",
        requestId = "",
        rawDcql = request.rawDcql,
        multiDocumentRequestId = "",
        protocol = protocol,
        signRequest = request.signRequest,
        encryptResponse = request.encryptResponse,
        issuerIdentifiers = issuerIdentifiers,
        multiple = request.multiple,
    )

    session.use {
        val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
        val sessionId = verifierSessionTable.insert(
            key = null,
            data = ByteString(session.toCbor()),
            expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
        )

        val readerAuthKey = getReaderIdentity()

        val rawDcqlJson = Json.decodeFromStringBounded(JsonObject.serializer(), request.rawDcql)
        val dcqlToUse = VerificationUtil.injectIssuerIdentifiersIntoDcql(rawDcqlJson, session.issuerIdentifiers)

        val dcRequestString = calcDcRequestStringOpenID4VPforDCQL(
            version = version,
            session = session,
            nonce = session.nonce,
            readerPublicKey = session.encryptionKey.publicKey as EcPublicKeyDoubleCoordinate,
            readerAuthKey = readerAuthKey,
            signRequest = request.signRequest,
            encryptResponse = request.encryptResponse,
            dcql = dcqlToUse,
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null
        )
        Logger.i(TAG, "dcRequestString: $dcRequestString")
        val dcRequestProtocol = when (version) {
            OpenID4VP.Version.DRAFT_24 -> "openid4vp"
            OpenID4VP.Version.DRAFT_29 -> {
                if (request.signRequest) "openid4vp-v1-signed" else "openid4vp-v1-unsigned"
            }
        }
        session.offeredDcProtocols = listOf(dcRequestProtocol)
        verifierSessionTable.update(
            key = sessionId,
            data = ByteString(session.toCbor()),
            expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
        )
        val json = Json { ignoreUnknownKeys = true }
        val responseString = json.encodeToString(
            DCBeginResponse(
                sessionId = sessionId,
                dcRequestProtocol = dcRequestProtocol,
                dcRequestString = dcRequestString,
                dcRequestProtocol2 = null,
                dcRequestString2 = null
            )
        )
        call.respondText(
            contentType = ContentType.Application.Json,
            text = responseString
        )
    }
}

private suspend fun handleAnnexAGetData(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val requestString = String(requestData, 0, requestData.size, Charsets.UTF_8)
    val request = Json.decodeFromStringBounded(AnnexAGetDataRequest.serializer(), requestString)

    // Polling for the response is a bit of a hack but it works...
    val requestStartedAt = Clock.System.now()
    do {
        val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
        val encodedSession = verifierSessionTable.get(request.sessionId)
            ?: throw InvalidRequestException("No session for sessionId ${request.sessionId}")
        val done = Session.fromCbor(encodedSession.toByteArray()).use { session ->
            val timeWaiting = Clock.System.now() - requestStartedAt
            if (timeWaiting > 30.seconds) {
                throw IllegalStateException("Timed out waiting for response")
            }
            if (session.deviceResponses.isEmpty()) {
                return@use false
            }
            val deviceResponse = session.deviceResponses.first()
            if (deviceResponse.isEmpty()) {
                throw IllegalStateException("Something went wrong")
            }

            val pages = mutableListOf<ResultPage>()
            pages.addAll(handleGetDataMdoc(session, null))

            val json = Json { ignoreUnknownKeys = true }
            call.respondText(
                contentType = ContentType.Application.Json,
                text = json.encodeToString(OpenID4VPResultData(pages))
            )
            true
        }
        if (done) {
            break
        }
        delay(0.5.seconds)
    } while (true)
}

private suspend fun handleDcGetData(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val requestString = String(requestData, 0, requestData.size, Charsets.UTF_8)
    val request = Json.decodeFromStringBounded(DCGetDataRequest.serializer(), requestString)

    val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
    val encodedSession = verifierSessionTable.get(request.sessionId)
        ?: throw InvalidRequestException("No session for sessionId ${request.sessionId}")
    Session.fromCbor(encodedSession.toByteArray()).use { session ->
        val pages = processDcGetData(session, request.credentialProtocol, request.credentialResponse)

        val json = Json { ignoreUnknownKeys = true }
        call.respondText(
            contentType = ContentType.Application.Json,
            text = json.encodeToString(OpenID4VPResultData(pages))
        )
    }
}

internal suspend fun processDcGetData(
    session: Session,
    credentialProtocol: String,
    credentialResponse: String
): List<ResultPage> {
    if (session.offeredDcProtocols.isNotEmpty() && credentialProtocol !in session.offeredDcProtocols) {
        throw IllegalArgumentException(
            "Credential protocol '$credentialProtocol' was not offered in session"
        )
    }
    when (credentialProtocol) {
        "openid4vp" -> handleDcGetDataOpenID4VP(24, session, credentialResponse)
        "openid4vp-v1-signed", "openid4vp-v1-unsigned" -> handleDcGetDataOpenID4VP(29, session, credentialResponse)
        "org-iso-mdoc" -> handleDcGetDataMdocApi(session, credentialResponse)
        else -> throw IllegalArgumentException("unsupported protocol $credentialProtocol")
    }

    val pages = mutableListOf<ResultPage>()
    if (session.deviceResponses.size > 0) {
        pages.addAll(handleGetDataMdoc(session, credentialProtocol))
    }

    if (session.verifiablePresentations.size > 0) {
        val clientIdToUse = when (credentialProtocol) {
            "openid4vp-v1-signed", "openid4vp-v1-unsigned" -> "origin:${session.origin}"
            else -> if (session.signRequest) {
                "x509_san_dns:${session.host}"
            } else {
                "web-origin:${session.origin}"
            }
        }
        pages.addAll(handleGetDataSdJwt(session, credentialProtocol, clientIdToUse))
    }
    return pages
}

private suspend fun handleDcGetDataMdocApi(
    session: Session,
    credentialResponse: String
) {
    val response = Json.parseToJsonElementBounded(credentialResponse).jsonObject
    val encryptedResponseBase64 = response["response"]!!.jsonPrimitive.content

    val array = Cbor.decode(encryptedResponseBase64.fromBase64Url()).asArray
    if (array.get(0).asTstr != "dcapi") {
        throw IllegalArgumentException("Excepted dcapi as first array element")
    }
    val encryptionParameters = array.get(1).asMap
    val enc = encryptionParameters[Tstr("enc")]!!.asBstr
    val cipherText = encryptionParameters[Tstr("cipherText")]!!.asBstr

    val encryptionInfo = buildCborArray {
        add("dcapi")
        addCborMap {
            put("nonce", session.nonce.toByteArray())
            put("recipientPublicKey", session.encryptionKey.publicKey.toCoseKey().toDataItem())
        }
    }
    //Logger.iCbor(TAG, "encryptionInfo", encryptionInfo)
    val base64EncryptionInfo = Cbor.encode(encryptionInfo).toBase64Url()

    val dcapiInfo = buildCborArray {
        add(base64EncryptionInfo)
        add(session.origin)
    }
    //Logger.iCbor(TAG, "dcapiInfo", dcapiInfo)

    val dcapiInfoDigest = Crypto.digest(Algorithm.SHA256, Cbor.encode(dcapiInfo))
    session.sessionTranscript = Cbor.encode(
        buildCborArray {
            add(Simple.NULL) // DeviceEngagementBytes
            add(Simple.NULL) // EReaderKeyBytes
            addCborArray {
                add("dcapi")
                add(dcapiInfoDigest)
            }
        }
    )

    session.responseWasEncrypted = true
    val decrypter = Hpke.getDecrypter(
        cipherSuite = Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
        receiverPrivateKey = AsymmetricKey.AnonymousExplicit(session.encryptionKey),
        encapsulatedKey = enc,
        info = session.sessionTranscript!!
    )
    val deviceResponse = decrypter.decrypt(
        ciphertext = cipherText,
        aad = ByteArray(0)
    )
    session.deviceResponses.add(deviceResponse)

    //Logger.iCbor(TAG, "decrypted DeviceResponse", session.deviceResponse!!)
    Logger.iCbor(TAG, "SessionTranscript", session.sessionTranscript!!)
}

private suspend fun handleDcGetDataOpenID4VP(
    version: Int,
    session: Session,
    credentialResponse: String
) {
    val response = Json.parseToJsonElementBounded(credentialResponse).jsonObject

    val vpToken = if (session.encryptResponse) {
        val encryptedResponse = response["response"]?.jsonPrimitive?.content
            ?: throw InvalidRequestException("Expected encrypted 'response' parameter")
        session.responseWasEncrypted = true
        val decryptedResponse = JsonWebEncryption.decrypt(
            encryptedResponse,
            AsymmetricKey.anonymous(
                privateKey = session.encryptionKey,
                algorithm = session.encryptionKey.curve.defaultKeyAgreementAlgorithm
            )
        ).jsonObject
        decryptedResponse["vp_token"]!!.jsonObject
    } else {
        response["vp_token"]?.jsonObject ?: run {
            val unsecuredJwt = response["response"]?.jsonPrimitive?.content
                ?: throw InvalidRequestException("'vp_token' is missing in response")
            val splits = unsecuredJwt.split(".")
            if (splits.size != 3) {
                throw InvalidRequestException("Unexpected encrypted response when encryptResponse=false")
            }
            Json.decodeFromStringBounded(
                JsonObject.serializer(),
                splits[1].fromBase64Url().decodeToString()
            )["vp_token"]!!.jsonObject
        }
    }
    //Logger.iJson(TAG, "vpToken", vpToken)

    for ((credentialId, value) in vpToken) {
        val credentialResponses = when (version) {
            24 -> when (value) {
                is JsonArray -> value.map { it.jsonPrimitive.content }
                else -> listOf(value.jsonPrimitive.content)
            }
            29 -> value.jsonArray.map { it.jsonPrimitive.content }
            else -> throw IllegalArgumentException("Unsupported OpenID4VP version $version")
        }
        for (credentialResponse in credentialResponses) {
            handleDcGetDataOpenID4VPForCredentialResponse(version, session, credentialResponse)
        }
    }
}

private suspend fun handleDcGetDataOpenID4VPForCredentialResponse(
    version: Int,
    session: Session,
    credentialResponse: String
) {
    // This is a total hack but in case of Raw DCQL we actually don't really
    // know what was requested. This heuristic to determine if the token is
    // for an ISO mdoc or IETF SD-JWT VC works for now...
    //
    val isMdoc = try {
        val decodedCbor = Cbor.decode(credentialResponse.fromBase64Url())
        true
    } catch (e: Exception) {
        if (e is CancellationException) throw e
        false
    }
    Logger.i(TAG, "isMdoc: $isMdoc")

    if (isMdoc) {
        val effectiveClientId = if (session.signRequest) {
            "x509_san_dns:${session.host}"
        } else {
            "web-origin:${session.origin}"
        }
        val handoverInfo = when (version) {
            24 -> {
                Cbor.encode(
                    buildCborArray {
                        add(session.origin)
                        add(effectiveClientId)
                        add(session.nonce.toByteArray().toBase64Url())
                    }
                )
            }
            29 -> {
                val jwkThumbPrint = session.encryptionKey.publicKey.toJwkThumbprint(Algorithm.SHA256).toByteArray()
                Cbor.encode(
                    buildCborArray {
                        add(session.origin)
                        add(session.nonce.toByteArray().toBase64Url())
                        if (session.encryptResponse) {
                            add(jwkThumbPrint)
                        } else {
                            add(Simple.NULL)
                        }
                    }
                )
            }
            else -> throw IllegalStateException("Unsupported OpenID4VP version $version")
        }
        val handoverInfoDigest = Crypto.digest(Algorithm.SHA256, handoverInfo)
        session.sessionTranscript = Cbor.encode(
            buildCborArray {
                add(Simple.NULL) // DeviceEngagementBytes
                add(Simple.NULL) // EReaderKeyBytes
                addCborArray {
                    add("OpenID4VPDCAPIHandover")
                    add(handoverInfoDigest)
                }
            }
        )
        Logger.iCbor(TAG, "handoverInfo", handoverInfo)
        Logger.iCbor(TAG, "sessionTranscript", session.sessionTranscript!!)
        session.deviceResponses.add(credentialResponse.fromBase64Url())
    } else {
        session.verifiablePresentations.add(credentialResponse)
    }
}

private suspend fun handleAnnexABegin(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val requestString = String(requestData, 0, requestData.size, Charsets.UTF_8)
    val request = Json.decodeFromStringBounded(AnnexABeginRequest.serializer(), requestString)

    val protocol = when (request.protocol) {
        // Keep in sync with verifier.html
        "w3c_dc_mdoc_api" -> Protocol.W3C_DC_MDOC_API
        "w3c_dc_openid4vp_24" -> Protocol.W3C_DC_OPENID4VP_24
        "w3c_dc_openid4vp_29" -> Protocol.W3C_DC_OPENID4VP_29
        "w3c_dc_openid4vp_29_and_mdoc_api" -> Protocol.W3C_DC_OPENID4VP_29_AND_MDOC_API
        "w3c_dc_openid4vp_24_and_mdoc_api" -> Protocol.W3C_DC_OPENID4VP_24_AND_MDOC_API
        "w3c_dc_mdoc_api_and_openid4vp_29" -> Protocol.W3C_DC_MDOC_API_AND_OPENID4VP_29
        "w3c_dc_mdoc_api_and_openid4vp_24" -> Protocol.W3C_DC_MDOC_API_AND_OPENID4VP_24
        "uri_scheme_openid4vp_29" -> Protocol.URI_SCHEME_OPENID4VP_29
        "uri_scheme_annex_a" -> Protocol.URI_SCHEME_ANNEX_A
        else -> throw InvalidRequestException("Unknown protocol '$request.protocol'")
    }

    val baseUrl = BackendEnvironment.getBaseUrl()
    val sessionId = UUID.randomUUID().toString()
    val requestUri = baseUrl + "/verifier/annexARequest?sessionId=${sessionId}"

    val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)

    // ReaderEngagement is really the same as DeviceEngagement so just re-use the builder
    val readerEngagement = buildDeviceEngagement(
        eDeviceKey = eReaderKey.publicKey,
        version = "1.1",
    ) {
        addConnectionMethod(connectionMethod = MdocConnectionMethod.Http(uri = requestUri))
    }
    val readerEngagementEncodedBase64 = Cbor.encode(readerEngagement.toDataItem()).toBase64Url()

    // Create a new session
    val issuerIdentifiers = parseIssuerIdentifiers(request.issuerIdentifiers)
    val session = Session(
        nonce = ByteString(Crypto.secureRandom.nextBytes(16)),
        origin = request.origin,
        host = request.host,
        encryptionKey = eReaderKey,
        requestFormat = request.format,
        requestDocType = request.docType,
        requestId = request.requestId,
        rawDcql = request.rawDcql,
        multiDocumentRequestId = request.multiDocumentRequestId,
        protocol = protocol,
        readerEngagementEncodedBase64 = readerEngagementEncodedBase64,
        annexAMessageCounter = 0,
        issuerIdentifiers = issuerIdentifiers,
        deviceRequestVersion = request.deviceRequestVersion,
        uniqueDocSetRequired = request.uniqueDocSetRequired,
    )
    session.use {
        val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
        verifierSessionTable.insert(
            key = sessionId,
            data = ByteString(session.toCbor()),
            expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
        )

        val uri = "mdoc://" + readerEngagementEncodedBase64
        val json = Json { ignoreUnknownKeys = true }
        call.respondText(
            text = json.encodeToString(AnnexABeginResponse(
                uri = uri,
                sessionId = sessionId
            )),
            contentType = ContentType.Application.Json
        )
    }
}

@OptIn(ExperimentalEncodingApi::class)
private suspend fun handleAnnexARequest(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val sessionId = call.request.queryParameters["sessionId"]
        ?: throw InvalidRequestException("No session parameter")
    val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
    val encodedSession = verifierSessionTable.get(sessionId)
        ?: throw InvalidRequestException("No session for sessionId $sessionId")
    Session.fromCbor(encodedSession.toByteArray()).use { session ->
        if (session.annexAMessageCounter == 0) {
            // Expect DeviceEngagementMessage, send SessionEstablishment
            val deviceEngagementMessageEncoded = requestData
            Logger.iHex(TAG, "requestData", requestData)
            val deviceEngagementBytesEncoded =
                Cbor.decode(deviceEngagementMessageEncoded).get("deviceEngagementBytes")
            val deviceEngagementEncoded = deviceEngagementBytesEncoded.asTagged.asBstr

            session.annexADeviceEngagementEncodedBase64 = deviceEngagementEncoded.toBase64Url()
            val deviceEngagement = DeviceEngagement.fromDataItem(
                Cbor.decode(session.annexADeviceEngagementEncodedBase64!!.fromBase64Url())
            )
            val deviceEngagementBytesDataItem = Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(deviceEngagement.toDataItem()))
            )
            val readerEngagement = DeviceEngagement.fromDataItem(Cbor.decode(
                session.readerEngagementEncodedBase64!!.fromBase64Url()
            ))
            val engagementToApp = Bstr(
                Crypto.digest(Algorithm.SHA256, Cbor.encode(
                    Tagged(
                        tagNumber = Tagged.ENCODED_CBOR,
                        taggedItem = Bstr(session.readerEngagementEncodedBase64!!.fromBase64Url())
                    ))
                )
            )
            val sessionTranscript = buildCborArray {
                add(deviceEngagementBytesDataItem)
                add(Cbor.decode(readerEngagement.eDeviceKeyBytes.toByteArray()))
                add(engagementToApp)
            }
            session.sessionTranscript = Cbor.encode(sessionTranscript)

            val readerAuthKey = getReaderIdentity()

            val deviceRequest = AnnexACalcRequest(
                requestFormat = session.requestFormat,
                requestDocType = session.requestDocType,
                requestId = session.requestId,
                multiDocumentRequestId = session.multiDocumentRequestId,
                rawDcql = session.rawDcql,
                readerAuthKey = readerAuthKey,
                sessionTranscript = sessionTranscript,
                issuerIdentifiers = session.issuerIdentifiers,
                deviceRequestVersion = session.deviceRequestVersion,
                uniqueDocSetRequired = session.uniqueDocSetRequired,
            )
            val encodedDeviceRequest = Cbor.encode(deviceRequest.toDataItem())
            session.deviceRequest = encodedDeviceRequest

            val sessionEncryption = SessionEncryption(
                role = MdocRole.MDOC_READER,
                eSelfKey = session.encryptionKey,
                remotePublicKey = deviceEngagement.eDeviceKey,
                encodedSessionTranscript = Cbor.encode(sessionTranscript)
            )
            sessionEncryption.setSendSessionEstablishment(false)
            val sessionDataMessage = sessionEncryption.encryptMessage(
                messagePlaintext = encodedDeviceRequest,
                statusCode = null
            )
            session.annexAMessageCounter += 1
            call.respondBytes(
                bytes = sessionDataMessage,
                contentType = ContentType.Application.Cbor
            )
        } else if (session.annexAMessageCounter == 1) {
            // Expect SessionData, send SessionData

            val deviceEngagement = DeviceEngagement.fromDataItem(
                Cbor.decode(session.annexADeviceEngagementEncodedBase64!!.fromBase64Url())
            )
            val deviceEngagementBytesDataItem = Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(deviceEngagement.toDataItem()))
            )
            val readerEngagement = DeviceEngagement.fromDataItem(Cbor.decode(
                session.readerEngagementEncodedBase64!!.fromBase64Url()
            ))
            val engagementToApp = Bstr(
                Crypto.digest(Algorithm.SHA256, Cbor.encode(
                    Tagged(
                        tagNumber = Tagged.ENCODED_CBOR,
                        taggedItem = Bstr(session.readerEngagementEncodedBase64!!.fromBase64Url())
                    ))
                )
            )
            val sessionTranscript = buildCborArray {
                add(deviceEngagementBytesDataItem)
                add(Cbor.decode(readerEngagement.eDeviceKeyBytes.toByteArray()))
                add(engagementToApp)
            }

            val sessionEncryption = SessionEncryption(
                role = MdocRole.MDOC_READER,
                eSelfKey = session.encryptionKey,
                remotePublicKey = deviceEngagement.eDeviceKey,
                encodedSessionTranscript = Cbor.encode(sessionTranscript)
            )
            sessionEncryption.setSendSessionEstablishment(false)
            sessionEncryption.setEncryptionCounters(
                decryptedCounter = session.annexAMessageCounter,
                encryptedCounter = session.annexAMessageCounter
            )
            val (sessionDataMessage, statusCode) = sessionEncryption.decryptMessage(
                messageData = requestData
            )
            if (sessionDataMessage != null) {
                session.deviceResponses.add(sessionDataMessage)
            } else if (statusCode != null) {
                Logger.e(TAG, "Unexpected status code $statusCode")
                if (session.deviceResponses.isNotEmpty()) {
                    session.deviceResponses.add(byteArrayOf())
                }
            } else {
                Logger.e(TAG, "Unexpected empty status code and empty message")
                if (session.deviceResponses.isNotEmpty()) {
                    session.deviceResponses.add(byteArrayOf())
                }
            }

            // In either case, terminate the session
            val replySessionDataMessage = sessionEncryption.encryptMessage(
                messagePlaintext = null,
                statusCode = Constants.SESSION_DATA_STATUS_SESSION_TERMINATION
            )
            session.annexAMessageCounter += 1
            call.respondBytes(
                bytes = replySessionDataMessage,
                contentType = ContentType.Application.Cbor
            )
        } else {
            // annexAMessageCounter >= 2
            Logger.e(TAG, "Unexpected annexAMessageCounter")
            val replySessionDataMessage = Cbor.encode(
                buildCborMap {
                    put("status", Constants.SESSION_DATA_STATUS_SESSION_TERMINATION)
                }
            )
            session.annexAMessageCounter += 1
            call.respondBytes(
                bytes = replySessionDataMessage,
                contentType = ContentType.Application.Cbor
            )
        }

        verifierSessionTable.update(
            key = sessionId,
            data = ByteString(session.toCbor()),
            expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
        )
    }
}

private suspend fun handleOpenID4VPBegin(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val requestString = String(requestData, 0, requestData.size, Charsets.UTF_8)
    val request = Json.decodeFromStringBounded(OpenID4VPBeginRequest.serializer(), requestString)

    val protocol = when (request.protocol) {
        // Keep in sync with verifier.html
        "w3c_dc_mdoc_api" -> Protocol.W3C_DC_MDOC_API
        "w3c_dc_openid4vp_24" -> Protocol.W3C_DC_OPENID4VP_24
        "w3c_dc_openid4vp_29" -> Protocol.W3C_DC_OPENID4VP_29
        "w3c_dc_openid4vp_29_and_mdoc_api" -> Protocol.W3C_DC_OPENID4VP_29_AND_MDOC_API
        "w3c_dc_openid4vp_24_and_mdoc_api" -> Protocol.W3C_DC_OPENID4VP_24_AND_MDOC_API
        "w3c_dc_mdoc_api_and_openid4vp_29" -> Protocol.W3C_DC_MDOC_API_AND_OPENID4VP_29
        "w3c_dc_mdoc_api_and_openid4vp_24" -> Protocol.W3C_DC_MDOC_API_AND_OPENID4VP_24
        "uri_scheme_openid4vp_29" -> Protocol.URI_SCHEME_OPENID4VP_29
        else -> throw InvalidRequestException("Unknown protocol '$request.protocol'")
    }

    // Create a new session
    val issuerIdentifiers = parseIssuerIdentifiers(request.issuerIdentifiers)
    val session = Session(
        nonce = ByteString(Crypto.secureRandom.nextBytes(16)),
        origin = request.origin,
        host = request.host,
        encryptionKey = Crypto.createEcPrivateKey(EcCurve.P256),
        requestFormat = request.format,
        requestDocType = request.docType,
        requestId = request.requestId,
        rawDcql = request.rawDcql,
        multiDocumentRequestId = request.multiDocumentRequestId,
        protocol = protocol,
        signRequest = request.signRequest,
        encryptResponse = request.encryptResponse,
        issuerIdentifiers = issuerIdentifiers,
        multiple = request.multiple,
    )
    session.use {
        val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
        val baseUrl = BackendEnvironment.getBaseUrl()
        val clientId = clientId()
        val sessionId = verifierSessionTable.insert(
            key = null,
            data = ByteString(session.toCbor()),
            expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
        )

        val uriScheme = when (session.protocol) {
            Protocol.URI_SCHEME_OPENID4VP_29 -> request.scheme + "://"
            else -> throw InvalidRequestException("Unknown protocol '$session.protocol'")
        }
        val requestUri = baseUrl + "/verifier/openid4vpRequest?sessionId=${sessionId}"
        val uri = uriScheme +
                "?client_id=" + URLEncoder.encode(clientId, Charsets.UTF_8) +
                "&request_uri=" + URLEncoder.encode(requestUri, Charsets.UTF_8)

        val json = Json { ignoreUnknownKeys = true }
        val responseString = json.encodeToString(OpenID4VPBeginResponse(uri))
        Logger.i(TAG, "Sending handleOpenID4VPBegin response: $responseString")
        call.respondText(
            text = responseString,
            contentType = ContentType.Application.Json
        )
    }
}

@OptIn(ExperimentalEncodingApi::class)
private suspend fun handleOpenID4VPRequest(
    call: ApplicationCall
) {
    val sessionId = call.request.queryParameters["sessionId"]
        ?: throw InvalidRequestException("No session parameter")
    val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
    val encodedSession = verifierSessionTable.get(sessionId)
        ?: throw InvalidRequestException("No session for sessionId $sessionId")
    Session.fromCbor(encodedSession.toByteArray()).use { session ->
        val baseUrl = BackendEnvironment.getBaseUrl()

        val readerAuthKey = getReaderIdentity()

        var request: SingleDocumentCannedRequest? = null

        // We'll need responseUri later (to calculate sessionTranscript)
        val responseUri = baseUrl + "/verifier/openid4vpResponse?sessionId=${sessionId}"

        val rawDcql = if (session.rawDcql.isNotEmpty()) {
            session.rawDcql
        } else if (session.multiDocumentRequestId.isNotEmpty()) {
            wellKnownMultipleDocumentRequests.find { it.id == session.multiDocumentRequestId }!!.dcqlString
        } else {
            request = lookupWellknownRequest(session.requestFormat, session.requestDocType, session.requestId)
            null
        }
        val requestString = calcDcRequestStringOpenID4VP(
            version = OpenID4VP.Version.DRAFT_29,
            documentTypeRepository = documentTypeRepo,
            format = session.requestFormat,
            session = session,
            rawDcql = rawDcql,
            request = request,
            nonce = session.nonce,
            origin = session.origin,
            readerKey =  session.encryptionKey,
            readerPublicKey = session.encryptionKey.publicKey as EcPublicKeyDoubleCoordinate,
            readerAuthKey = readerAuthKey,
            signRequest = session.signRequest,
            encryptResponse = session.encryptResponse,
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = responseUri
        )
        val requestObject = Json.decodeFromStringBounded(JsonObject.serializer(), requestString)
        val signedRequestCs = requestObject["request"]!!.jsonPrimitive.content
        Logger.i(TAG, "signedRequestCs: $signedRequestCs")

        call.respondText(
            contentType = OAUTH_AUTHZ_REQ_JWT,
            text = signedRequestCs
        )

        session.responseUri = responseUri
        runBlocking {
            verifierSessionTable.update(
                key = sessionId,
                data = ByteString(session.toCbor()),
                expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
            )
        }
    }
}

private suspend fun handleOpenID4VPResponse(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val sessionId = call.request.queryParameters["sessionId"]
        ?: throw InvalidRequestException("No session parameter")
    val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
    val encodedSession = verifierSessionTable.get(sessionId)
        ?: throw InvalidRequestException("No session for sessionId $sessionId")
    Session.fromCbor(encodedSession.toByteArray()).use { session ->
        val responseString = requestData.decodeToString()
        //Logger.i(TAG, "responseString $responseString")

        val kvPairs = mutableMapOf<String, String>()
        for (part in responseString.split("&")) {
            val parts = part.split("=", limit = 2)
            if (parts.size == 2) {
                kvPairs[URLDecoder.decode(parts[0], StandardCharsets.UTF_8)] =
                    URLDecoder.decode(parts[1], StandardCharsets.UTF_8)
            }
        }

        val vpToken = if (session.encryptResponse) {
            val responseJwtCs = kvPairs["response"]
                ?: throw InvalidRequestException("Expected encrypted 'response' parameter")
            session.responseWasEncrypted = true
            val responseObj = JsonWebEncryption.decrypt(
                encryptedJwt = responseJwtCs,
                recipientKey = AsymmetricKey.anonymous(
                    privateKey = session.encryptionKey,
                    algorithm = session.encryptionKey.curve.defaultKeyAgreementAlgorithm
                )
            )
            responseObj["vp_token"]!!.jsonObject
        } else {
            val vpTokenStr = kvPairs["vp_token"]
            if (vpTokenStr != null) {
                Json.decodeFromStringBounded(JsonObject.serializer(), vpTokenStr)
            } else {
                val responseJwtCs = kvPairs["response"]
                    ?: throw InvalidRequestException("'vp_token' is missing in response")
                val splits = responseJwtCs.split(".")
                if (splits.size != 3) {
                    throw InvalidRequestException("Unexpected encrypted response when encryptResponse=false")
                }
                val responseObj = Json.decodeFromStringBounded(
                    JsonObject.serializer(),
                    splits[1].fromBase64Url().decodeToString()
                )
                responseObj["vp_token"]!!.jsonObject
            }
        }
        //Logger.iJson(TAG, "vpToken", vpToken)

        for ((_, value) in vpToken) {
            for (credElement in value.jsonArray) {
                val vpTokenForCred = credElement.jsonPrimitive.content

                // This is a total hack but in case of Raw DCQL we actually don't really
                // know what was requested. This heuristic to determine if the token is
                // for an ISO mdoc or IETF SD-JWT VC works for now...
                //
                val isMdoc = try {
                    Cbor.decode(vpTokenForCred.fromBase64Url())
                    true
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    false
                }
                Logger.i(TAG, "isMdoc: $isMdoc")

                if (isMdoc) {
                    val jwkThumbprint = session.encryptionKey.publicKey.toJwkThumbprint(Algorithm.SHA256).toByteArray()
                    val handoverInfo = Cbor.encode(
                        buildCborArray {
                            add("x509_san_dns:${session.host}")
                            add(session.nonce.toByteArray().toBase64Url())
                            if (session.encryptResponse) {
                                add(jwkThumbprint)
                            } else {
                                add(Simple.NULL)
                            }
                            add(session.responseUri!!)
                        }
                    )
                    val handoverInfoDigest = Crypto.digest(Algorithm.SHA256, handoverInfo)
                    session.sessionTranscript = Cbor.encode(
                        buildCborArray {
                            add(Simple.NULL) // DeviceEngagementBytes
                            add(Simple.NULL) // EReaderKeyBytes
                            addCborArray {
                                add("OpenID4VPHandover")
                                add(handoverInfoDigest)
                            }
                        }
                    )
                    Logger.iCbor(TAG, "handoverInfo", handoverInfo)
                    Logger.iCbor(TAG, "sessionTranscript", session.sessionTranscript!!)
                    session.deviceResponses.add(vpTokenForCred.fromBase64Url())
                } else {
                    session.verifiablePresentations.add(vpTokenForCred)
                }
            }
        }

        // Save `deviceResponse` and `sessionTranscript`, for later
        verifierSessionTable.update(
            key = sessionId,
            data = ByteString(session.toCbor()),
            expiration = Clock.System.now() + SESSION_EXPIRATION_INTERVAL
        )

        val baseUrl = BackendEnvironment.getBaseUrl()
        val redirectUri = baseUrl + "/verifier_redirect.html?sessionId=${sessionId}"
        call.respondText(
            contentType = ContentType.Application.Json,
            text = prettyJson.encodeToString(
                buildJsonObject {
                    put("redirect_uri", redirectUri)
                }
            )
        )
    }
}

private suspend fun handleOpenID4VPGetData(
    call: ApplicationCall,
    requestData: ByteArray
) {
    val requestString = String(requestData, 0, requestData.size, Charsets.UTF_8)
    val request = Json.decodeFromStringBounded(OpenID4VPGetData.serializer(), requestString)

    val verifierSessionTable = BackendEnvironment.getTable(verifierSessionTableSpec)
    val encodedSession = verifierSessionTable.get(request.sessionId)
        ?: throw InvalidRequestException("No session for sessionId ${request.sessionId}")
    Session.fromCbor(encodedSession.toByteArray()).use { session ->
        val pages = mutableListOf<ResultPage>()
        if (session.deviceResponses.isNotEmpty()) {
            pages.addAll(handleGetDataMdoc(session, null))
        }
        if (session.verifiablePresentations.isNotEmpty()) {
            pages.addAll(handleGetDataSdJwt(session, null, clientId()))
        }
        if (pages.isEmpty()) {
            throw IllegalStateException("Invalid format ${session.requestFormat}")
        }

        val json = Json { ignoreUnknownKeys = true }
        call.respondText(
            contentType = ContentType.Application.Json,
            text = json.encodeToString(OpenID4VPResultData(pages))
        )
    }
}


val OAUTH_AUTHZ_REQ_JWT = ContentType.parse("application/oauth-authz-req+jwt")


private suspend fun handleGetReaderRootCert(
    call: ApplicationCall
) = call.respondText(
    contentType = ContentType.Text.Plain,
    text = getReaderIdentity().certChain.certificates.last().toPem()
)

private val issuerTrustManagerLock = Mutex()
private var issuerTrustManager: TrustManagerInterface? = null

suspend fun getIssuerTrustManager(): TrustManagerInterface {
    issuerTrustManagerLock.withLock {
        issuerTrustManager?.let { return it }
        val trustManager = TrustManager(EphemeralStorage())
        // TODO: also include certs for issuers on https://issuer.multipaz.org
        trustManager.addX509Cert(
            certificate = X509Cert(encoded = "308202a83082022da003020102021036ead7e431722dbf66c76398266f8020300a06082a8648ce3d040303302e311f301d06035504030c164f5746204d756c746970617a20544553542049414341310b300906035504060c025553301e170d3234313230313030303030305a170d3334313230313030303030305a302e311f301d06035504030c164f5746204d756c746970617a20544553542049414341310b300906035504060c0255533076301006072a8648ce3d020106052b8104002203620004f900f27bbd26d8ed2594f5cc8d58f1559cf79b993a6a04fec2287e2fbf5bee3caa525f7db1b7949e9c5a2c3f9c981dc72b7b70900edf995252a1b05cfbd0838648779b1ea7f98a07e51ba569259385605f332463b1f54e0e4a2c1cb0839db3d5a382010e3082010a300e0603551d0f0101ff04040302010630120603551d130101ff040830060101ff020100304c0603551d1204453043864168747470733a2f2f6769746875622e636f6d2f6f70656e77616c6c65742d666f756e646174696f6e2d6c6162732f6964656e746974792d63726564656e7469616c30560603551d1f044f304d304ba049a047864568747470733a2f2f6769746875622e636f6d2f6f70656e77616c6c65742d666f756e646174696f6e2d6c6162732f6964656e746974792d63726564656e7469616c2f63726c301d0603551d0e04160414ab651be056c29053f1dd7f6ce487be68de60c9f5301f0603551d23041830168014ab651be056c29053f1dd7f6ce487be68de60c9f5300a06082a8648ce3d0403030369003066023100e5fec5304626e9ee0456c0421acffa40f38b1f75b7fec4779dea4dfc463ea1dd94d36b3cadec950e0c87f62e580703450231009ed622dee7f933898b37120a06a8362a6ebae99816c4e2d5f928ffbab4bc9f4591a85d526a90d67dafe8793c85d1a246".fromHexByteString()),
            metadata = TrustMetadata(
                displayName = "OWF Multipaz TestApp",
                displayIcon = null,
                privacyPolicyUrl = "https://apps.multipaz.org",
                testOnly = true,
            )
        )
        // These two certificates are from https://developers.google.com/wallet/identity/verify/supported-issuers-iaca-certs#id-pass
        trustManager.addX509Cert(
            certificate = X509Cert(encoded = "308203973082031da0030201020214009f398d5fb28e9ed94d55cdc695b3b7f064d8ea300a06082a8648ce3d040303305b310b300906035504061302555331133011060355040a130a476f6f676c65204c4c43310f300d060355040b130657616c6c6574312630240603550403131d4964656e746974792043726564656e7469616c20526f6f742049414341301e170d3234303532323138313635335a170d3334303232303032303432385a305b310b300906035504061302555331133011060355040a130a476f6f676c65204c4c43310f300d060355040b130657616c6c6574312630240603550403131d4964656e746974792043726564656e7469616c20526f6f7420494143413076301006072a8648ce3d020106052b8104002203620004e2d11c1726faa9086920ec2a31193e46a0082d03c1269587e78da1ff4b243e72d40ec3fb612ad420df16652792a548b9b314dd1e449f78630042e5713c3d9215c9322baaf52bb5bb3aa26e7ad19c5001636df464d3253346d3951ef7922468bba38201a03082019c300e0603551d0f0101ff04040302010630120603551d130101ff040830060101ff020100301d0603551d0e041604143b893aa58d15f4a8a91b98f4bd07ec7e10ce9e2c301f0603551d230418301680143b893aa58d15f4a8a91b98f4bd07ec7e10ce9e2c30818d06082b06010505070101048180307e307c06082b060105050730028670687474703a2f2f7072697661746563612d636f6e74656e742d36356366646537372d303030302d323464652d396132332d3038396530383262666663632e73746f726167652e676f6f676c65617069732e636f6d2f30326462343630383061366436336563613736332f63612e6372743081820603551d1f047b30793077a075a0738671687474703a2f2f7072697661746563612d636f6e74656e742d36356366646537372d303030302d323464652d396132332d3038396530383262666663632e73746f726167652e676f6f676c65617069732e636f6d2f30326462343630383061366436336563613736332f63726c2e63726c30210603551d12041a3018861668747470733a2f2f7777772e676f6f676c652e636f6d300a06082a8648ce3d0403030368003065023100b408f1f380245431b956b0c80beec447aeedcf58611c6914cdd1aca595506d6aed4b5141d130c51ffdc1b97dd4ec83ef02304582a602afe836e0b655ad473ccb57900f8817ac699fec765f2050d4c5ee88407af0075fd435fd64dc50c0306e2966b8".fromHexByteString()),
            metadata = TrustMetadata(
                displayName = "Google Wallet ID pass US IACA Root",
                displayIcon = null,
                privacyPolicyUrl = null,
                testOnly = true,
            )
        )
        trustManager.addX509Cert(
            certificate = X509Cert(encoded = "308203953082031ca003020102021367543bbbef135c204a167ea39b3bcfc02c776c300a06082a8648ce3d040303305b310b300906035504061302584731133011060355040a130a476f6f676c65204c4c43310f300d060355040b130657616c6c6574312630240603550403131d4964656e746974792043726564656e7469616c20526f6f742049414341301e170d3235303330343230353231385a170d3335303330353036333231395a305b310b300906035504061302584731133011060355040a130a476f6f676c65204c4c43310f300d060355040b130657616c6c6574312630240603550403131d4964656e746974792043726564656e7469616c20526f6f7420494143413076301006072a8648ce3d020106052b8104002203620004d743f09260683dbc4b2f33f652987b354e799ccd77d13fb0a7cfd031d3dafd2297ccc0531c83456ffba1d0b9af2a77e0938c220e144418cf6dcbfcae2c1fd94fed9a6d2e9c0fb143caf855073c0d351d1556c08376abf639bf0a690ccb0172e7a38201a03082019c300e0603551d0f0101ff04040302010630120603551d130101ff040830060101ff020100301d0603551d0e041604141a44688d3bc310b2fd049077d50ee54065cf14e9301f0603551d230418301680141a44688d3bc310b2fd049077d50ee54065cf14e930818d06082b06010505070101048180307e307c06082b060105050730028670687474703a2f2f7072697661746563612d636f6e74656e742d36376635663433322d303030302d323932662d393164362d6163336562313465376236382e73746f726167652e676f6f676c65617069732e636f6d2f61613736303330653062323261336139356138622f63612e6372743081820603551d1f047b30793077a075a0738671687474703a2f2f7072697661746563612d636f6e74656e742d36376635663433322d303030302d323932662d393164362d6163336562313465376236382e73746f726167652e676f6f676c65617069732e636f6d2f61613736303330653062323261336139356138622f63726c2e63726c30210603551d12041a3018861668747470733a2f2f7777772e676f6f676c652e636f6d300a06082a8648ce3d04030303670030640230495e02e168f322951a4ef437027f0b306dd3c98d1ea06cc482d99d31f02afc574648037176f077ddf56d5bd0a13629a502304c272af8a89cf0a01ed58da5bb4a21be4c70493d6cdf8cad16a25c1253dd752efaad7e2b24b2d6c1275eee9602dcb998".fromHexByteString()),
            metadata = TrustMetadata(
                displayName = "Google Wallet ID pass ROW IACA Root",
                displayIcon = null,
                privacyPolicyUrl = null,
                testOnly = true,
            )
        )
        trustManager.addX509Cert(
            certificate = X509Cert.fromPem("""
                -----BEGIN CERTIFICATE-----
                MIICWjCCAd+gAwIBAgIQFD5azm+j9q3XJx+iyhUikTAKBggqhkjOPQQDAzAuMQswCQYDVQQGDAJV
                UzEfMB0GA1UEAwwWT1dGIE11bHRpcGF6IFRFU1QgSUFDQTAeFw0yNTExMDMyMDE4MjdaFw0zMDEx
                MDMyMDE4MjdaMC4xCzAJBgNVBAYMAlVTMR8wHQYDVQQDDBZPV0YgTXVsdGlwYXogVEVTVCBJQUNB
                MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEEGgITePTQxbhn9dlsbNWJMsaaEzvhGLEqiS8CQLCJHQe
                cOdnYM/gx88WmHK5dw3KkI2DgqCGh7o6OGuHYyR/luBdVtXKPhYsZ41+iiFijd+q6Ug/ym4P1B1E
                db8HuuUvo4HBMIG+MA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8ECDAGAQH/AgEAMCYGA1UdEgQf
                MB2GG2h0dHBzOi8vaXNzdWVyLm11bHRpcGF6Lm9yZzAwBgNVHR8EKTAnMCWgI6Ahhh9odHRwczov
                L2lzc3Vlci5tdWx0aXBhei5vcmcvY3JsMB0GA1UdDgQWBBRmheUDVtnS0563L8L9uS8ufjNjFTAf
                BgNVHSMEGDAWgBRmheUDVtnS0563L8L9uS8ufjNjFTAKBggqhkjOPQQDAwNpADBmAjEA6heZE6Zj
                miI2c+EhZlhL8M1hBgQJp26QLFFv0PSNCcNnHJt5dg0TTvwGUA25yel2AjEAiRL2XohP6ZvMky4g
                e7f/uOfTFanIb9ulwnTVkQ/fJv2N+w9mEm/IgLxcsfsoy2W9
                -----END CERTIFICATE-----
            """.trimIndent()),
            metadata = TrustMetadata(
                displayName = "Multipaz Test Issuer",
                displayIcon = null,
                privacyPolicyUrl = null,
                testOnly = true,
            )
        )
        issuerTrustManager = trustManager
        return issuerTrustManager!!
    }
}

private suspend fun handleGetDataMdoc(
    session: Session,
    dcProtocol: String?,
): List<ResultPage> {
    val pages = mutableListOf<ResultPage>()

    val trustManager = getIssuerTrustManager()

    for (encodedDeviceResponse in session.deviceResponses) {
        // TODO: Add more sophistication in how we convey the result to the webpage, for example
        //  support the following value types
        //  - textual string
        //  - images
        //  - etc/
        //
        val headerLines = mutableListOf<ResultLine>()
        if (dcProtocol != null) {
            headerLines.add(ResultLine("W3C DC Protocol", dcProtocol))
        }
        headerLines.add(ResultLine("Response end-to-end encrypted", "${session.responseWasEncrypted}"))

        val deviceResponse = DeviceResponse.fromDataItem(
            Cbor.decode(encodedDeviceResponse)
        )
        val sessionTranscriptDataItem = Cbor.decode(session.sessionTranscript!!)
        val deviceRequest = session.deviceRequest?.let {
            DeviceRequest.fromDataItem(Cbor.decode(it))
        }
        try {
            deviceResponse.verify(
                sessionTranscript = sessionTranscriptDataItem,
                deviceRequest = deviceRequest,
                documentTypeRepository = documentTypeRepo,
            )
            headerLines.add(
                ResultLine(
                    "Device Response",
                    "Verified"
                )
            )
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            headerLines.add(
                ResultLine(
                    "Device Response",
                    "Error verifying: $e"
                )
            )
        }

        var addedDocumentPage = false
        for (document in deviceResponse.documents) {
            val lines = headerLines.toMutableList()
            try {
                val trustResult = trustManager.verify(
                    chain = document.issuerCertChain.certificates,
                    docType = document.docType,
                )
                if (trustResult.isTrusted) {
                    val tp = trustResult.trustPoints[0]
                    val name = tp.metadata.displayName ?: tp.certificate.subject.name
                    lines.add(ResultLine("Issuer", "In trust list ($name)"))
                } else {
                    if (document.issuerCertChain.certificates.size > 0) {
                        val name = document.issuerCertChain.certificates.first().subject.name
                        lines.add(ResultLine("Issuer", "Not in trust list ($name)"))
                    } else {
                        lines.add(ResultLine("Issuer", "Not signed by issuer"))
                    }
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                lines.add(
                    ResultLine(
                        "Document",
                        "Verification failed: $e"
                    )
                )
            }

            lines.add(ResultLine("DocType", document.docType))
            document.issuerNamespaces.data.forEach { (namespaceName, issuerSignedItemsMap) ->
                lines.add(ResultLine("Namespace", namespaceName))
                issuerSignedItemsMap.forEach { (dataElementName, issuerSignedItem) ->
                    val renderedValue = Cbor.toDiagnostics(
                        issuerSignedItem.dataElementValue,
                        setOf(
                            DiagnosticOption.PRETTY_PRINT,
                            DiagnosticOption.BSTR_PRINT_LENGTH
                        )
                    )
                    lines.add(ResultLine(dataElementName, renderedValue))
                }
            }
            document.deviceNamespaces.data.forEach { (namespaceName, dataElementsMap) ->
                lines.add(ResultLine("Namespace (device-signed)", namespaceName))
                dataElementsMap.forEach { (dataElementName, dataElementValue) ->
                    val renderedValue = Cbor.toDiagnostics(
                        dataElementValue,
                        setOf(
                            DiagnosticOption.PRETTY_PRINT,
                            DiagnosticOption.BSTR_PRINT_LENGTH
                        )
                    )
                    lines.add(ResultLine(dataElementName, renderedValue))
                }
            }
            pages.add(ResultPage(lines))
            addedDocumentPage = true
        }
        for (zkDocument in deviceResponse.zkDocuments) {
            val lines = headerLines.toMutableList()
            val zkSystemRepository = getZkSystemRepository()
            val trustManager = getIssuerTrustManager()

            try {
                val zkSystemSpec = zkSystemRepository.getAllZkSystemSpecs().find {
                    it.id == zkDocument.documentData.zkSystemSpecId
                }
                if (zkSystemSpec == null) {
                    lines.add(
                        ResultLine(
                            "ZK proof",
                            "ZK System Spec ID ${zkDocument.documentData.zkSystemSpecId} was not found."
                        )
                    )
                } else {

                    zkSystemRepository.lookup(zkSystemSpec.system)
                        ?.verifyProof(
                            zkDocument,
                            zkSystemSpec,
                            Cbor.decode(session.sessionTranscript!!)
                        )
                        ?: throw IllegalStateException("Zk System '${zkSystemSpec.system}' was not found.")
                    lines.add(
                        ResultLine(
                            "ZK proof",
                            "Successfully validated proof \uD83E\uDE84"
                        )
                    )
                }

                if (zkDocument.documentData.msoX5chain == null) {
                    lines.add(ResultLine("Issuer", "No msoX5chain in ZkDocumentData"))
                } else {
                    val trustResult =
                        trustManager.verify(
                            chain = zkDocument.documentData.msoX5chain!!.certificates,
                            docType = zkDocument.documentData.docType,
                        )
                    if (trustResult.isTrusted) {
                        val tp = trustResult.trustPoints[0]
                        val name = tp.metadata.displayName ?: tp.certificate.subject.name
                        lines.add(ResultLine("Issuer", "In trust list ($name)"))
                    } else {
                        val name =
                            zkDocument.documentData.msoX5chain!!.certificates.first().subject.name
                        lines.add(ResultLine("Issuer", "Not in trust list ($name)"))
                    }
                }

                for ((nameSpaceName, dataElements) in zkDocument.documentData.issuerSigned) {
                    lines.add(ResultLine("Namespace", nameSpaceName))
                    for ((dataElementName, dataElementValue) in dataElements) {
                        val valueStr = Cbor.toDiagnostics(
                            dataElementValue,
                            setOf(
                                DiagnosticOption.PRETTY_PRINT,
                                DiagnosticOption.EMBEDDED_CBOR,
                                DiagnosticOption.BSTR_PRINT_LENGTH,
                            )
                        )
                        lines.add(
                            ResultLine(
                                dataElementName,
                                valueStr,
                            )
                        )
                    }
                }
                for ((nameSpaceName, dataElements) in zkDocument.documentData.deviceSigned) {
                    lines.add(ResultLine("Namespace (device-signed)", nameSpaceName))
                    for ((dataElementName, dataElementValue) in dataElements) {
                        val valueStr = Cbor.toDiagnostics(
                            dataElementValue,
                            setOf(
                                DiagnosticOption.PRETTY_PRINT,
                                DiagnosticOption.EMBEDDED_CBOR,
                                DiagnosticOption.BSTR_PRINT_LENGTH,
                            )
                        )
                        lines.add(
                            ResultLine(
                                dataElementName,
                                valueStr,
                            )
                        )
                    }
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                e.printStackTrace()
                lines.add(
                    ResultLine(
                        "ZK Verification",
                        "Failed with error $e"
                    )
                )
            }
            pages.add(ResultPage(lines))
            addedDocumentPage = true
        }
        for (otherDocument in deviceResponse.otherDocuments) {
            val lines = headerLines.toMutableList()
            lines.add(ResultLine("OtherDocument", otherDocument.docFormat))
            if (otherDocument.docFormat == "dc+sd-jwt") {
                val compactSerialization = otherDocument.decompressData().decodeToString()
                val sessionTranscriptBytes = Tagged(
                    tagNumber = Tagged.ENCODED_CBOR,
                    taggedItem = Bstr(Cbor.encode(sessionTranscriptDataItem))
                )
                val expectedNonce = Crypto.digest(
                    Algorithm.SHA256,
                    Cbor.encode(sessionTranscriptBytes)
                ).toBase64Url()
                handleGetDataAppendSdJwt(
                    compactSerialization = compactSerialization,
                    lines = lines,
                    expectedNonce = expectedNonce,
                    expectedAudience = otherDocument.expectedAudience,
                )
            }
            pages.add(ResultPage(lines))
            addedDocumentPage = true
        }
        // TODO: handle encryptedDocuments too
        if (!addedDocumentPage) {
            pages.add(ResultPage(headerLines))
        }
    }
    return pages
}

private suspend fun handleGetDataSdJwt(
    session: Session,
    dcProtocol: String?,
    clientIdToUse: String,
): List<ResultPage> {
    val pages = mutableListOf<ResultPage>()
    val expectedNonce = session.nonce.toByteArray().toBase64Url()

    for (presentationString in session.verifiablePresentations) {
        val lines = mutableListOf<ResultLine>()

        if (dcProtocol != null) {
            lines.add(ResultLine("W3C DC Protocol", dcProtocol))
        }

        handleGetDataAppendSdJwt(
            compactSerialization = presentationString,
            lines = lines,
            expectedNonce = expectedNonce,
            expectedAudience = clientIdToUse,
        )
        pages.add(ResultPage(lines))
    }
    return pages
}

private suspend fun handleGetDataAppendSdJwt(
    compactSerialization: String,
    lines: MutableList<ResultLine>,
    expectedNonce: String,
    expectedAudience: String?,
    atTime: Instant = Clock.System.now(),
) {
    val trustManager = getIssuerTrustManager()

    Logger.d(TAG, "Handling SD-JWT: $compactSerialization")
    val (sdJwt, sdJwtKb) = if (compactSerialization.endsWith("~")) {
        Pair(SdJwt.fromCompactSerialization(compactSerialization), null)
    } else {
        val sdJwtKb = SdJwtKb.fromCompactSerialization(compactSerialization)
        Pair(sdJwtKb.sdJwt, sdJwtKb)
    }
    val issuerCert = sdJwt.x5c?.certificates?.first()
    if (issuerCert == null) {
        lines.add(ResultLine("Error", "Issuer-signed key not in `x5c` in header"))
    } else {
        val trustResult = trustManager.verify(sdJwt.x5c!!.certificates)
        if (trustResult.isTrusted) {
            val tp = trustResult.trustPoints[0]
            val name = tp.metadata.displayName ?: tp.certificate.subject.name
            lines.add(ResultLine("Issuer", "In trust list ($name)"))
        } else {
            val name = issuerCert.subject.name
            lines.add(ResultLine("Issuer", "Not in trust list ($name)"))
        }
    }
    if (sdJwtKb == null && sdJwt.jwtBody["cnf"] != null) {
        lines.add(
            ResultLine(
                "Error",
                "`cnf` claim present but we got a SD-JWT, not a SD-JWT+KB"
            )
        )
    }

    if (sdJwtKb != null && issuerCert != null) {
        try {
            var receivedAudience = ""
            val processedJwt = sdJwtKb.verify(
                issuerKey = issuerCert.publicKey,
                checkNonce = { nonce -> nonce == expectedNonce },
                checkAudience = { audience ->
                    receivedAudience = audience
                    expectedAudience != null && audience == expectedAudience
                },
                checkCreationTime = { creationTime ->
                    (atTime - creationTime).absoluteValue < 5.minutes
                },
                transactionData = listOf()
            )
            val validFrom = sdJwt.validFrom
            val validUntil = sdJwt.validUntil
            if (validFrom != null && atTime < validFrom) {
                throw IllegalStateException("SD-JWT is not yet valid")
            }
            if (validUntil != null && atTime >= validUntil) {
                throw IllegalStateException("SD-JWT is not valid anymore")
            }
            lines.add(ResultLine("Key Binding", "Verified"))
            lines.add(ResultLine("Audience", receivedAudience))

            for ((claimName, claimValue) in processedJwt) {
                val claimValueStr = prettyJson.encodeToString(claimValue)
                lines.add(ResultLine(claimName, claimValueStr))
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            lines.add(ResultLine("Key Binding", "Error validating: $e"))
        }
    } else if (issuerCert != null) {
        try {
            val processedJwt = sdJwt.verify(issuerCert.publicKey)
            val validFrom = sdJwt.validFrom
            val validUntil = sdJwt.validUntil
            if (validFrom != null && atTime < validFrom) {
                throw IllegalStateException("SD-JWT is not yet valid")
            }
            if (validUntil != null && atTime >= validUntil) {
                throw IllegalStateException("SD-JWT is not valid anymore")
            }
            for ((claimName, claimValue) in processedJwt) {
                val claimValueStr = prettyJson.encodeToString(claimValue)
                lines.add(ResultLine(claimName, claimValueStr))
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            lines.add(ResultLine("Error", "Error validating signature: $e"))
        }
    }
}

// defined in ISO 18013-7 Annex B
private suspend fun createSessionTranscriptOpenID4VP(
    clientId: String,
    responseUri: String,
    authorizationRequestNonce: String?,
    mdocGeneratedNonce: String?
): ByteArray {
    val clientIdHash = Crypto.digest(
        Algorithm.SHA256,
        Cbor.encode(
            buildCborArray {
                add(clientId)
                mdocGeneratedNonce?.let { add(it) }
            }
        )
    )

    val responseUriHash = Crypto.digest(
        Algorithm.SHA256,
        Cbor.encode(
            buildCborArray {
                add(responseUri)
                mdocGeneratedNonce?.let { add(it) }
            }
        )
    )

    return Cbor.encode(
        buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray {
                add(clientIdHash)
                add(responseUriHash)
                authorizationRequestNonce?.let { add(it) }
            }
        }
    )
}

private suspend fun calcDcRequest(
    sessionId: String,
    documentTypeRepository: DocumentTypeRepository,
    format: String,
    session: Session,
    request: SingleDocumentCannedRequest,
    protocol: Protocol,
    nonce: ByteString,
    origin: String,
    readerKey: EcPrivateKey,
    readerPublicKey: EcPublicKeyDoubleCoordinate,
    readerAuthKey: AsymmetricKey.X509Certified,
    signRequest: Boolean,
    encryptResponse: Boolean,
): DCBeginResponse {
    when (protocol) {
        Protocol.W3C_DC_MDOC_API -> {
            return DCBeginResponse(
                sessionId = sessionId,
                dcRequestProtocol = "org-iso-mdoc",
                dcRequestString = mdocCalcDcRequestStringMdocApi(
                    documentTypeRepository,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    session,
                    session.issuerIdentifiers,
                    session.deviceRequestVersion,
                    session.uniqueDocSetRequired,
                ),
                dcRequestProtocol2 = null,
                dcRequestString2 = null
            )
        }
        Protocol.W3C_DC_OPENID4VP_24 -> {
            return DCBeginResponse(
                sessionId = sessionId,
                dcRequestProtocol = "openid4vp",
                dcRequestString = calcDcRequestStringOpenID4VP(
                    OpenID4VP.Version.DRAFT_24,
                    documentTypeRepository,
                    format,
                    session,
                    null,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    signRequest,
                    encryptResponse,
                    OpenID4VP.ResponseMode.DC_API,
                    null
                ),
                dcRequestProtocol2 = null,
                dcRequestString2 = null
            )
        }
        Protocol.W3C_DC_OPENID4VP_29 -> {
            return DCBeginResponse(
                sessionId = sessionId,
                dcRequestProtocol = if (signRequest) "openid4vp-v1-signed" else "openid4vp-v1-unsigned",
                dcRequestString = calcDcRequestStringOpenID4VP(
                    OpenID4VP.Version.DRAFT_29,
                    documentTypeRepository,
                    format,
                    session,
                    null,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    signRequest,
                    encryptResponse,
                    OpenID4VP.ResponseMode.DC_API,
                    null
                ),
                dcRequestProtocol2 = null,
                dcRequestString2 = null
            )
        }
        Protocol.W3C_DC_OPENID4VP_29_AND_MDOC_API -> {
            return DCBeginResponse(
                sessionId = sessionId,
                dcRequestProtocol = if (signRequest) "openid4vp-v1-signed" else "openid4vp-v1-unsigned",
                dcRequestString = calcDcRequestStringOpenID4VP(
                    OpenID4VP.Version.DRAFT_29,
                    documentTypeRepository,
                    format,
                    session,
                    null,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    signRequest,
                    encryptResponse,
                    OpenID4VP.ResponseMode.DC_API,
                    null
                ),
                dcRequestProtocol2 = "org-iso-mdoc",
                dcRequestString2 = mdocCalcDcRequestStringMdocApi(
                    documentTypeRepository,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    session,
                    session.issuerIdentifiers,
                    session.deviceRequestVersion,
                    session.uniqueDocSetRequired,
                ),
            )
        }
        Protocol.W3C_DC_OPENID4VP_24_AND_MDOC_API -> {
            return DCBeginResponse(
                sessionId = sessionId,
                dcRequestProtocol = "openid4vp",
                dcRequestString = calcDcRequestStringOpenID4VP(
                    OpenID4VP.Version.DRAFT_24,
                    documentTypeRepository,
                    format,
                    session,
                    null,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    signRequest,
                    encryptResponse,
                    OpenID4VP.ResponseMode.DC_API,
                    null
                ),
                dcRequestProtocol2 = "org-iso-mdoc",
                dcRequestString2 = mdocCalcDcRequestStringMdocApi(
                    documentTypeRepository,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    session,
                    session.issuerIdentifiers,
                    session.deviceRequestVersion,
                    session.uniqueDocSetRequired,
                ),
            )
        }
        Protocol.W3C_DC_MDOC_API_AND_OPENID4VP_29 -> {
            return DCBeginResponse(
                sessionId = sessionId,
                dcRequestProtocol = "org-iso-mdoc",
                dcRequestString = mdocCalcDcRequestStringMdocApi(
                    documentTypeRepository,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    session,
                    session.issuerIdentifiers,
                    session.deviceRequestVersion,
                    session.uniqueDocSetRequired,
                ),
                dcRequestProtocol2 = if (signRequest) "openid4vp-v1-signed" else "openid4vp-v1-unsigned",
                dcRequestString2 = calcDcRequestStringOpenID4VP(
                    OpenID4VP.Version.DRAFT_29,
                    documentTypeRepository,
                    format,
                    session,
                    null,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    signRequest,
                    encryptResponse,
                    OpenID4VP.ResponseMode.DC_API,
                    null
                ),
            )
        }
        Protocol.W3C_DC_MDOC_API_AND_OPENID4VP_24 -> {
            return DCBeginResponse(
                sessionId = sessionId,
                dcRequestProtocol = "org-iso-mdoc",
                dcRequestString = mdocCalcDcRequestStringMdocApi(
                    documentTypeRepository,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    session,
                    session.issuerIdentifiers,
                    session.deviceRequestVersion,
                    session.uniqueDocSetRequired,
                ),
                dcRequestProtocol2 = "openid4vp",
                dcRequestString2 = calcDcRequestStringOpenID4VP(
                    OpenID4VP.Version.DRAFT_24,
                    documentTypeRepository,
                    format,
                    session,
                    null,
                    request,
                    nonce,
                    origin,
                    readerKey,
                    readerPublicKey,
                    readerAuthKey,
                    signRequest,
                    encryptResponse,
                    OpenID4VP.ResponseMode.DC_API,
                    null
                ),
            )
        }
        else -> {
            throw IllegalStateException("Unsupported protocol $protocol")
        }
    }
}

internal suspend fun calcDcRequestNewRawDcql(
    rawDcql: String,
    exchangeProtocols: List<String>,
    sessionId: String,
    documentTypeRepository: DocumentTypeRepository,
    session: Session,
    nonce: ByteString,
    origin: String,
    readerKey: EcPrivateKey,
    readerPublicKey: EcPublicKeyDoubleCoordinate,
    readerAuthKey: AsymmetricKey.X509Certified,
    signRequest: Boolean,
    encryptResponse: Boolean,
): DCBeginResponse {
    val rawDcqlJson = Json.decodeFromStringBounded(JsonObject.serializer(), rawDcql)
    val dcqlToUse = VerificationUtil.injectIssuerIdentifiersIntoDcql(rawDcqlJson, session.issuerIdentifiers)
    val requests = exchangeProtocols.map { exchangeProtocol ->
        val multipleForProtocol = if (exchangeProtocol == "org-iso-mdoc") {
            !session.uniqueDocSetRequired
        } else {
            session.multiple
        }
        VerificationUtil.generateDcRequestDcql(
            exchangeProtocols = listOf(exchangeProtocol),
            dcql = VerificationUtil.injectMultipleIntoDcql(dcqlToUse, multipleForProtocol),
            nonce = nonce,
            origin = origin,
            responseEncryptionKey = if (encryptResponse) readerKey.publicKey else null,
            verifierIdentities = buildList {
                if (signRequest) {
                    add(
                        VerifierIdentity(
                            key = readerAuthKey,
                            clientId = "x509_san_dns:${session.host}"
                        )
                    )
                }
            },
            deviceRequestVersion = session.deviceRequestVersion
        )["requests"]!!.jsonArray[0].jsonObject.also { req ->
            if (exchangeProtocol == "org-iso-mdoc") {
                session.deviceRequest =
                    req["data"]!!.jsonObject["deviceRequest"]!!.jsonPrimitive.content.fromBase64Url()
            }
        }
    }

    val dcRequestProtocol = requests[0]["protocol"]!!.jsonPrimitive.content
    val dcRequestString = Json.encodeToString(requests[0]["data"]!!.jsonObject)
    val (dcRequestProtocol2, dcRequestString2) = if (requests.size > 1) {
        Pair(
            requests[1]["protocol"]!!.jsonPrimitive.content,
            Json.encodeToString(requests[1]["data"]!!.jsonObject)
        )
    } else {
        Pair(null, null)
    }
    session.offeredDcProtocols = listOfNotNull(dcRequestProtocol, dcRequestProtocol2)
    return DCBeginResponse(
        sessionId = sessionId,
        dcRequestProtocol = dcRequestProtocol,
        dcRequestString = dcRequestString,
        dcRequestProtocol2 = dcRequestProtocol2,
        dcRequestString2 = dcRequestString2
    )
}

private suspend fun calcDcRequestNew(
    exchangeProtocols: List<String>,
    sessionId: String,
    documentTypeRepository: DocumentTypeRepository,
    format: String,
    session: Session,
    request: SingleDocumentCannedRequest,
    protocol: Protocol,
    nonce: ByteString,
    origin: String,
    readerKey: EcPrivateKey,
    readerPublicKey: EcPublicKeyDoubleCoordinate,
    readerAuthKey: AsymmetricKey.X509Certified,
    signRequest: Boolean,
    encryptResponse: Boolean,
): DCBeginResponse {
    val zkSystemSpecs = if (request.mdocRequest?.useZkp == true) {
        getZkSystemRepository().getAllZkSystemSpecs()
    } else {
        emptyList()
    }
    val dcql = if (format == "vc") {
        request.jsonRequest!!.toDcql()
    } else {
        request.mdocRequest!!.toDcql(zkSystemSpecs)
    }
    val dcqlToUse = VerificationUtil.injectIssuerIdentifiersIntoDcql(dcql, session.issuerIdentifiers)
    Logger.i(TAG, "using VerificationUtil.generateDcRequestDcql()")
    val requests = exchangeProtocols.map { exchangeProtocol ->
        val multipleForProtocol = if (exchangeProtocol == "org-iso-mdoc") {
            !session.uniqueDocSetRequired
        } else {
            session.multiple
        }
        VerificationUtil.generateDcRequestDcql(
            exchangeProtocols = listOf(exchangeProtocol),
            dcql = VerificationUtil.injectMultipleIntoDcql(dcqlToUse, multipleForProtocol),
            nonce = nonce,
            origin = origin,
            responseEncryptionKey = if (encryptResponse) readerKey.publicKey else null,
            verifierIdentities = buildList {
                if (signRequest) {
                    add(VerifierIdentity(readerAuthKey, "x509_san_dns:${session.host}"))
                }
            },
            deviceRequestVersion = session.deviceRequestVersion
        )["requests"]!!.jsonArray[0].jsonObject.also { req ->
            if (exchangeProtocol == "org-iso-mdoc") {
                session.deviceRequest =
                    req["data"]!!.jsonObject["deviceRequest"]!!.jsonPrimitive.content.fromBase64Url()
            }
        }
    }

    val dcRequestProtocol = requests[0]["protocol"]!!.jsonPrimitive.content
    val dcRequestString = Json.encodeToString(requests[0]["data"]!!.jsonObject)
    val (dcRequestProtocol2, dcRequestString2) = if (requests.size > 1) {
        Pair(
            requests[1]["protocol"]!!.jsonPrimitive.content,
            Json.encodeToString(requests[1]["data"]!!.jsonObject)
        )
    } else {
        Pair(null, null)
    }
    return DCBeginResponse(
        sessionId = sessionId,
        dcRequestProtocol = dcRequestProtocol,
        dcRequestString = dcRequestString,
        dcRequestProtocol2 = dcRequestProtocol2,
        dcRequestString2 = dcRequestString2
    )
}

private suspend fun calcDcRequestStringOpenID4VPforDCQL(
    version: OpenID4VP.Version,
    session: Session,
    nonce: ByteString,
    readerPublicKey: EcPublicKeyDoubleCoordinate,
    readerAuthKey: AsymmetricKey.X509Certified,
    signRequest: Boolean,
    encryptResponse: Boolean,
    dcql: JsonObject,
    responseMode: OpenID4VP.ResponseMode,
    responseUri: String?
): String {
    return OpenID4VP.generateRequest(
        version = version,
        origin = session.origin,
        nonce = nonce.toByteArray().toBase64Url(),
        responseEncryptionKey = if (encryptResponse) readerPublicKey else null,
        verifierIdentities = buildList {
            if (signRequest) {
                add(VerifierIdentity(readerAuthKey, "x509_san_dns:${session.host}"))
            }
        },
        responseMode = responseMode,
        responseUri = responseUri,
        dcqlQuery = dcql
    ).toString()
}

private suspend fun calcDcRequestStringOpenID4VP(
    version: OpenID4VP.Version,
    documentTypeRepository: DocumentTypeRepository,
    format: String,
    session: Session,
    rawDcql: String?,
    request: SingleDocumentCannedRequest?,
    nonce: ByteString,
    origin: String,
    readerKey: EcPrivateKey,
    readerPublicKey: EcPublicKeyDoubleCoordinate,
    readerAuthKey: AsymmetricKey.X509Certified,
    signRequest: Boolean,
    encryptResponse: Boolean,
    responseMode: OpenID4VP.ResponseMode,
    responseUri: String?
): String {
    val zkSystemSpecs = if (request?.mdocRequest?.useZkp == true) {
        getZkSystemRepository().getAllZkSystemSpecs()
    } else {
        emptyList()
    }

    val dcql = VerificationUtil.injectMultipleIntoDcql(
        if (rawDcql != null) {
            val rawDcqlJson = Json.decodeFromStringBounded(JsonObject.serializer(), rawDcql)
            VerificationUtil.injectIssuerIdentifiersIntoDcql(rawDcqlJson, session.issuerIdentifiers)
        } else {
            require(request != null) { "request cannot be null" }
            val baseDcql = if (format == "vc") {
                request.jsonRequest!!.toDcql()
            } else {
                request.mdocRequest!!.toDcql(zkSystemSpecs)
            }
            VerificationUtil.injectIssuerIdentifiersIntoDcql(baseDcql, session.issuerIdentifiers)
        },
        session.multiple
    )
    return calcDcRequestStringOpenID4VPforDCQL(
        version = version,
        session = session,
        nonce = nonce,
        readerPublicKey = readerPublicKey,
        readerAuthKey = readerAuthKey,
        signRequest = signRequest,
        encryptResponse = encryptResponse,
        dcql = dcql,
        responseMode = responseMode,
        responseUri = responseUri
    )
}

private suspend fun mdocCalcDcRequestStringMdocApi(
    documentTypeRepository: DocumentTypeRepository,
    request: SingleDocumentCannedRequest,
    nonce: ByteString,
    origin: String,
    readerKey: EcPrivateKey,
    readerPublicKey: EcPublicKeyDoubleCoordinate,
    readerAuthKey: AsymmetricKey.X509Certified,
    session: Session,
    issuerIdentifiers: List<ByteString> = emptyList(),
    deviceRequestVersion: String? = null,
    uniqueDocSetRequired: Boolean = true,
): String {
    val zkSystemSpecs: List<ZkSystemSpec> = if (request.mdocRequest!!.useZkp) {
        getZkSystemRepository().getAllZkSystemSpecs()
    } else {
        emptyList()
    }
    val dcql = VerificationUtil.injectMultipleIntoDcql(
        VerificationUtil.injectIssuerIdentifiersIntoDcql(
            request.mdocRequest!!.toDcql(zkSystemSpecs),
            issuerIdentifiers
        ),
        !uniqueDocSetRequired
    )
    val dcRequest = VerificationUtil.generateDcRequestDcql(
        exchangeProtocols = listOf("org-iso-mdoc"),
        dcql = dcql,
        nonce = nonce,
        origin = origin,
        responseEncryptionKey = readerPublicKey,
        verifierIdentities = listOf(VerifierIdentity(readerAuthKey, "")),
        deviceRequestVersion = deviceRequestVersion
    )
    val dataObj = dcRequest["requests"]!!.jsonArray[0].jsonObject["data"]!!.jsonObject
    session.deviceRequest = dataObj["deviceRequest"]!!.jsonPrimitive.content.fromBase64Url()
    return Json.encodeToString(dataObj)
}

private suspend fun AnnexACalcRequest(
    requestFormat: String,
    requestDocType: String,
    requestId: String,
    multiDocumentRequestId: String,
    rawDcql: String,
    readerAuthKey: AsymmetricKey.X509Certified,
    sessionTranscript: DataItem,
    issuerIdentifiers: List<ByteString> = emptyList(),
    deviceRequestVersion: String? = null,
    uniqueDocSetRequired: Boolean = true,
): DeviceRequest {
    val isVersion10 = deviceRequestVersion != null && deviceRequestVersion.mdocVersionCompareTo("1.1") < 0
    val dcql = if (requestId.isNotEmpty()) {
        val request = lookupWellknownRequest(requestFormat, requestDocType, requestId)
        if (requestFormat == "mdoc") {
            val zkSystemSpecs: List<ZkSystemSpec> = if (request.mdocRequest!!.useZkp) {
                getZkSystemRepository().getAllZkSystemSpecs()
            } else {
                emptyList()
            }
            request.mdocRequest!!.toDcql(zkSystemSpecs)
        } else {
            check(requestFormat == "vc") { "unexpected request format $requestFormat" }
            request.jsonRequest!!.toDcql()
        }
    } else {
        val dcqlString = if (multiDocumentRequestId.isNotEmpty()) {
            wellKnownMultipleDocumentRequests.find { it.id == multiDocumentRequestId }!!.dcqlString
        } else {
            rawDcql
        }
        Json.decodeFromStringBounded(JsonObject.serializer(), dcqlString)
    }
    val dcqlJson = if (isVersion10) {
        dcql
    } else {
        VerificationUtil.injectMultipleIntoDcql(
            VerificationUtil.injectIssuerIdentifiersIntoDcql(
                dcql,
                issuerIdentifiers
            ),
            !uniqueDocSetRequired
        )
    }
    return buildDeviceRequestFromDcql(
        dcql = dcqlJson,
        sessionTranscript = sessionTranscript,
        version = deviceRequestVersion,
    ) {
        if (isVersion10) {
            signDocRequests(readerKey = readerAuthKey)
        } else {
            addReaderAuthAll(readerKey = readerAuthKey)
        }
    }
}

private const val BROWSER_HANDOVER_V1 = "BrowserHandoverv1"
private const val ANDROID_CREDENTIAL_DOCUMENT_VERSION = "ANDROID-HPKE-v1"

private fun parseCredentialDocument(encodedCredentialDocument: ByteArray
): Pair<ByteArray, EcPublicKey> {
    val map = Cbor.decode(encodedCredentialDocument)
    val version = map["version"].asTstr
    if (!version.equals(ANDROID_CREDENTIAL_DOCUMENT_VERSION)) {
        throw IllegalArgumentException("Unexpected version $version")
    }
    val encryptionParameters = map["encryptionParameters"]
    val pkEm = encryptionParameters["pkEm"].asBstr
    val encapsulatedPublicKey =
        EcPublicKeyDoubleCoordinate.fromUncompressedPointEncoding(EcCurve.P256, pkEm)
    val cipherText = map["cipherText"].asBstr
    return Pair(cipherText, encapsulatedPublicKey)
}

//    SessionTranscript = [
//      null, // DeviceEngagementBytes not available
//      null, // EReaderKeyBytes not available
//      AndroidHandover // defined below
//    ]
//
//    From https://github.com/WICG/mobile-document-request-api
//
//    BrowserHandover = [
//      "BrowserHandoverv1",
//      nonce,
//      OriginInfoBytes, // origin of the request as defined in ISO/IEC 18013-7
//      RequesterIdentity, // ? (omitting)
//      pkRHash
//    ]
private fun generateBrowserSessionTranscript(
    nonce: ByteString,
    origin: String,
    requesterIdHash: ByteArray
): ByteArray {
    // TODO: Instead of hand-rolling this, we should use OriginInfoDomain which
    //   uses `domain` instead of `baseUrl` which is what the latest version of 18013-7
    //   calls for.
    val originInfoBytes = Cbor.encode(
        buildCborMap {
            put("cat", 1)
            put("type", 1)
            putCborMap("details") {
                put("baseUrl", origin)
            }
        }
    )
    return Cbor.encode(
        buildCborArray {
            add(Simple.NULL) // DeviceEngagementBytes
            add(Simple.NULL) // EReaderKeyBytes
            addCborArray {
                add(BROWSER_HANDOVER_V1)
                add(nonce.toByteArray())
                add(originInfoBytes)
                add(requesterIdHash)
            }
        }
    )
}
