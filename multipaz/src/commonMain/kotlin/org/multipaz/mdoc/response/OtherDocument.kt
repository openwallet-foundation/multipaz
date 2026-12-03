package org.multipaz.mdoc.response

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.mdoc.util.asDocRequestIds
import org.multipaz.mdoc.util.validateDocRequestIds
import org.multipaz.presentment.TransactionData
import org.multipaz.sdjwt.DelegatedSdJwt
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.util.toBase64Url
import org.multipaz.util.zlibInflate
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

private const val TAG = "OtherDocument"

/**
 * An SD-JWT presentation in an [OtherDocument].
 *
 * @property sdJwt the issuer-signed SD-JWT; for a delegation, its root.
 * @property sdJwtKb the SD-JWT with its Key Binding JWT, or `null` if there is none, or if the
 *   presentation is a delegation, see [delegatedSdJwt].
 * @property decompressedSize the size of the decompressed presentation.
 * @property delegatedSdJwt the Delegated SD-JWT, or `null` if it is not a delegation.
 */
internal data class ParsedSdJwtPresentation(
    val sdJwt: SdJwt,
    val sdJwtKb: SdJwtKb?,
    val decompressedSize: Int,
    val delegatedSdJwt: DelegatedSdJwt? = null,
) {
    /** Whether the holder signed the presentation: with a KB-JWT, or in the final hop of a delegation. */
    val keyBound: Boolean
        get() = sdJwtKb != null || delegatedSdJwt != null

    /**
     * The claims the holder signed, which carry the transaction responses: those of the KB-JWT, or
     * of the final signed JWT of a delegation. `null` if the presentation is not key bound.
     */
    val signedBody: JsonObject?
        get() = delegatedSdJwt?.let { it.keyBinding?.jwtBody ?: it.delegations.last().jwtBody }
            ?: sdJwtKb?.jwtBody
}

/**
 * A document in a [DeviceResponse] which isn't an ISO mdoc.
 *
 * @property docFormat the format of the document, e.g. "dc+sd-jwt".
 * @property data the compressed data of the document, using ZLIB (RFC 1950 + RFC 1951).
 * @property docRequestIds optional list of `DocRequest` indices in `DeviceRequest.docRequests`
 *   that this document responds to, or `null` if not specified.
 */
data class OtherDocument(
    val docFormat: String,
    val data: ByteString,
    val docRequestIds: List<Int>? = null,
) {
    init {
        if (docRequestIds != null) {
            validateDocRequestIds(docRequestIds)
        }
    }

    /**
     * List of verified transaction data which was sent in the request
     */
    lateinit var transactionData: List<TransactionData<*>>

    private var _expectedAudience: String? = null
    private var _keyBindingRequired: Boolean = true

    /**
     * The expected audience value that was verified against the Key Binding JWT's `aud` claim,
     * or `null` if [DeviceResponse.verify] (or [EncryptedDocuments.decrypt]) has not been called
     * yet, if the credential is keyless, or if [docFormat] is not `"dc+sd-jwt"`.
     */
    val expectedAudience: String?
        get() = _expectedAudience

    internal val keyBindingRequired: Boolean
        get() = _keyBindingRequired

    internal fun clearVerificationState() {
        _expectedAudience = null
        _keyBindingRequired = true
    }

    /**
     * Decompresses [data] using ZLIB (RFC 1950 + RFC 1951).
     *
     * @param maxSize maximum allowed uncompressed size in bytes. Defaults to
     *   [DEFAULT_MAX_DECOMPRESSED_SIZE].
     * @return the decompressed document bytes.
     * @throws IllegalArgumentException if [maxSize] is negative, decompression fails,
     *   or the decompressed payload exceeds [maxSize] bytes.
     */
    @Throws(
        IllegalArgumentException::class,
        CancellationException::class
    )
    suspend fun decompressData(
        maxSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE
    ): ByteArray = data.toByteArray().zlibInflate(maxSize = maxSize)

    internal suspend fun parseSdJwtPresentation(
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE
    ): ParsedSdJwtPresentation {
        val decompressed = decompressData(maxSize = maxDecompressedSize)
        val compactSerialization = decompressed.decodeToString()
        if (compactSerialization.contains("~~")) {
            val delegatedSdJwt = DelegatedSdJwt.fromCompactSerialization(compactSerialization)
            return ParsedSdJwtPresentation(
                sdJwt = delegatedSdJwt.rootSdJwt,
                sdJwtKb = null,
                decompressedSize = decompressed.size,
                delegatedSdJwt = delegatedSdJwt,
            )
        }
        return if (compactSerialization.endsWith("~")) {
            ParsedSdJwtPresentation(
                sdJwt = SdJwt.fromCompactSerialization(compactSerialization),
                sdJwtKb = null,
                decompressedSize = decompressed.size,
            )
        } else {
            val sdJwtKb = SdJwtKb.fromCompactSerialization(compactSerialization)
            ParsedSdJwtPresentation(
                sdJwt = sdJwtKb.sdJwt,
                sdJwtKb = sdJwtKb,
                decompressedSize = decompressed.size,
            )
        }
    }

    internal fun toDataItem() = buildCborMap {
        put("docFormat", docFormat)
        put("data", data.toByteArray())
        if (docRequestIds != null) {
            putCborArray("docRequestIds") {
                docRequestIds.forEach { add(it) }
            }
        }
    }

    internal suspend fun verify(
        sessionTranscript: DataItem,
        eReaderKey: AsymmetricKey?,
        transactionData: List<TransactionData<*>>,
        atTime: Instant,
        keyBindingRequired: Boolean = true,
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE,
        parsedSdJwt: ParsedSdJwtPresentation? = null,
        allowDelegation: Boolean = false,
        allowOpenDelegation: Boolean = false,
        allowMultipleDelegatePayloads: Boolean = false,
    ) {
        _expectedAudience = null
        _keyBindingRequired = keyBindingRequired
        when (docFormat) {
            "dc+sd-jwt" -> verifySdJwtVc(
                sessionTranscript = sessionTranscript,
                eReaderKey = eReaderKey,
                transactionData = transactionData,
                atTime = atTime,
                keyBindingRequired = keyBindingRequired,
                maxDecompressedSize = maxDecompressedSize,
                parsedSdJwt = parsedSdJwt,
                allowDelegation = allowDelegation,
                allowOpenDelegation = allowOpenDelegation,
                allowMultipleDelegatePayloads = allowMultipleDelegatePayloads,
            )
            else -> throw IllegalStateException("Unsupported OtherDocument format '$docFormat'")
        }
    }

    internal suspend fun verifySdJwtVc(
        sessionTranscript: DataItem,
        eReaderKey: AsymmetricKey?,
        transactionData: List<TransactionData<*>>,
        atTime: Instant,
        keyBindingRequired: Boolean = true,
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE,
        parsedSdJwt: ParsedSdJwtPresentation? = null,
        allowDelegation: Boolean = false,
        allowOpenDelegation: Boolean = false,
        allowMultipleDelegatePayloads: Boolean = false,
    ) {
        val parsed = parsedSdJwt ?: parseSdJwtPresentation(maxDecompressedSize = maxDecompressedSize)
        // The issuer-signed claims, including `vct` and the validity, are those of the root of a delegation.
        val sdJwt = parsed.sdJwt
        val sdJwtKb = parsed.sdJwtKb
        val delegatedSdJwt = parsed.delegatedSdJwt

        val issuerCertChain = sdJwt.x5c
            ?: throw IllegalStateException("Issuer-signed key not in `x5c` in header")
        val issuerLeafCert = issuerCertChain.certificates.firstOrNull()
            ?: throw IllegalStateException("Certificate chain in `x5c` header is empty")

        val expectedAudience: String?
        if (delegatedSdJwt != null || sdJwtKb != null) {
            val sessionTranscriptBytes = Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(sessionTranscript))
            )
            // Per ISO/IEC 18013-5 Second Edition Annex H.2, both `nonce` and `aud` in the
            // Key Binding JWT are `base64url(SHA-256(SessionTranscriptBytes))`.
            val expectedSessionTranscriptHash =
                Crypto.digest(Algorithm.SHA256, Cbor.encode(sessionTranscriptBytes)).toBase64Url()
            expectedAudience = expectedSessionTranscriptHash

            val issuerKey = issuerLeafCert.publicKey
            val checkNonce: (String) -> Boolean = { nonce ->
                expectedSessionTranscriptHash == nonce
            }
            val checkAudience: (String) -> Boolean = { audience ->
                expectedSessionTranscriptHash == audience
            }
            val checkCreationTime: (Instant) -> Boolean = { creationTime ->
                val drift = (atTime - creationTime).absoluteValue
                drift < 5.minutes
            }
            if (delegatedSdJwt != null) {
                check(allowDelegation) {
                    "Delegated SD-JWT presentation was not expected"
                }
                delegatedSdJwt.verify(
                    issuerKey = issuerKey,
                    checkNonce = checkNonce,
                    checkAudience = checkAudience,
                    checkCreationTime = checkCreationTime,
                    transactionData = transactionData,
                    allowOpenDelegation = allowOpenDelegation,
                    allowMultipleDelegatePayloads = allowMultipleDelegatePayloads,
                )
            } else if (sdJwtKb != null) {
                sdJwtKb.verify(
                    issuerKey = issuerKey,
                    checkNonce = checkNonce,
                    checkAudience = checkAudience,
                    checkCreationTime = checkCreationTime,
                    transactionData = transactionData
                )
            }
        } else {
            expectedAudience = null
            if (sdJwt.kbKey != null || sdJwt.jwtBody.containsKey("cnf")) {
                throw IllegalStateException("Key-bound SD-JWT VC presented without Key Binding JWT")
            }
            if (keyBindingRequired) {
                throw IllegalStateException("Keyless SD-JWT VC is not permitted when nonKeyBoundSupported is not true")
            }
            if (transactionData.isNotEmpty()) {
                throw IllegalStateException("Transaction data is not supported with keyless SD-JWT VC")
            }
            val processedPayload = sdJwt.verify(issuerLeafCert.publicKey)
            if (processedPayload.containsKey("cnf")) {
                throw IllegalStateException("Key-bound SD-JWT VC presented without Key Binding JWT")
            }
        }
        // Check validity
        val validFrom = sdJwt.validFrom ?: throw IllegalStateException("No nbf claim")
        val validUntil = sdJwt.validUntil ?: throw IllegalStateException("No exp claim")
        if (atTime < validFrom) {
            throw IllegalStateException("SD-JWT is not yet valid")
        }
        if (atTime >= validUntil) {
            throw IllegalStateException("SD-JWT is not valid anymore")
        }
        this.transactionData = transactionData
        this._expectedAudience = expectedAudience
    }

    companion object {
        /**
         * Default maximum allowed decompressed size in bytes for a single [OtherDocument]
         * payload (1 MiB).
         */
        const val DEFAULT_MAX_DECOMPRESSED_SIZE: Int = 1 * 1024 * 1024

        internal fun fromDataItem(dataItem: DataItem): OtherDocument {
            val docFormat = dataItem["docFormat"].asTstr
            val data = ByteString(dataItem["data"].asBstr)
            val docRequestIds = dataItem.getOrNull("docRequestIds")?.asDocRequestIds()
            return OtherDocument(
                docFormat = docFormat,
                data = data,
                docRequestIds = docRequestIds,
            )
        }
    }
}
