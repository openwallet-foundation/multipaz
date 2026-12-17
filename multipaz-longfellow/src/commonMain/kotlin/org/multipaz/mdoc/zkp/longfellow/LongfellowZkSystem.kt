package org.multipaz.mdoc.zkp.longfellow

import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.TimeZone
import kotlinx.datetime.format
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isEmpty
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborMap
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.X509Cert
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.util.Logger
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkDocumentData
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemSpec
import kotlin.time.Duration
import kotlin.time.Instant
import org.multipaz.cbor.putCborArray
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.request.RequestedClaim
import org.multipaz.util.toHex
import org.multipaz.util.truncateToWholeSeconds
import kotlin.collections.component1
import kotlin.collections.component2
import kotlin.collections.iterator

private data class CircuitEntry (
    val zkSystemSpec: ZkSystemSpec,
    val longfellowZkSystemSpec: LongfellowZkSystemSpec,
    val circuitBytes: ByteString,
)

/**
 * Abstract base class for Longfellow-based ZK systems implementing [ZkSystem].
 *
 * Provides core logic for proof generation and verification using native Longfellow
 * libraries. Circuit files are expected to be name with the format:
 * `<version>_<numAttributes>_<circuitHash>`.
 */
class LongfellowZkSystem(): ZkSystem {
    private val circuits: MutableList<CircuitEntry> = mutableListOf()

    override val systemSpecs: List<ZkSystemSpec>
        get() = this.circuits.map { it.zkSystemSpec }

    companion object {
        private const val TAG = "LongfellowZkSystem"

        // Matches the numeric error code in the native prover's message
        private val errorCodeRegex = Regex("""\d+""")

        private val isoTimestampRegex = Regex("""^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$""")

        private const val MAX_NAMESPACE_BYTES = 64
        private const val MAX_ATTR_ID_BYTES = 32
        private const val MAX_ATTR_CBOR_VALUE_BYTES = 64
        private const val MAX_V7_CBOR_ATTR_ID_BYTES = 32
        private const val MAX_V6_ATTR_COMBINED_BYTES = 96
        private const val CBOR_ELEMENT_VALUE_LABEL_BYTES = 13
        private const val P256_COORDINATE_BYTES = 32

        // MdocProof starts with 6 * 16-byte MACs plus two 32-byte commitment roots (96 + 32 + 32).
        private const val MIN_PROOF_BYTES = 160
        private const val MAX_PROOF_BYTES = 16 * 1024 * 1024
        private const val MAX_DOC_TYPE_BYTES = 256

        /**
         * Initializes the underlying Longfellow native or WebAssembly runtime.
         *
         * On Web targets (JS and WasmJS), this asynchronously compiles and instantiates the
         * Longfellow WebAssembly module so subsequent synchronous [generateProof] and [verifyProof]
         * calls do not need to compile WebAssembly on the main thread. Calling this method multiple
         * times is safe and idempotent. On JVM, Android, and iOS targets this is a no-op.
         */
        suspend fun initialize() {
            LongfellowNatives.initialize()
        }
    }

    override val name: String
        get() = "longfellow-libzk-v1"

    private fun getFormattedCoordinate(value: ByteString): String {
        return "0x" + value.toHex()
    }

    private fun formatDate(timestamp: Instant): String {
        return timestamp.truncateToWholeSeconds().toLocalDateTime(TimeZone.UTC).format(LocalDateTime.Formats.ISO) + "Z"
    }

    private fun cborByteStringHeaderSize(payloadLen: Int): Int = when {
        payloadLen <= 23 -> 1 + payloadLen
        payloadLen <= 255 -> 2 + payloadLen
        else -> 3 + payloadLen
    }

    private fun extractP256CoordinatesOrNull(cert: X509Cert): Pair<String, String>? {
        val pubKey = try {
            cert.publicKey
        } catch (_: IllegalStateException) {
            return null
        } catch (_: IllegalArgumentException) {
            return null
        }
        val ecKey = pubKey as? EcPublicKeyDoubleCoordinate ?: return null
        if (ecKey.curve != EcCurve.P256) {
            return null
        }
        if (ecKey.x.isEmpty() || ecKey.x.size > P256_COORDINATE_BYTES ||
            ecKey.y.isEmpty() || ecKey.y.size > P256_COORDINATE_BYTES
        ) {
            return null
        }
        return getFormattedCoordinate(ecKey.x) to getFormattedCoordinate(ecKey.y)
    }

    private fun validateNativeInputs(
        zkSpec: LongfellowZkSystemSpec,
        circuitBytes: ByteString,
        encodedSessionTranscript: ByteString,
        now: String,
        docType: String,
        attributes: List<NativeAttribute>,
    ): String? {
        if (circuitBytes.size == 0) {
            return "Circuit bytes must not be empty"
        }
        if (encodedSessionTranscript.size == 0) {
            return "Encoded session transcript must not be empty"
        }
        if (docType.isBlank() || docType.encodeToByteArray().size > MAX_DOC_TYPE_BYTES) {
            return "Invalid or oversized docType"
        }
        if (!isoTimestampRegex.matches(now) || now.encodeToByteArray().size != 20) {
            return "Timestamp '$now' must be a 20-byte ISO-8601 UTC string"
        }
        if (attributes.isEmpty() || attributes.size.toLong() != zkSpec.numAttributes) {
            return "Attribute count ${attributes.size} does not match circuit spec ${zkSpec.numAttributes}"
        }
        val expectedNamespace = attributes[0].namespace
        for (attr in attributes) {
            if (attr.namespace != expectedNamespace) {
                return "All disclosed attributes must belong to a single namespace"
            }
            val nsLen = attr.namespace.encodeToByteArray().size
            val idLen = attr.key.encodeToByteArray().size
            val valLen = attr.value.size
            if (nsLen == 0 || nsLen > MAX_NAMESPACE_BYTES) {
                return "Attribute namespace length $nsLen out of bounds (1..$MAX_NAMESPACE_BYTES)"
            }
            if (idLen == 0 || idLen > MAX_ATTR_ID_BYTES) {
                return "Attribute identifier length $idLen out of bounds (1..$MAX_ATTR_ID_BYTES)"
            }
            if (valLen == 0 || valLen > MAX_ATTR_CBOR_VALUE_BYTES) {
                return "Attribute value CBOR length $valLen out of bounds (1..$MAX_ATTR_CBOR_VALUE_BYTES)"
            }
            val cborIdLen = cborByteStringHeaderSize(idLen)
            if (zkSpec.version == 7L && cborIdLen > MAX_V7_CBOR_ATTR_ID_BYTES) {
                return "Attribute identifier CBOR length $cborIdLen exceeds v7 limit $MAX_V7_CBOR_ATTR_ID_BYTES"
            }
            if (zkSpec.version < 7L && cborIdLen + CBOR_ELEMENT_VALUE_LABEL_BYTES + valLen > MAX_V6_ATTR_COMBINED_BYTES) {
                return "Combined attribute CBOR length exceeds v6 limit $MAX_V6_ATTR_COMBINED_BYTES"
            }
        }
        return null
    }

    private fun findCircuitEntry(zkSystemSpec: ZkSystemSpec): CircuitEntry? {
        val reqHash = zkSystemSpec.getParam<String>("circuit_hash") ?: return null
        val reqVersion = zkSystemSpec.getParam<Long>("version")
        val reqNumAttributes = zkSystemSpec.getParam<Long>("num_attributes")
        val reqBlockEncHash = zkSystemSpec.getParam<Long>("block_enc_hash")
        val reqBlockEncSig = zkSystemSpec.getParam<Long>("block_enc_sig")
        return circuits
            .filter { circuitEntry ->
                val circuitSpec = circuitEntry.zkSystemSpec
                circuitSpec.getParam<String>("circuit_hash") == reqHash &&
                    (reqVersion == null || circuitSpec.getParam<Long>("version") == reqVersion) &&
                    (reqNumAttributes == null || circuitSpec.getParam<Long>("num_attributes") == reqNumAttributes) &&
                    (reqBlockEncHash == null || circuitSpec.getParam<Long>("block_enc_hash") == reqBlockEncHash) &&
                    (reqBlockEncSig == null || circuitSpec.getParam<Long>("block_enc_sig") == reqBlockEncSig)
            }
            .maxByOrNull { it.zkSystemSpec.getParam<Long>("version") ?: Long.MIN_VALUE }
    }

    private fun getLongfellowZkSystemSpec(zkSystemSpec: ZkSystemSpec): LongfellowZkSystemSpec? =
        findCircuitEntry(zkSystemSpec)?.longfellowZkSystemSpec

    private fun getCircuitBytes(zkSystemSpec: ZkSystemSpec): ByteString? =
        findCircuitEntry(zkSystemSpec)?.circuitBytes

    private fun parseCircuitFilename(circuitFileName: String): Pair<ZkSystemSpec, LongfellowZkSystemSpec>? {
        val circuitNameParts = circuitFileName.split("_")
        if (circuitNameParts.size != 5) {
            Logger.w(TAG, "$circuitFileName does not match expected " +
                "<version>_<numAttributes>_<blockEncHash>_<blockEncSig>_<hash>")
            return null
        }

        val version = circuitNameParts[0].toLongOrNull()
        if (version == null) {
            Logger.w(TAG, "$circuitFileName does not match expected format, could not find version number.")
            return null
        }

        val numAttributes = circuitNameParts[1].toLongOrNull()
        if (numAttributes == null) {
            Logger.w(TAG, "$circuitFileName does not match expected format, could not find number of attributes.")
            return null
        }

        val blockEncHash = circuitNameParts[2].toLongOrNull()
        if (blockEncHash == null) {
            Logger.w(TAG, "$circuitFileName does not match expected format, could not find blockEncHash.")
            return null
        }

        val blockEncSig = circuitNameParts[3].toLongOrNull()
        if (blockEncSig == null) {
            Logger.w(TAG, "$circuitFileName does not match expected format, could not find blockEncSig.")
            return null
        }

        val circuitHash = circuitNameParts[4]

        val spec = ZkSystemSpec(
            id = "${name}_${circuitFileName}",
            system = name,
        )
        spec.addParam("version", version)
        spec.addParam("circuit_hash", circuitHash)
        spec.addParam("num_attributes", numAttributes)
        spec.addParam("block_enc_hash", blockEncHash)
        spec.addParam("block_enc_sig", blockEncSig)

        val longfellowSpec = LongfellowZkSystemSpec(
            system = name,
            circuitHash = circuitHash,
            numAttributes = numAttributes,
            version = version,
            blockEncHash = blockEncHash,
            blockEncSig = blockEncSig
        )

        return Pair(spec, longfellowSpec)
    }

    private fun validateSingleEs256ProtectedHeader(
        structureName: String,
        circuitVersion: Long,
        protectedHeaders: Map<CoseLabel, DataItem>,
    ) {
        val algLabel = CoseNumberLabel(Cose.COSE_LABEL_ALG)
        val expectedAlg = Algorithm.ES256.coseAlgorithmIdentifier!!.toLong()
        val actualAlg = (protectedHeaders[algLabel] as? CborInt)?.asNumber
        if (protectedHeaders.size != 1 || actualAlg != expectedAlg) {
            throw IllegalArgumentException(
                "Longfellow ZK v$circuitVersion requires $structureName protectedHeaders to contain " +
                    "only alg=ES256 ($expectedAlg); got keys=${protectedHeaders.keys} (alg=$actualAlg)"
            )
        }
    }

    override fun generateProof(
        zkSystemSpec: ZkSystemSpec,
        document: MdocDocument,
        sessionTranscript: DataItem,
        timestamp: Instant
    ): ZkDocument {
        val deviceAuth = document.deviceAuth
        require(deviceAuth is DeviceAuth.Signature) {
            "Longfellow ZKP requires a key-bound mdoc with ECDSA deviceSignature " +
                "(got ${deviceAuth?.let { it::class.simpleName } ?: "null"})"
        }
        require(document.deviceNamespaces.data.isEmpty()) {
            "Longfellow ZKP does not support device-signed data elements"
        }
        val longfellowZkSystemSpec = getLongfellowZkSystemSpec(zkSystemSpec)
            ?: throw IllegalArgumentException("Circuit not found for system spec: $zkSystemSpec")
        val circuitBytes = getCircuitBytes(zkSystemSpec)
            ?: throw IllegalArgumentException("Circuit not found for system spec: $zkSystemSpec")

        if (longfellowZkSystemSpec.version <= 7L) {
            validateSingleEs256ProtectedHeader(
                structureName = "issuerAuth",
                circuitVersion = longfellowZkSystemSpec.version,
                protectedHeaders = document.issuerAuth.protectedHeaders,
            )
            validateSingleEs256ProtectedHeader(
                structureName = "deviceSignature",
                circuitVersion = longfellowZkSystemSpec.version,
                protectedHeaders = deviceAuth.signature.protectedHeaders,
            )
            val mso = try {
                document.mso
            } catch (e: Exception) {
                throw IllegalArgumentException("Failed to decode MSO from issuerAuth", e)
            }
            val deviceKey = mso.deviceKey as? EcPublicKeyDoubleCoordinate
            require(deviceKey != null && deviceKey.curve == EcCurve.P256) {
                "Longfellow ZKP requires an EC P-256 deviceKey in MSO"
            }
            require(
                mso.deviceKeyAuthorizedNamespaces.isEmpty() &&
                    mso.deviceKeyAuthorizedDataElements.isEmpty() &&
                    mso.deviceKeyInfo.isEmpty()
            ) {
                "Longfellow ZK v${longfellowZkSystemSpec.version} requires MSO deviceKeyInfo to " +
                    "contain only deviceKey (keyAuthorizations and keyInfo are not supported)"
            }
        }

        Logger.i(TAG, "Generating proof using $zkSystemSpec")

        // The Longfellow ZKP library expects `DeviceResponse` CBOR, and will grab the 1st document in the array.
        val longfellowDocBytes = Cbor.encode(
            buildCborMap {
                put("version", "1.0")
                putCborArray("documents") {
                    add(document.toDataItem())
                }
                put("status", DeviceResponse.STATUS_OK)
            }
        )
        val docType = document.docType
        val issuerCert = document.issuerCertChain.certificates.firstOrNull()
            ?: throw IllegalArgumentException("Document issuerCertChain must not be empty")
        val (x, y) = extractP256CoordinatesOrNull(issuerCert)
            ?: throw IllegalArgumentException("Longfellow ZKP requires an EC P-256 issuer certificate key")

        val attributes = mutableListOf<NativeAttribute>()
        val issuerSigned = mutableMapOf<String, Map<String, DataItem>>()
        document.issuerNamespaces.data.forEach { (namespaceName, issuerSignedItemsMap) ->
            val values = mutableMapOf<String, DataItem>()
            issuerSignedItemsMap.forEach { (dataElementName, issuerSignedItem) ->
                values.put(dataElementName, issuerSignedItem.dataElementValue)
                attributes.add(NativeAttribute(
                    key = dataElementName,
                    namespace = namespaceName,
                    value = Cbor.encode(issuerSignedItem.dataElementValue)
                ))
            }
            issuerSigned.put(namespaceName, values)
        }
        // According to Longfellow-ZK spec, can't have any fractional seconds.
        if (timestamp.nanosecondsOfSecond != 0) {
            Logger.w(TAG, "Dropping non-zero fractional seconds for timestamp $timestamp")
        }
        val adjustedTimestamp = timestamp.truncateToWholeSeconds()
        val nowStr = formatDate(adjustedTimestamp)
        val encodedSessionTranscript = Cbor.encode(sessionTranscript)
        validateNativeInputs(
            zkSpec = longfellowZkSystemSpec,
            circuitBytes = circuitBytes,
            encodedSessionTranscript = encodedSessionTranscript,
            now = nowStr,
            docType = docType,
            attributes = attributes,
        )?.let { reason ->
            throw IllegalArgumentException(reason)
        }
        val proof = try {
            LongfellowNatives.runMdocProver(
                circuit = circuitBytes,
                circuitSize = circuitBytes.size,
                mdoc = longfellowDocBytes,
                mdocSize = longfellowDocBytes.size,
                pkx = x,
                pky = y,
                transcript = encodedSessionTranscript,
                transcriptSize = encodedSessionTranscript.size,
                now = nowStr,
                docType = docType,
                zkSpec = longfellowZkSystemSpec,
                statements = attributes
            )
        } catch (e: ProofGenerationException) {
            // The native prover only reports a numeric error code. Decode it to be human-readable
            val code = errorCodeRegex.find(e.message ?: "")?.value?.toIntOrNull()
            val decoded = code?.let { ProverCodeEnum.fromInt(it) }
            if (decoded != null) {
                throw ProofGenerationException("Proof generation failed with $decoded")
            }
            throw e
        }

        val zkDocument = ZkDocument(
            proof = ByteString(proof),
            documentData = ZkDocumentData(
                zkSystemSpecId = zkSystemSpec.id,
                docType = docType,
                timestamp = adjustedTimestamp,
                issuerSigned = issuerSigned,
                deviceSigned = emptyMap(),     // TODO: support deviceSigned in Longfellow
                msoX5chain = document.issuerCertChain,
            )
        )

        return zkDocument
    }

    override fun verifyProof(
        zkDocument: ZkDocument,
        zkSystemSpec: ZkSystemSpec,
        sessionTranscript: DataItem,
        atTime: Instant,
        maxTimestampDrift: Duration,
    ) {
        if (zkDocument.documentData.msoX5chain == null || zkDocument.documentData.msoX5chain!!.certificates.isEmpty()) {
            throw IllegalArgumentException("zkDocument must contain at least 1 certificate in msoX5chain.")
        }
        if (zkDocument.documentData.deviceSigned.isNotEmpty()) {
            throw ProofVerificationFailureException("Longfellow ZK proofs do not support deviceSigned data elements.")
        }
        if ((atTime - zkDocument.documentData.timestamp).absoluteValue > maxTimestampDrift) {
            throw ProofVerificationFailureException(
                "ZK document timestamp ${zkDocument.documentData.timestamp} is outside allowed drift of $maxTimestampDrift from $atTime"
            )
        }

        Logger.i(TAG, "Verifying proof using $zkSystemSpec")

        if (zkDocument.proof.size < MIN_PROOF_BYTES || zkDocument.proof.size > MAX_PROOF_BYTES) {
            throw ProofVerificationFailureException(
                "ZK proof length ${zkDocument.proof.size} is outside valid range $MIN_PROOF_BYTES..$MAX_PROOF_BYTES"
            )
        }

        val cert = zkDocument.documentData.msoX5chain!!.certificates[0]
        val (x, y) = extractP256CoordinatesOrNull(cert)
            ?: throw ProofVerificationFailureException(
                "Longfellow ZKP requires an EC P-256 issuer certificate key"
            )

        val longfellowZkSystemSpec = getLongfellowZkSystemSpec(zkSystemSpec)
            ?: throw IllegalArgumentException("Circuit not found for system spec: $zkSystemSpec")
        val circuitBytes = getCircuitBytes(zkSystemSpec)
            ?: throw IllegalArgumentException("Circuit not found for system spec: $zkSystemSpec")

        val attributes = mutableListOf<NativeAttribute>()
        for ((nameSpaceName, dataElements) in zkDocument.documentData.issuerSigned) {
            for ((dataElementName, dataElementValue) in dataElements) {
                attributes.add(NativeAttribute(
                    key = dataElementName,
                    namespace = nameSpaceName,
                    value = Cbor.encode(dataElementValue)
                ))
            }
        }

        val nowStr = formatDate(zkDocument.documentData.timestamp)
        val encodedSessionTranscript = Cbor.encode(sessionTranscript)
        validateNativeInputs(
            zkSpec = longfellowZkSystemSpec,
            circuitBytes = circuitBytes,
            encodedSessionTranscript = encodedSessionTranscript,
            now = nowStr,
            docType = zkDocument.documentData.docType,
            attributes = attributes,
        )?.let { reason ->
            throw ProofVerificationFailureException(reason)
        }
        val verifierResult = LongfellowNatives.runMdocVerifier(
            circuitBytes,
            circuitBytes.size,
            x,
            y,
            encodedSessionTranscript,
            encodedSessionTranscript.size,
            nowStr,
            zkDocument.proof,
            zkDocument.proof.size,
            zkDocument.documentData.docType,
            longfellowZkSystemSpec,
            attributes.toTypedArray()
        )

        Logger.i(TAG, "Verification Code: $verifierResult")

        if (verifierResult != VerifierCodeEnum.MDOC_VERIFIER_SUCCESS.value) {
            val verifierCodeEnum = VerifierCodeEnum.fromInt(verifierResult)
            throw ProofVerificationFailureException("Verification failed with error: $verifierCodeEnum")
        }
    }

    /**
     * Longfellow encodes a version number, the number of attributes, and the circuit
     * hash in the filename with the circuit data so in addition to `circuitBytes`, pass this
     * information in `circuitFilename` encoded in the following way:
     * `<version>_<numAttributes>_<circuitHash>`.
     * circuitFilename should be only the name of the file, and must not include any path separators.
     *
     * @param circuitFilename the name of the circuit file
     * @param circuitBytes the bytes of the circuit file
     * @return `true` if the circuit was parsed and added, or `false` if [circuitFilename] could
     *   not be parsed.
     * @throws IllegalArgumentException if the circuitFilename is invalid
     */
    fun addCircuit(circuitFilename: String, circuitBytes: ByteString): Boolean {
        require(circuitFilename.indexOf("/") == -1) {
            "circuitFilename must not include any directory separator"
        }

        val spec = parseCircuitFilename(circuitFilename)
        if (spec == null) {
            Logger.w(TAG, "Invalid circuit file name: $circuitFilename")
            return false
        }

        return circuits.add(CircuitEntry(spec.first, spec.second, circuitBytes))
    }

    /**
     * Adds the default circuits recommended by the Longfellow authors.
     */
    fun addDefaultCircuits() {
        payloads.forEach { (circuitName, circuitBytes) ->
            addCircuit(
                circuitFilename = circuitName,
                circuitBytes = ByteString(circuitBytes)
            )
        }
    }

    /**
     * Finds the best matching [ZkSystemSpec] from a given list based on the number of signed attributes.
     *
     * @param zkSystemSpecs the available specs from the request
     * @param requestedClaims the requested claims.
     * @return the best matching [ZkSystemSpec], or null if none are suitable
     */
    override fun getMatchingSystemSpec(
        zkSystemSpecs: List<ZkSystemSpec>,
        requestedClaims: List<RequestedClaim>
    ): ZkSystemSpec? {
        val numAttributesRequested = requestedClaims.size.toLong()
        if (numAttributesRequested == 0L) {
            return null
        }

        var bestMatch: Pair<ZkSystemSpec, Long>? = null
        for (reqSpec in zkSystemSpecs) {
            if (reqSpec.system != name) continue
            val reqCircuitHash = reqSpec.getParam<String>("circuit_hash") ?: continue
            val reqVersion = reqSpec.getParam<Long>("version")
            val reqNumAttributes = reqSpec.getParam<Long>("num_attributes")
            if (reqNumAttributes != null && reqNumAttributes != numAttributesRequested) continue
            val reqBlockEncHash = reqSpec.getParam<Long>("block_enc_hash")
            val reqBlockEncSig = reqSpec.getParam<Long>("block_enc_sig")

            for (entry in circuits) {
                val circuitSpec = entry.zkSystemSpec
                val circuitVersion = circuitSpec.getParam<Long>("version") ?: Long.MIN_VALUE
                if (circuitSpec.getParam<String>("circuit_hash") != reqCircuitHash) continue
                if (circuitSpec.getParam<Long>("num_attributes") != numAttributesRequested) continue
                if (reqVersion != null && circuitVersion != reqVersion) continue
                if (reqBlockEncHash != null && circuitSpec.getParam<Long>("block_enc_hash") != reqBlockEncHash) continue
                if (reqBlockEncSig != null && circuitSpec.getParam<Long>("block_enc_sig") != reqBlockEncSig) continue

                if (bestMatch == null || circuitVersion > bestMatch.second) {
                    val resolved = ZkSystemSpec(id = reqSpec.id, system = name)
                    for ((k, v) in circuitSpec.params) {
                        resolved.addParam(k, v.toDataItem())
                    }
                    bestMatch = resolved to circuitVersion
                }
            }
        }
        return bestMatch?.first
    }
}
