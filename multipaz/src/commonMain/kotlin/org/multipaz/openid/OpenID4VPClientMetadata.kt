package org.multipaz.openid

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import kotlin.coroutines.cancellation.CancellationException

/**
 * Supported verifiable presentation formats (`vp_formats_supported`) within OpenID4VP
 * `client_metadata`.
 *
 * Reference: OpenID4VP 1.0 Section 5.1, Appendix B.2, and Appendix B.3.
 *
 * @property msoMdoc parameters for `mso_mdoc` format, or `null` if unsupported.
 * @property msoMdocZk parameters for `mso_mdoc_zk` format, or `null` if unsupported.
 * @property sdJwtVc parameters for `dc+sd-jwt` format, or `null` if unsupported.
 * @property otherFormats additional format entries keyed by format identifier.
 */
data class OpenID4VPVpFormatsSupported(
    val msoMdoc: MsoMdocFormat? = null,
    val msoMdocZk: MsoMdocFormat? = null,
    val sdJwtVc: SdJwtVcFormat? = null,
    val otherFormats: Map<String, JsonObject> = emptyMap(),
) {
    /**
     * Format parameters for ISO mdoc (`mso_mdoc` and `mso_mdoc_zk`).
     *
     * For `mso_mdoc_zk`, verifier-side enforcement of [issuerAuthAlgValues] checks that the leaf
     * document-signing public key in `ZkDocument.documentData.msoX5chain` is compatible with at
     * least one permitted algorithm, while [deviceAuthAlgValues] cannot be verified because
     * `ZkDocument` does not expose device key or `DeviceAuth` algorithm metadata (verifiers fail
     * closed when [deviceAuthAlgValues] is non-null).
     *
     * @property issuerAuthAlgValues allowed COSE algorithm identifiers for `IssuerAuth`, or
     *   `null` if unrestricted.
     * @property deviceAuthAlgValues allowed COSE algorithm identifiers for `DeviceAuth`, or
     *   `null` if unrestricted.
     */
    data class MsoMdocFormat(
        val issuerAuthAlgValues: List<Int>? = null,
        val deviceAuthAlgValues: List<Int>? = null,
    ) {
        init {
            require(issuerAuthAlgValues == null || issuerAuthAlgValues.isNotEmpty()) {
                "issuerauth_alg_values must not be empty"
            }
            require(deviceAuthAlgValues == null || deviceAuthAlgValues.isNotEmpty()) {
                "deviceauth_alg_values must not be empty"
            }
        }

        /**
         * Serializes this format object to JSON.
         *
         * @return the JSON object representation of this [MsoMdocFormat].
         */
        fun toJson(): JsonObject = buildJsonObject {
            issuerAuthAlgValues?.let { values ->
                putJsonArray(ISSUERAUTH_ALG_VALUES) {
                    values.forEach { add(it) }
                }
            }
            deviceAuthAlgValues?.let { values ->
                putJsonArray(DEVICEAUTH_ALG_VALUES) {
                    values.forEach { add(it) }
                }
            }
        }

        companion object {
            private const val ISSUERAUTH_ALG_VALUES = "issuerauth_alg_values"
            private const val DEVICEAUTH_ALG_VALUES = "deviceauth_alg_values"

            /**
             * Constructs [MsoMdocFormat] from [Algorithm] enumerations using their COSE identifiers.
             *
             * @param issuerAuthAlgorithms allowed algorithms for `IssuerAuth`, or `null` if
             *   unrestricted.
             * @param deviceAuthAlgorithms allowed algorithms for `DeviceAuth`, or `null` if
             *   unrestricted.
             * @return a [MsoMdocFormat] containing the corresponding COSE algorithm identifiers.
             * @throws IllegalArgumentException if any algorithm lacks a COSE identifier.
             */
            @Throws(IllegalArgumentException::class)
            fun fromAlgorithms(
                issuerAuthAlgorithms: List<Algorithm>? = null,
                deviceAuthAlgorithms: List<Algorithm>? = null,
            ): MsoMdocFormat {
                val issuerIds = issuerAuthAlgorithms?.map { alg ->
                    alg.coseAlgorithmIdentifier
                        ?: throw IllegalArgumentException("Algorithm $alg has no COSE identifier")
                }
                val deviceIds = deviceAuthAlgorithms?.map { alg ->
                    alg.coseAlgorithmIdentifier
                        ?: throw IllegalArgumentException("Algorithm $alg has no COSE identifier")
                }
                return MsoMdocFormat(
                    issuerAuthAlgValues = issuerIds,
                    deviceAuthAlgValues = deviceIds,
                )
            }

            /**
             * Parses [MsoMdocFormat] from a JSON object.
             *
             * @param json the JSON object to parse.
             * @return the parsed [MsoMdocFormat].
             * @throws IllegalArgumentException if any algorithm list is malformed or empty.
             */
            @Throws(IllegalArgumentException::class)
            fun fromJson(json: JsonObject): MsoMdocFormat {
                return MsoMdocFormat(
                    issuerAuthAlgValues = parseCoseAlgArray(
                        json[ISSUERAUTH_ALG_VALUES],
                        ISSUERAUTH_ALG_VALUES
                    ),
                    deviceAuthAlgValues = parseCoseAlgArray(
                        json[DEVICEAUTH_ALG_VALUES],
                        DEVICEAUTH_ALG_VALUES
                    ),
                )
            }

            private fun parseCoseAlgArray(elem: JsonElement?, fieldName: String): List<Int>? {
                if (elem == null) {
                    return null
                }
                val arr = elem as? JsonArray
                    ?: throw IllegalArgumentException("'$fieldName' must be a JSON array")
                require(arr.isNotEmpty()) { "'$fieldName' must not be empty" }
                return arr.map { entry ->
                    val prim = entry as? JsonPrimitive
                        ?: throw IllegalArgumentException("'$fieldName' entries must be integers")
                    require(!prim.isString && prim.booleanOrNull == null) {
                        "'$fieldName' entries must be integers"
                    }
                    prim.content.toIntOrNull()
                        ?: throw IllegalArgumentException("'$fieldName' entry '$prim' is not a valid integer")
                }
            }
        }
    }

    /**
     * Format parameters for IETF SD-JWT VC (`dc+sd-jwt`).
     *
     * @property sdJwtAlgValues allowed JOSE algorithm identifiers for the issuer-signed SD-JWT,
     *   or `null` if unrestricted.
     * @property kbJwtAlgValues allowed JOSE algorithm identifiers for the Key Binding JWT, or
     *   `null` if unrestricted.
     */
    data class SdJwtVcFormat(
        val sdJwtAlgValues: List<String>? = null,
        val kbJwtAlgValues: List<String>? = null,
    ) {
        init {
            require(sdJwtAlgValues == null || (sdJwtAlgValues.isNotEmpty() && sdJwtAlgValues.all { it.isNotBlank() })) {
                "sd-jwt_alg_values must be non-empty and contain no blank values"
            }
            require(kbJwtAlgValues == null || (kbJwtAlgValues.isNotEmpty() && kbJwtAlgValues.all { it.isNotBlank() })) {
                "kb-jwt_alg_values must be non-empty and contain no blank values"
            }
        }

        /**
         * Serializes this format object to JSON.
         *
         * @return the JSON object representation of this [SdJwtVcFormat].
         */
        fun toJson(): JsonObject = buildJsonObject {
            sdJwtAlgValues?.let { values ->
                putJsonArray(SD_JWT_ALG_VALUES) {
                    values.forEach { add(it) }
                }
            }
            kbJwtAlgValues?.let { values ->
                putJsonArray(KB_JWT_ALG_VALUES) {
                    values.forEach { add(it) }
                }
            }
        }

        companion object {
            private const val SD_JWT_ALG_VALUES = "sd-jwt_alg_values"
            private const val KB_JWT_ALG_VALUES = "kb-jwt_alg_values"

            /**
             * Constructs [SdJwtVcFormat] from [Algorithm] enumerations using their JOSE identifiers.
             *
             * @param sdJwtAlgorithms allowed algorithms for the issuer-signed SD-JWT, or `null` if
             *   unrestricted.
             * @param kbJwtAlgorithms allowed algorithms for the Key Binding JWT, or `null` if
             *   unrestricted.
             * @return a [SdJwtVcFormat] containing the corresponding JOSE algorithm identifiers.
             * @throws IllegalArgumentException if any algorithm lacks a JOSE identifier.
             */
            @Throws(IllegalArgumentException::class)
            fun fromAlgorithms(
                sdJwtAlgorithms: List<Algorithm>? = null,
                kbJwtAlgorithms: List<Algorithm>? = null,
            ): SdJwtVcFormat {
                val sdJwtNames = sdJwtAlgorithms?.map { alg ->
                    alg.joseAlgorithmIdentifier
                        ?: throw IllegalArgumentException("Algorithm $alg has no JOSE identifier")
                }
                val kbJwtNames = kbJwtAlgorithms?.map { alg ->
                    alg.joseAlgorithmIdentifier
                        ?: throw IllegalArgumentException("Algorithm $alg has no JOSE identifier")
                }
                return SdJwtVcFormat(
                    sdJwtAlgValues = sdJwtNames,
                    kbJwtAlgValues = kbJwtNames,
                )
            }

            /**
             * Parses [SdJwtVcFormat] from a JSON object.
             *
             * @param json the JSON object to parse.
             * @return the parsed [SdJwtVcFormat].
             * @throws IllegalArgumentException if any algorithm list is malformed or empty.
             */
            @Throws(IllegalArgumentException::class)
            fun fromJson(json: JsonObject): SdJwtVcFormat {
                return SdJwtVcFormat(
                    sdJwtAlgValues = parseJoseAlgArray(json[SD_JWT_ALG_VALUES], SD_JWT_ALG_VALUES),
                    kbJwtAlgValues = parseJoseAlgArray(json[KB_JWT_ALG_VALUES], KB_JWT_ALG_VALUES),
                )
            }

            private fun parseJoseAlgArray(elem: JsonElement?, fieldName: String): List<String>? {
                if (elem == null) {
                    return null
                }
                val arr = elem as? JsonArray
                    ?: throw IllegalArgumentException("'$fieldName' must be a JSON array")
                require(arr.isNotEmpty()) { "'$fieldName' must not be empty" }
                return arr.map { entry ->
                    val prim = entry as? JsonPrimitive
                        ?: throw IllegalArgumentException("'$fieldName' entries must be strings")
                    require(prim.isString && prim.content.isNotBlank()) {
                        "'$fieldName' entries must be non-blank strings"
                    }
                    prim.content
                }
            }
        }
    }

    init {
        require(otherFormats.keys.none { it == FORMAT_MSO_MDOC || it == FORMAT_MSO_MDOC_ZK || it == FORMAT_DC_SD_JWT }) {
            "Known formats ('$FORMAT_MSO_MDOC', '$FORMAT_MSO_MDOC_ZK', '$FORMAT_DC_SD_JWT') must use typed properties"
        }
        require(msoMdoc != null || msoMdocZk != null || sdJwtVc != null || otherFormats.isNotEmpty()) {
            "vp_formats_supported must declare at least one format"
        }
    }

    /**
     * Returns `true` if [format] is declared in this object.
     *
     * @param format the credential format identifier (e.g., `"mso_mdoc"` or `"dc+sd-jwt"`).
     * @return `true` if [format] is declared in this object, `false` otherwise.
     */
    fun supportsFormat(format: String): Boolean = when (format) {
        FORMAT_MSO_MDOC -> msoMdoc != null
        FORMAT_MSO_MDOC_ZK -> msoMdocZk != null
        FORMAT_DC_SD_JWT -> sdJwtVc != null
        else -> otherFormats.containsKey(format)
    }

    /**
     * Returns the [MsoMdocFormat] for [format] if [format] is `"mso_mdoc"` or `"mso_mdoc_zk"`,
     * or `null` otherwise.
     *
     * @param format the credential format identifier.
     * @return the [MsoMdocFormat] for [format], or `null` if unavailable or not an mdoc format.
     */
    fun mdocFormatFor(format: String): MsoMdocFormat? = when (format) {
        FORMAT_MSO_MDOC -> msoMdoc
        FORMAT_MSO_MDOC_ZK -> msoMdocZk
        else -> null
    }

    /**
     * Serializes this object to JSON.
     *
     * @return the JSON object representation of this [OpenID4VPVpFormatsSupported].
     */
    fun toJson(): JsonObject = buildJsonObject {
        msoMdoc?.let { put(FORMAT_MSO_MDOC, it.toJson()) }
        msoMdocZk?.let { put(FORMAT_MSO_MDOC_ZK, it.toJson()) }
        sdJwtVc?.let { put(FORMAT_DC_SD_JWT, it.toJson()) }
        for ((format, config) in otherFormats) {
            put(format, config)
        }
    }

    /**
     * Computes the intersection of this [OpenID4VPVpFormatsSupported] with [other], returning
     * `null` if no credential format has mutually compatible algorithms.
     *
     * @param other the [OpenID4VPVpFormatsSupported] instance to intersect with.
     * @return the intersected [OpenID4VPVpFormatsSupported], or `null` if no format overlaps.
     */
    fun intersect(other: OpenID4VPVpFormatsSupported): OpenID4VPVpFormatsSupported? {
        val mergedMdoc = intersectMsoMdocFormat(msoMdoc, other.msoMdoc)
        val mergedMdocZk = intersectMsoMdocFormat(msoMdocZk, other.msoMdocZk)
        val mergedSdJwt = intersectSdJwtVcFormat(sdJwtVc, other.sdJwtVc)
        val mergedOther = buildMap {
            for (format in otherFormats.keys) {
                if (other.otherFormats.containsKey(format)) {
                    put(format, otherFormats[format]!!)
                }
            }
        }
        if (mergedMdoc == null && mergedMdocZk == null && mergedSdJwt == null && mergedOther.isEmpty()) {
            return null
        }
        return OpenID4VPVpFormatsSupported(
            msoMdoc = mergedMdoc,
            msoMdocZk = mergedMdocZk,
            sdJwtVc = mergedSdJwt,
            otherFormats = mergedOther,
        )
    }

    companion object {
        /** Format identifier for ISO/IEC 18013-5 mdoc credentials (`"mso_mdoc"`). */
        const val FORMAT_MSO_MDOC = "mso_mdoc"

        /** Format identifier for ZK-proven ISO mdoc credentials (`"mso_mdoc_zk"`). */
        const val FORMAT_MSO_MDOC_ZK = "mso_mdoc_zk"

        /** Format identifier for IETF SD-JWT VC credentials (`"dc+sd-jwt"`). */
        const val FORMAT_DC_SD_JWT = "dc+sd-jwt"

        private val preferredSigningCurves = listOf(
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1,
            EcCurve.ED25519,
            EcCurve.ED448,
        )

        private val preferredRsaSigningAlgorithms = listOf(
            Algorithm.RS256,
            Algorithm.RS384,
            Algorithm.RS512,
            Algorithm.PS256,
            Algorithm.PS384,
            Algorithm.PS512,
        )

        private val preferredMlDsaSigningAlgorithms = listOf(
            Algorithm.ML_DSA_44,
            Algorithm.ML_DSA_65,
            Algorithm.ML_DSA_87,
        )

        private val preferredHybridSigningAlgorithms = listOf(
            Algorithm.ML_DSA_44_ES256,
            Algorithm.ML_DSA_65_ES256,
            Algorithm.ML_DSA_65_ES384,
            Algorithm.ML_DSA_87_ES384,
            Algorithm.ML_DSA_44_ED25519,
        )

        private fun supportedSigningCurves(): List<EcCurve> {
            val supported = Crypto.supportedCurves
            return preferredSigningCurves.filter { it in supported && it.supportsSigning }
        }

        private fun supportedNonEcSigningAlgorithms(): List<Algorithm> = buildList {
            addAll(preferredRsaSigningAlgorithms)
            val supportedMlDsa = Crypto.supportedMlDsaAlgorithms
            addAll(preferredMlDsaSigningAlgorithms.filter { it in supportedMlDsa })
            val supportedHybrid = Crypto.supportedHybridSigningAlgorithms
            addAll(preferredHybridSigningAlgorithms.filter { it in supportedHybrid })
        }

        /**
         * Returns the default [MsoMdocFormat] advertising all COSE signing algorithms supported
         * on this platform.
         *
         * @return the default [MsoMdocFormat] with supported COSE signing algorithms.
         */
        fun defaultMsoMdocFormat(): MsoMdocFormat {
            val algs = buildList {
                for (curve in supportedSigningCurves()) {
                    curve.defaultSigningAlgorithm.coseAlgorithmIdentifier?.let { add(it) }
                    curve.defaultSigningAlgorithmFullySpecified.coseAlgorithmIdentifier?.let { add(it) }
                }
                for (alg in supportedNonEcSigningAlgorithms()) {
                    alg.coseAlgorithmIdentifier?.let { add(it) }
                }
            }.distinct()
            return MsoMdocFormat(
                issuerAuthAlgValues = algs,
                deviceAuthAlgValues = algs,
            )
        }

        /**
         * Returns the default [MsoMdocFormat] for `mso_mdoc_zk`.
         *
         * @return the default [MsoMdocFormat] for `mso_mdoc_zk`.
         */
        fun defaultMsoMdocZkFormat(): MsoMdocFormat = MsoMdocFormat()

        /**
         * Returns the default [SdJwtVcFormat] advertising all JOSE signing algorithms supported
         * on this platform.
         *
         * @return the default [SdJwtVcFormat] with supported JOSE signing algorithms.
         */
        fun defaultSdJwtVcFormat(): SdJwtVcFormat {
            val algs = buildList {
                for (curve in supportedSigningCurves()) {
                    curve.defaultSigningAlgorithmFullySpecified.joseAlgorithmIdentifier?.let { add(it) }
                    curve.defaultSigningAlgorithm.joseAlgorithmIdentifier?.let { add(it) }
                }
                for (alg in supportedNonEcSigningAlgorithms()) {
                    alg.joseAlgorithmIdentifier?.let { add(it) }
                }
            }.distinct()
            return SdJwtVcFormat(
                sdJwtAlgValues = algs,
                kbJwtAlgValues = algs,
            )
        }

        /**
         * Returns default [OpenID4VPVpFormatsSupported] advertising `mso_mdoc` and `dc+sd-jwt`.
         *
         * @return the default [OpenID4VPVpFormatsSupported].
         */
        fun default(): OpenID4VPVpFormatsSupported = OpenID4VPVpFormatsSupported(
            msoMdoc = defaultMsoMdocFormat(),
            sdJwtVc = defaultSdJwtVcFormat(),
        )

        /**
         * Returns default [OpenID4VPVpFormatsSupported] scoped to the credential formats queried in
         * [dcqlQuery], or [default] if none of the known formats appear in [dcqlQuery].
         *
         * @param dcqlQuery the DCQL query JSON object.
         * @return an [OpenID4VPVpFormatsSupported] scoped to queried formats, or [default].
         */
        fun defaultFor(dcqlQuery: JsonObject): OpenID4VPVpFormatsSupported {
            val credentials = dcqlQuery["credentials"] as? JsonArray ?: return default()
            var hasMdoc = false
            var hasMdocZk = false
            var hasSdJwt = false
            for (entry in credentials) {
                val formatPrim = (entry as? JsonObject)?.get("format") as? JsonPrimitive ?: continue
                if (!formatPrim.isString) continue
                when (formatPrim.content) {
                    FORMAT_MSO_MDOC -> hasMdoc = true
                    FORMAT_MSO_MDOC_ZK -> hasMdocZk = true
                    FORMAT_DC_SD_JWT -> hasSdJwt = true
                }
            }
            if (!hasMdoc && !hasMdocZk && !hasSdJwt) {
                return default()
            }
            return OpenID4VPVpFormatsSupported(
                msoMdoc = if (hasMdoc) defaultMsoMdocFormat() else null,
                msoMdocZk = if (hasMdocZk) defaultMsoMdocZkFormat() else null,
                sdJwtVc = if (hasSdJwt) defaultSdJwtVcFormat() else null,
            )
        }

        /**
         * Parses [OpenID4VPVpFormatsSupported] from a JSON object.
         *
         * @param json the JSON object to parse.
         * @return the parsed [OpenID4VPVpFormatsSupported].
         * @throws IllegalArgumentException if [json] is empty or contains malformed format entries.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJson(json: JsonObject): OpenID4VPVpFormatsSupported {
            require(json.isNotEmpty()) { "vp_formats_supported must not be empty" }
            var msoMdoc: MsoMdocFormat? = null
            var msoMdocZk: MsoMdocFormat? = null
            var sdJwtVc: SdJwtVcFormat? = null
            val otherFormats = mutableMapOf<String, JsonObject>()
            for ((format, value) in json) {
                val obj = value as? JsonObject
                    ?: throw IllegalArgumentException("vp_formats_supported['$format'] must be a JSON object")
                when (format) {
                    FORMAT_MSO_MDOC -> msoMdoc = MsoMdocFormat.fromJson(obj)
                    FORMAT_MSO_MDOC_ZK -> msoMdocZk = MsoMdocFormat.fromJson(obj)
                    FORMAT_DC_SD_JWT -> sdJwtVc = SdJwtVcFormat.fromJson(obj)
                    else -> otherFormats[format] = obj
                }
            }
            return OpenID4VPVpFormatsSupported(
                msoMdoc = msoMdoc,
                msoMdocZk = msoMdocZk,
                sdJwtVc = sdJwtVc,
                otherFormats = otherFormats,
            )
        }

        private fun <T> intersectAlgLists(first: List<T>?, second: List<T>?): Pair<Boolean, List<T>?> {
            if (first == null) return true to second
            if (second == null) return true to first
            val secondSet = second.toSet()
            val merged = first.filter { it in secondSet }
            return if (merged.isEmpty()) false to null else true to merged
        }

        private fun intersectMsoMdocFormat(
            first: MsoMdocFormat?,
            second: MsoMdocFormat?,
        ): MsoMdocFormat? {
            if (first == null || second == null) {
                return null
            }
            val (issuerOk, mergedIssuer) = intersectAlgLists(first.issuerAuthAlgValues, second.issuerAuthAlgValues)
            val (deviceOk, mergedDevice) = intersectAlgLists(first.deviceAuthAlgValues, second.deviceAuthAlgValues)
            if (!issuerOk || !deviceOk) {
                return null
            }
            return MsoMdocFormat(
                issuerAuthAlgValues = mergedIssuer,
                deviceAuthAlgValues = mergedDevice,
            )
        }

        private fun intersectSdJwtVcFormat(
            first: SdJwtVcFormat?,
            second: SdJwtVcFormat?,
        ): SdJwtVcFormat? {
            if (first == null || second == null) {
                return null
            }
            val (sdJwtOk, mergedSdJwt) = intersectAlgLists(first.sdJwtAlgValues, second.sdJwtAlgValues)
            val (kbJwtOk, mergedKbJwt) = intersectAlgLists(first.kbJwtAlgValues, second.kbJwtAlgValues)
            if (!sdJwtOk || !kbJwtOk) {
                return null
            }
            return SdJwtVcFormat(
                sdJwtAlgValues = mergedSdJwt,
                kbJwtAlgValues = mergedKbJwt,
            )
        }

        /**
         * Returns the COSE algorithm identifiers from `issuerauth_alg_values` that match an mdoc
         * `IssuerAuth` signed with [wireAlgId] and issuer leaf [publicKey] per OpenID4VP 1.0
         * Appendix B.2.2.
         *
         * @param wireAlgId the COSE algorithm identifier from `IssuerAuth`.
         * @param publicKey the issuer leaf public key, or `null` if unavailable.
         * @return matching COSE algorithm identifiers per OpenID4VP 1.0 Appendix B.2.2.
         */
        fun compatibleMdocIssuerAlgorithms(
            wireAlgId: Int,
            publicKey: PublicKey?,
        ): List<Int> = buildList {
            add(wireAlgId)
            if (publicKey is EcPublicKey && publicKey.curve.supportsSigning) {
                val polyId = publicKey.curve.defaultSigningAlgorithm.coseAlgorithmIdentifier
                val fullySpecId = publicKey.curve.defaultSigningAlgorithmFullySpecified.coseAlgorithmIdentifier
                if (polyId != null && fullySpecId != null && wireAlgId == polyId && fullySpecId != polyId) {
                    add(fullySpecId)
                }
            }
        }

        /**
         * Returns all COSE algorithm identifiers compatible with signing an mdoc `DeviceSignature`
         * using [keyAlgorithm] and [publicKey], or an empty list if [keyAlgorithm] cannot sign with
         * [publicKey].
         *
         * @param keyAlgorithm the signing key's [Algorithm].
         * @param publicKey the device key's [PublicKey].
         * @return compatible COSE algorithm identifiers, or an empty list if incompatible.
         */
        fun compatibleMdocDeviceAlgorithms(
            keyAlgorithm: Algorithm,
            publicKey: PublicKey,
        ): List<Int> {
            if (!isSigningKeyCompatible(keyAlgorithm, publicKey)) {
                return emptyList()
            }
            if (publicKey is EcPublicKey) {
                val curve = publicKey.curve
                val polyId = curve.defaultSigningAlgorithm.takeIf { it != Algorithm.UNSET }?.coseAlgorithmIdentifier
                val fullySpecId = curve.defaultSigningAlgorithmFullySpecified
                    .takeIf { it != Algorithm.UNSET }
                    ?.coseAlgorithmIdentifier
                return listOfNotNull(polyId, fullySpecId).distinct()
            }
            return listOfNotNull(keyAlgorithm.coseAlgorithmIdentifier)
        }

        /**
         * Checks whether a COSE structure signed with [wireAlgId] and [publicKey] satisfies
         * [allowedAlgIds] according to OpenID4VP 1.0 Appendix B.2.2.
         *
         * Matches if [wireAlgId] appears directly in [allowedAlgIds], or if [wireAlgId] is the
         * polymorphic COSE algorithm for [publicKey]'s curve and the corresponding fully-specified
         * algorithm identifier appears in [allowedAlgIds].
         *
         * @param wireAlgId the COSE algorithm identifier from the signed structure.
         * @param publicKey the signer's public key, or `null` if unavailable.
         * @param allowedAlgIds the list of permitted COSE algorithm identifiers.
         * @return `true` if [wireAlgId] with [publicKey] satisfies [allowedAlgIds], `false`
         *   otherwise.
         */
        fun matchesCoseAlgorithm(
            wireAlgId: Int,
            publicKey: PublicKey?,
            allowedAlgIds: List<Int>,
        ): Boolean = compatibleMdocIssuerAlgorithms(wireAlgId, publicKey).any { it in allowedAlgIds }

        private fun isSigningKeyCompatible(
            keyAlgorithm: Algorithm,
            publicKey: PublicKey,
        ): Boolean = when (publicKey) {
            is EcPublicKey -> publicKey.curve.supportsSigning && (
                keyAlgorithm == publicKey.curve.defaultSigningAlgorithm ||
                    keyAlgorithm == publicKey.curve.defaultSigningAlgorithmFullySpecified
                )
            is RsaPublicKey -> keyAlgorithm.isSigning && (
                keyAlgorithm in preferredRsaSigningAlgorithms || keyAlgorithm.keySizeBits != null
                )
            is MlDsaPublicKey -> keyAlgorithm.isMlDsa && keyAlgorithm == publicKey.algorithm
            is HybridPublicKey -> keyAlgorithm.isHybridSigning && keyAlgorithm == publicKey.algorithm
            else -> false
        }

        internal fun isPublicKeyCompatibleWithCoseAlgorithms(
            publicKey: PublicKey,
            allowedAlgIds: List<Int>,
        ): Boolean = when (publicKey) {
            is EcPublicKey -> publicKey.curve.supportsSigning && (
                publicKey.curve.defaultSigningAlgorithm.coseAlgorithmIdentifier in allowedAlgIds ||
                    publicKey.curve.defaultSigningAlgorithmFullySpecified.coseAlgorithmIdentifier in allowedAlgIds
                )
            is RsaPublicKey -> preferredRsaSigningAlgorithms.any { it.coseAlgorithmIdentifier in allowedAlgIds }
            is MlDsaPublicKey -> publicKey.algorithm.coseAlgorithmIdentifier in allowedAlgIds
            is HybridPublicKey -> publicKey.algorithm.coseAlgorithmIdentifier in allowedAlgIds
            else -> false
        }

        /**
         * Selects the COSE [Algorithm] for signing an mdoc `DeviceSignature` with a key whose
         * algorithm is [keyAlgorithm] and public key is [publicKey], constrained by [allowedAlgIds].
         *
         * Returns `null` if the key is a non-signing key, [keyAlgorithm] is incompatible with
         * [publicKey], or no compatible algorithm satisfies [allowedAlgIds].
         *
         * @param keyAlgorithm the signing key's [Algorithm].
         * @param publicKey the device key's [PublicKey].
         * @param allowedAlgIds permitted COSE algorithm identifiers, or `null` if unrestricted.
         * @return the selected COSE [Algorithm], or `null` if no compatible algorithm is allowed.
         */
        fun selectMdocDeviceSignatureAlgorithm(
            keyAlgorithm: Algorithm,
            publicKey: PublicKey,
            allowedAlgIds: List<Int>?,
        ): Algorithm? {
            if (!isSigningKeyCompatible(keyAlgorithm, publicKey)) {
                return null
            }
            if (publicKey is EcPublicKey) {
                val curve = publicKey.curve
                val polyAlg = curve.defaultSigningAlgorithm.takeIf {
                    it != Algorithm.UNSET && it.coseAlgorithmIdentifier != null
                }
                val fullySpecAlg = curve.defaultSigningAlgorithmFullySpecified.takeIf {
                    it != Algorithm.UNSET && it.coseAlgorithmIdentifier != null
                }
                if (polyAlg == null && fullySpecAlg == null) {
                    return null
                }
                if (allowedAlgIds == null) {
                    return polyAlg ?: fullySpecAlg
                }
                for (algId in allowedAlgIds) {
                    if (polyAlg != null && algId == polyAlg.coseAlgorithmIdentifier) {
                        return polyAlg
                    }
                    if (fullySpecAlg != null && algId == fullySpecAlg.coseAlgorithmIdentifier) {
                        return fullySpecAlg
                    }
                }
                return null
            }
            val coseId = keyAlgorithm.coseAlgorithmIdentifier ?: return null
            return if (allowedAlgIds == null || coseId in allowedAlgIds) keyAlgorithm else null
        }

        /**
         * Returns the JOSE `alg` identifiers from `sd-jwt_alg_values` that match an SD-JWT signed
         * with [wireAlg] and issuer leaf [publicKey] per OpenID4VP 1.0 Appendix B.3.2.
         *
         * @param wireAlg the JOSE `alg` header value from the issuer-signed SD-JWT.
         * @param publicKey the issuer leaf public key, or `null` if unavailable.
         * @return matching JOSE algorithm identifiers per OpenID4VP 1.0 Appendix B.3.2.
         */
        fun compatibleSdJwtIssuerAlgorithms(
            wireAlg: String,
            publicKey: PublicKey?,
        ): List<String> = buildList {
            add(wireAlg)
            if (wireAlg == Algorithm.EDDSA.joseAlgorithmIdentifier &&
                publicKey is EcPublicKey &&
                publicKey.curve.defaultSigningAlgorithm == Algorithm.EDDSA
            ) {
                val fullySpecJose = publicKey.curve.defaultSigningAlgorithmFullySpecified.joseAlgorithmIdentifier
                if (fullySpecJose != null && fullySpecJose != wireAlg) {
                    add(fullySpecJose)
                }
            }
        }

        /**
         * Returns all JOSE `alg` identifiers compatible with signing an SD-JWT Key Binding JWT
         * using [keyAlgorithm] and [publicKey], or an empty list if [keyAlgorithm] cannot sign with
         * [publicKey].
         *
         * @param keyAlgorithm the signing key's [Algorithm].
         * @param publicKey the key-binding [PublicKey].
         * @return compatible JOSE `alg` identifiers, or an empty list if incompatible.
         */
        fun compatibleSdJwtKbAlgorithms(
            keyAlgorithm: Algorithm,
            publicKey: PublicKey,
        ): List<String> {
            if (!isSigningKeyCompatible(keyAlgorithm, publicKey)) {
                return emptyList()
            }
            if (publicKey is EcPublicKey) {
                val curve = publicKey.curve
                val fullySpecJose = curve.defaultSigningAlgorithmFullySpecified.joseAlgorithmIdentifier
                val polyJose = curve.defaultSigningAlgorithm.joseAlgorithmIdentifier
                return listOfNotNull(fullySpecJose, polyJose).distinct()
            }
            return listOfNotNull(keyAlgorithm.joseAlgorithmIdentifier)
        }

        /**
         * Checks whether a JOSE structure signed with [wireAlg] and [publicKey] satisfies
         * [allowedAlgs] according to OpenID4VP 1.0 Appendix B.3.2.
         *
         * Matches if [wireAlg] appears directly in [allowedAlgs], or if [wireAlg] is `"EdDSA"`
         * and [publicKey] is on an EdDSA curve (`Ed25519` or `Ed448`) whose fully-specified
         * algorithm (`"Ed25519"` or `"Ed448"`) appears in [allowedAlgs].
         *
         * @param wireAlg the JOSE `alg` header value from the signed structure.
         * @param publicKey the signer's public key, or `null` if unavailable.
         * @param allowedAlgs the list of permitted JOSE `alg` identifiers.
         * @return `true` if [wireAlg] with [publicKey] satisfies [allowedAlgs], `false` otherwise.
         */
        fun matchesJoseAlgorithm(
            wireAlg: String,
            publicKey: PublicKey?,
            allowedAlgs: List<String>,
        ): Boolean = compatibleSdJwtIssuerAlgorithms(wireAlg, publicKey).any { it in allowedAlgs }

        /**
         * Selects the JOSE `alg` header string for signing an SD-JWT KB-JWT with a key whose
         * algorithm is [keyAlgorithm] and public key is [publicKey], constrained by [allowedAlgs].
         *
         * Returns `null` if the key is a non-signing key, [keyAlgorithm] is incompatible with
         * [publicKey], or no compatible algorithm satisfies [allowedAlgs].
         *
         * @param keyAlgorithm the signing key's [Algorithm].
         * @param publicKey the key-binding [PublicKey].
         * @param allowedAlgs permitted JOSE `alg` identifiers, or `null` if unrestricted.
         * @return the selected JOSE `alg` string, or `null` if no compatible algorithm is allowed.
         */
        fun selectSdJwtKbAlgorithm(
            keyAlgorithm: Algorithm,
            publicKey: PublicKey,
            allowedAlgs: List<String>?,
        ): String? {
            if (!isSigningKeyCompatible(keyAlgorithm, publicKey)) {
                return null
            }
            if (publicKey is EcPublicKey) {
                val curve = publicKey.curve
                val fullySpecJose = curve.defaultSigningAlgorithmFullySpecified.joseAlgorithmIdentifier
                val polyJose = curve.defaultSigningAlgorithm.joseAlgorithmIdentifier?.takeIf {
                    it != fullySpecJose
                }
                if (fullySpecJose == null && polyJose == null) {
                    return null
                }
                if (allowedAlgs == null) {
                    return fullySpecJose ?: polyJose
                }
                for (alg in allowedAlgs) {
                    if (fullySpecJose != null && alg == fullySpecJose) {
                        return fullySpecJose
                    }
                    if (polyJose != null && alg == polyJose) {
                        return polyJose
                    }
                }
                return null
            }
            val joseAlg = keyAlgorithm.joseAlgorithmIdentifier ?: return null
            return if (allowedAlgs == null || joseAlg in allowedAlgs) joseAlg else null
        }
    }
}

/**
 * OpenID4VP 1.0 / 1.1 `client_metadata` authorization request parameter.
 *
 * Reference: OpenID4VP 1.0/1.1 Section 5.1 and Section 8.3 (including Section 8.3.1 JOSE-HPKE).
 *
 * @property vpFormatsSupported supported presentation formats and signing algorithms.
 * @property jwks verifier JWK entries (typically containing response encryption public keys).
 * @property encryptedResponseEncValuesSupported supported JWE `enc` content encryption
 *   algorithms for encrypted responses when a JWE content encryption algorithm is used (`ECDH-ES`
 *   or JOSE-HPKE Key Encryption), or `null` if omitted (implying `["A128GCM"]` when applicable;
 *   ignored when JOSE-HPKE Integrated Encryption is selected per OpenID4VP 1.1 Section 5.1).
 */
data class OpenID4VPClientMetadata(
    val vpFormatsSupported: OpenID4VPVpFormatsSupported? = null,
    val jwks: List<JsonObject> = emptyList(),
    val encryptedResponseEncValuesSupported: List<String>? = null,
) {
    /**
     * A selected response encryption key from [jwks].
     *
     * @property publicKey the parsed recipient public key ([EcPublicKey], [MlKemPublicKey], or
     *   [HybridKemPublicKey]).
     * @property kid optional JWK key identifier (`kid`) to copy into the JWE protected header.
     * @property alg the JWE `alg` value declared on the selected JWK (e.g. `"ECDH-ES"`, `"HPKE-0"`,
     *   `"HPKE-8"`, `"HPKE-12-KE"`).
     */
    data class SelectedEncryptionKey(
        val publicKey: PublicKey,
        val kid: String?,
        val alg: String,
    ) {
        /**
         * The parsed [Algorithm] corresponding to [alg].
         */
        val algorithm: Algorithm
            get() = Algorithm.fromJoseAlgorithmIdentifier(alg)
    }

    init {
        require(
            encryptedResponseEncValuesSupported == null ||
                (encryptedResponseEncValuesSupported.isNotEmpty() &&
                    encryptedResponseEncValuesSupported.all { it.isNotBlank() })
        ) {
            "encrypted_response_enc_values_supported must be non-empty and contain no blank values"
        }
    }

    /**
     * Serializes this `client_metadata` object to JSON.
     *
     * @return the JSON object representation of this `client_metadata`.
     */
    fun toJson(): JsonObject = buildJsonObject {
        vpFormatsSupported?.let { put(VP_FORMATS_SUPPORTED, it.toJson()) }
        if (jwks.isNotEmpty()) {
            put(
                JWKS,
                buildJsonObject {
                    putJsonArray(KEYS) {
                        jwks.forEach { add(it) }
                    }
                }
            )
        }
        encryptedResponseEncValuesSupported?.let { algs ->
            putJsonArray(ENCRYPTED_RESPONSE_ENC_VALUES_SUPPORTED) {
                algs.forEach { add(it) }
            }
        }
    }

    private fun parseEligibleEncryptionJwk(
        jwk: JsonObject,
        requireExplicitUseEnc: Boolean,
        requirePlatformSupport: Boolean,
    ): SelectedEncryptionKey? {
        val useElem = jwk["use"]
        if (requireExplicitUseEnc) {
            val usePrim = useElem as? JsonPrimitive ?: return null
            if (!usePrim.isString || usePrim.content != "enc") return null
        } else {
            if (useElem != null) return null
        }

        val algPrim = jwk["alg"] as? JsonPrimitive ?: return null
        if (!algPrim.isString) return null
        val algStr = algPrim.content
        val alg = try {
            Algorithm.fromJoseAlgorithmIdentifier(algStr)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (alg != Algorithm.ECDH_ES && !alg.isJoseHpke) {
            return null
        }

        val keyOpsElem = jwk["key_ops"]
        if (keyOpsElem != null) {
            val opsArr = keyOpsElem as? JsonArray ?: return null
            val ops = opsArr.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
            if (ops.size != opsArr.size) return null
            val allowedOps = when {
                alg == Algorithm.ECDH_ES -> ECDH_KEY_OPS
                alg.isJoseHpkeIntegrated -> HPKE_INTEGRATED_KEY_OPS
                else -> HPKE_KEY_ENCRYPTION_KEY_OPS
            }
            if (ops.none { it in allowedOps }) return null
        }

        val ktyPrim = jwk["kty"] as? JsonPrimitive ?: return null
        if (!ktyPrim.isString) return null
        val kty = ktyPrim.content
        val expectedKtyMatches = when {
            alg == Algorithm.ECDH_ES -> kty == "EC" || kty == "OKP"
            alg.hpkeCipherSuite?.kem?.curve != null -> kty == "EC" || kty == "OKP"
            alg.hpkeCipherSuite?.kem?.kemAlgorithm != null -> kty == "AKP"
            else -> false
        }
        if (!expectedKtyMatches) return null

        val kid = jwk["kid"]?.let { kidElem ->
            val kidPrim = kidElem as? JsonPrimitive
            require(kidPrim != null && kidPrim.isString && kidPrim.content.isNotBlank()) {
                "invalid_request: JWK 'kid' in client_metadata.jwks must be a non-blank string"
            }
            kidPrim.content
        }

        if (requirePlatformSupport && alg.isJoseHpke && alg !in JsonWebEncryption.supportedHpkeAlgorithms()) {
            return null
        }

        val parsedKey: PublicKey = when {
            alg == Algorithm.ECDH_ES -> {
                val ecKey = try {
                    EcPublicKey.fromJwk(jwk)
                } catch (_: IllegalArgumentException) {
                    return null
                }
                if (!ecKey.curve.supportsKeyAgreement) return null
                if (requirePlatformSupport && ecKey.curve !in Crypto.supportedCurves) return null
                ecKey
            }
            alg.hpkeCipherSuite?.kem?.curve != null -> {
                val requiredCurve = alg.hpkeCipherSuite!!.kem.curve!!
                val ecKey = try {
                    EcPublicKey.fromJwk(jwk)
                } catch (_: IllegalArgumentException) {
                    return null
                }
                if (ecKey.curve != requiredCurve || !ecKey.curve.supportsKeyAgreement) return null
                if (requirePlatformSupport && ecKey.curve !in Crypto.supportedCurves) return null
                ecKey
            }
            alg.hpkeCipherSuite?.kem?.kemAlgorithm?.isMlKem == true -> {
                val requiredKem = alg.hpkeCipherSuite!!.kem.kemAlgorithm!!
                val mlKey = try {
                    MlKemPublicKey.fromJwk(jwk)
                } catch (_: IllegalArgumentException) {
                    return null
                }
                if (mlKey.algorithm != requiredKem) return null
                mlKey
            }
            alg.hpkeCipherSuite?.kem?.kemAlgorithm?.isHybridKem == true -> {
                val requiredKem = alg.hpkeCipherSuite!!.kem.kemAlgorithm!!
                val hybKey = try {
                    HybridKemPublicKey.fromJwk(jwk)
                } catch (_: IllegalArgumentException) {
                    return null
                }
                if (hybKey.algorithm != requiredKem) return null
                hybKey
            }
            else -> return null
        }

        return SelectedEncryptionKey(
            publicKey = parsedKey,
            kid = kid,
            alg = algStr,
        )
    }

    /**
     * Selects a compatible response encryption public key from [jwks] supporting `ECDH-ES` or
     * platform-supported JOSE-HPKE algorithms (`draft-ietf-jose-hpke-encrypt-22` and
     * `draft-ietf-jose-hpke-pq-pqt-02`).
     *
     * Prefers keys with `use == "enc"`, falling back to keys that omit `use`. Rejects keys whose
     * `alg` is absent or unsupported per OpenID4VP 1.0/1.1 Section 8.3.
     *
     * @return the selected [SelectedEncryptionKey].
     * @throws IllegalArgumentException if [jwks] is empty, contains a malformed `kid` on a
     *   candidate key, or has no supported response encryption key.
     */
    @Throws(IllegalArgumentException::class)
    fun selectEncryptionKey(): SelectedEncryptionKey {
        require(jwks.isNotEmpty()) {
            "invalid_request: 'jwks' must contain at least one key in client_metadata"
        }
        for (requireExplicitUseEnc in listOf(true, false)) {
            for (jwk in jwks) {
                val candidate = parseEligibleEncryptionJwk(
                    jwk = jwk,
                    requireExplicitUseEnc = requireExplicitUseEnc,
                    requirePlatformSupport = true,
                )
                if (candidate != null) {
                    return candidate
                }
            }
        }
        throw IllegalArgumentException(
            "invalid_request: no supported ECDH-ES or JOSE-HPKE response encryption key found in " +
                "client_metadata.jwks"
        )
    }

    /**
     * Returns `true` if [jwks] contains at least one eligible encryption key and every eligible
     * encryption key uses JOSE-HPKE Integrated Encryption (`HPKE-0`..`HPKE-13`).
     *
     * Per OpenID4VP 1.1 Section 5.1, `encrypted_response_enc_values_supported` has no effect and
     * should be omitted when only JOSE-HPKE Integrated Encryption keys are advertised.
     *
     * @return `true` if [jwks] has at least one eligible encryption key and all use HPKE
     *   Integrated Encryption, `false` otherwise.
     */
    fun allEncryptionKeysAreHpkeIntegrated(): Boolean {
        val eligible = buildList {
            for (jwk in jwks) {
                parseEligibleEncryptionJwk(jwk, requireExplicitUseEnc = true, requirePlatformSupport = false)
                    ?.let { add(it) }
                    ?: parseEligibleEncryptionJwk(jwk, requireExplicitUseEnc = false, requirePlatformSupport = false)
                        ?.let { add(it) }
            }
        }
        return eligible.isNotEmpty() && eligible.all { it.algorithm.isJoseHpkeIntegrated }
    }

    /**
     * Selects the preferred mutually supported JWE `enc` content encryption algorithm according
     * to [encryptedResponseEncValuesSupported] (defaulting to `["A128GCM"]` when omitted per
     * OpenID4VP 1.0/1.1 Section 8.3).
     *
     * @return the preferred mutually supported JWE `enc` [Algorithm].
     * @throws IllegalArgumentException if no advertised `enc` algorithm is supported.
     */
    @Throws(IllegalArgumentException::class)
    fun selectResponseEncAlgorithm(): Algorithm {
        val advertised = (encryptedResponseEncValuesSupported ?: listOf(DEFAULT_ENC_ALGORITHM)).toSet()
        return JsonWebEncryption.supportedEncAlgorithms().firstOrNull { alg ->
            alg.joseAlgorithmIdentifier in advertised
        } ?: throw IllegalArgumentException(
            "invalid_request: no mutually supported JWE 'enc' algorithm in encrypted_response_enc_values_supported"
        )
    }

    /**
     * Returns the set of supported JWE `enc` [Algorithm]s permitted by
     * [encryptedResponseEncValuesSupported] (defaulting to `{A128GCM}` when omitted).
     *
     * @return the set of supported JWE `enc` [Algorithm]s allowed by this metadata.
     * @throws IllegalArgumentException if none of the advertised `enc` values are supported.
     */
    @Throws(IllegalArgumentException::class)
    fun resolvedAllowedEncAlgorithms(): Set<Algorithm> {
        val advertised = (encryptedResponseEncValuesSupported ?: listOf(DEFAULT_ENC_ALGORITHM)).toSet()
        val allowed = JsonWebEncryption.supportedEncAlgorithms().filter { alg ->
            alg.joseAlgorithmIdentifier in advertised
        }.toSet()
        require(allowed.isNotEmpty()) {
            "No supported JWE 'enc' algorithm in encrypted_response_enc_values_supported"
        }
        return allowed
    }

    /**
     * Finds the eligible encryption key entry in [jwks] matching [publicKey] (and optional
     * [expectedAlg]).
     *
     * Matches the same encryption-key eligibility rules and two-pass preference order (`use == "enc"`
     * before omitted `use`, valid `key_ops`, supported `alg`, matching `kty`/curve/KEM) as
     * [selectEncryptionKey]. Returns `null` if [jwks] is empty.
     *
     * If [expectedAlg] is `null` and multiple eligible entries in the matched preference tier
     * declare different encryption `alg` values for the same [publicKey], throws
     * [IllegalArgumentException] to prevent cross-algorithm key reuse.
     *
     * @param publicKey the recipient's encryption public key.
     * @param expectedAlg optional JWE `alg` filter (`ECDH-ES` or a JOSE-HPKE algorithm).
     * @return the matching [SelectedEncryptionKey], or `null` if [jwks] is empty.
     * @throws IllegalArgumentException if [jwks] is non-empty and [publicKey] is not a valid
     *   encryption key, if no eligible entry matches [publicKey] (and [expectedAlg]), if multiple
     *   conflicting algorithms are declared for the same key when [expectedAlg] is `null`, or if
     *   the matching entry has a malformed/blank `kid`.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun findEncryptionKey(
        publicKey: PublicKey,
        expectedAlg: Algorithm? = null,
    ): SelectedEncryptionKey? {
        if (jwks.isEmpty()) {
            return null
        }
        if (expectedAlg != null) {
            validateEncryptionKeyForAlg(publicKey, expectedAlg)
        } else {
            require(isSupportedEncryptionPublicKey(publicKey)) {
                "Encryption publicKey must be a key-agreement EcPublicKey, MlKemPublicKey, or HybridKemPublicKey"
            }
        }
        for (requireExplicitUseEnc in listOf(true, false)) {
            val matches = mutableListOf<SelectedEncryptionKey>()
            for (jwk in jwks) {
                val candidate = parseEligibleEncryptionJwk(
                    jwk = jwk,
                    requireExplicitUseEnc = requireExplicitUseEnc,
                    requirePlatformSupport = false,
                ) ?: continue
                if (expectedAlg != null && candidate.algorithm != expectedAlg) {
                    continue
                }
                if (samePublicKeyMaterial(candidate.publicKey, publicKey)) {
                    matches.add(candidate)
                }
            }
            if (matches.isNotEmpty()) {
                if (expectedAlg == null) {
                    val distinctAlgs = matches.map { it.algorithm }.distinct()
                    require(distinctAlgs.size == 1) {
                        "Ambiguous client_metadata.jwks: multiple encryption algorithms " +
                            "$distinctAlgs declared for the same public key"
                    }
                }
                return matches.first()
            }
        }
        throw IllegalArgumentException(
            "Encryption key does not match any eligible ECDH-ES or JOSE-HPKE key in client_metadata.jwks"
        )
    }

    /**
     * Finds the `kid` for the eligible encryption entry in [jwks] matching [publicKey].
     *
     * Matches the same encryption-key eligibility rules and two-pass preference order (`use == "enc"`
     * before omitted `use`) as [selectEncryptionKey] and [findEncryptionKey]. Returns `null` if
     * [jwks] is empty or if the matching JWK has no `kid`.
     *
     * @param publicKey the recipient's encryption public key.
     * @return the matching JWK `kid`, or `null` if [jwks] is empty or the entry has no `kid`.
     * @throws IllegalArgumentException if [jwks] is non-empty and [publicKey] is not an eligible
     *   encryption key, if no eligible entry matches [publicKey], if conflicting `alg` values are
     *   declared for the same key, or if the matching entry has a malformed/blank `kid`.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun findKidForKey(publicKey: PublicKey): String? =
        findEncryptionKey(publicKey)?.kid

    companion object {
        private const val VP_FORMATS_SUPPORTED = "vp_formats_supported"
        private const val JWKS = "jwks"
        private const val KEYS = "keys"
        private const val ENCRYPTED_RESPONSE_ENC_VALUES_SUPPORTED = "encrypted_response_enc_values_supported"
        private val DEFAULT_ENC_ALGORITHM = Algorithm.A128GCM.joseAlgorithmIdentifier!!

        private val ECDH_KEY_OPS = setOf("deriveKey", "deriveBits")
        private val HPKE_INTEGRATED_KEY_OPS = setOf(
            "encrypt",
            "deriveKey",
            "deriveBits",
            "encapsulateBits",
            "encapsulateKey",
        )
        private val HPKE_KEY_ENCRYPTION_KEY_OPS = setOf(
            "wrapKey",
            "encrypt",
            "deriveKey",
            "deriveBits",
            "encapsulateKey",
            "encapsulateBits",
        )

        /**
         * Default `encrypted_response_enc_values_supported` list advertised by Multipaz verifiers.
         */
        val DEFAULT_ENCRYPTED_RESPONSE_ENC_VALUES: List<String> = listOf(
            Algorithm.A256GCM.joseAlgorithmIdentifier!!,
            Algorithm.A128GCM.joseAlgorithmIdentifier!!,
        )

        internal fun isSupportedEncryptionPublicKey(publicKey: PublicKey): Boolean = when (publicKey) {
            is EcPublicKey -> publicKey.curve.supportsKeyAgreement
            is MlKemPublicKey -> true
            is HybridKemPublicKey -> true
            else -> false
        }

        internal fun validateEncryptionKeyForAlg(publicKey: PublicKey, alg: Algorithm) {
            when {
                alg == Algorithm.ECDH_ES -> {
                    require(publicKey is EcPublicKey && publicKey.curve.supportsKeyAgreement) {
                        "Algorithm ECDH-ES requires a key-agreement EcPublicKey"
                    }
                }
                alg.isJoseHpke -> {
                    val kem = alg.hpkeCipherSuite!!.kem
                    when {
                        kem.curve != null -> {
                            require(publicKey is EcPublicKey && publicKey.curve == kem.curve) {
                                "Algorithm ${alg.joseAlgorithmIdentifier} requires an EcPublicKey on " +
                                    "curve ${kem.curve}, got $publicKey"
                            }
                        }
                        kem.kemAlgorithm?.isMlKem == true -> {
                            require(publicKey is MlKemPublicKey && publicKey.algorithm == kem.kemAlgorithm) {
                                "Algorithm ${alg.joseAlgorithmIdentifier} requires an MlKemPublicKey for " +
                                    "${kem.kemAlgorithm}, got $publicKey"
                            }
                        }
                        kem.kemAlgorithm?.isHybridKem == true -> {
                            require(publicKey is HybridKemPublicKey && publicKey.algorithm == kem.kemAlgorithm) {
                                "Algorithm ${alg.joseAlgorithmIdentifier} requires a HybridKemPublicKey for " +
                                    "${kem.kemAlgorithm}, got $publicKey"
                            }
                        }
                        else -> throw IllegalArgumentException("Unsupported JOSE-HPKE KEM $kem")
                    }
                }
                else -> throw IllegalArgumentException(
                    "Unsupported OpenID4VP response encryption algorithm $alg (expected ECDH-ES or JOSE-HPKE)"
                )
            }
        }

        internal suspend fun samePublicKeyMaterial(a: PublicKey, b: PublicKey): Boolean = when {
            a is EcPublicKey && b is EcPublicKey ->
                a.curve == b.curve && a.toJwkThumbprint(Algorithm.SHA256) == b.toJwkThumbprint(Algorithm.SHA256)
            a is MlKemPublicKey && b is MlKemPublicKey -> a == b
            a is HybridKemPublicKey && b is HybridKemPublicKey -> a == b
            else -> false
        }

        /**
         * Creates an OpenID4VP encryption JWK JSON object for [publicKey].
         *
         * Supports `ECDH-ES` (key-agreement [EcPublicKey]) and JOSE-HPKE algorithms
         * (`draft-ietf-jose-hpke-encrypt-22` with matching [EcPublicKey], and
         * `draft-ietf-jose-hpke-pq-pqt-02` with matching [MlKemPublicKey] or [HybridKemPublicKey]).
         *
         * @param publicKey the recipient's response encryption public key.
         * @param kid optional `kid` parameter; omitted if `null`.
         * @param alg the JWE `alg` parameter, defaulting to `"ECDH-ES"`.
         * @return the JWK [JsonObject] configured for OpenID4VP response encryption.
         * @throws IllegalArgumentException if [publicKey] is incompatible with [alg], [kid] is
         *   blank, or [alg] is blank or unsupported for OpenID4VP response encryption.
         */
        @Throws(IllegalArgumentException::class, CancellationException::class)
        suspend fun createEncryptionJwk(
            publicKey: PublicKey,
            kid: String? = null,
            alg: String = "ECDH-ES",
        ): JsonObject {
            require(kid == null || kid.isNotBlank()) { "kid must not be blank" }
            require(alg.isNotBlank()) { "alg must not be blank" }
            val parsedAlg = Algorithm.fromJoseAlgorithmIdentifier(alg)
            validateEncryptionKeyForAlg(publicKey, parsedAlg)
            return publicKey.toJwk(
                additionalClaims = buildJsonObject {
                    kid?.let { put("kid", it) }
                    put("alg", alg)
                    put("use", "enc")
                }
            )
        }

        /**
         * Parses [OpenID4VPClientMetadata] from a JSON object.
         *
         * @param json the JSON object to parse.
         * @return the parsed [OpenID4VPClientMetadata].
         * @throws IllegalArgumentException if any recognized metadata field is malformed.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJson(json: JsonObject): OpenID4VPClientMetadata {
            val vpFormatsSupported = json[VP_FORMATS_SUPPORTED]?.let { elem ->
                val obj = elem as? JsonObject
                    ?: throw IllegalArgumentException("'$VP_FORMATS_SUPPORTED' must be a JSON object")
                OpenID4VPVpFormatsSupported.fromJson(obj)
            }
            val jwks = json[JWKS]?.let { elem ->
                val jwksObj = elem as? JsonObject
                    ?: throw IllegalArgumentException("'$JWKS' must be a JSON object")
                val keysArr = jwksObj[KEYS] as? JsonArray
                    ?: throw IllegalArgumentException("'$JWKS.$KEYS' must be a JSON array")
                keysArr.map { entry ->
                    entry as? JsonObject
                        ?: throw IllegalArgumentException("Each entry in '$JWKS.$KEYS' must be a JSON object")
                }
            } ?: emptyList()
            val encValues = json[ENCRYPTED_RESPONSE_ENC_VALUES_SUPPORTED]?.let { elem ->
                val arr = elem as? JsonArray
                    ?: throw IllegalArgumentException(
                        "'$ENCRYPTED_RESPONSE_ENC_VALUES_SUPPORTED' must be a JSON array"
                    )
                require(arr.isNotEmpty()) {
                    "'$ENCRYPTED_RESPONSE_ENC_VALUES_SUPPORTED' must not be empty"
                }
                arr.map { entry ->
                    val prim = entry as? JsonPrimitive
                        ?: throw IllegalArgumentException(
                            "'$ENCRYPTED_RESPONSE_ENC_VALUES_SUPPORTED' entries must be strings"
                        )
                    require(prim.isString && prim.content.isNotBlank()) {
                        "'$ENCRYPTED_RESPONSE_ENC_VALUES_SUPPORTED' entries must be non-blank strings"
                    }
                    prim.content
                }
            }
            return OpenID4VPClientMetadata(
                vpFormatsSupported = vpFormatsSupported,
                jwks = jwks,
                encryptedResponseEncValuesSupported = encValues,
            )
        }
    }
}
