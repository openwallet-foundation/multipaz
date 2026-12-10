package org.multipaz.mdoc.engagement

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.putCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.EcPublicKey
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.origininfo.OriginInfo
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.util.mdocVersionCompareTo
import org.multipaz.util.Logger

/**
 * Device Engagement according to ISO 18013-5.
 *
 * To construct an instance use [buildDeviceEngagement].
 *
 * For an engagement received from a remote mdoc use the [DeviceEngagement.Companion.fromDataItem] method.
 *
 * @property version the version of the device engagement structure, must be `1.0` or `1.1`.
 * @property eDeviceKey the ephemeral session encryption key for the mdoc.
 * @property eDeviceKeyBytes the exact bytes of the [eDeviceKey] as encoded by the mdoc, including the #6.24 tag.
 * @property connectionMethods the Device Retrieval methods in the engagement, if any.
 * @property originInfos the origin infos in the engagement, if any.
 * @property capabilities the capabilities available, along with their values.
 * @property otherInfo additional RFU or private extension entries in the `DeviceEngagement` map
 *   (`* uint => RFU, * nint => Ext`), keyed by CBOR integer key (keys `0`, `1`, `2`, `5`, and `6`
 *   are reserved).
 */
@ConsistentCopyVisibility
data class DeviceEngagement private constructor(
    val version: String,
    val eDeviceKey: EcPublicKey,
    val eDeviceKeyBytes: ByteString,
    val connectionMethods: List<MdocConnectionMethod>,
    val originInfos: List<OriginInfo>,
    val capabilities: Map<Capability, DataItem>,
    val otherInfo: Map<Long, DataItem> = emptyMap(),
) {

    init {
        if (originInfos.isNotEmpty() || capabilities.isNotEmpty()) {
            check(version.mdocVersionCompareTo("1.1") >= 0) {
                "DeviceEngagement version must be 1.1 or higher when originInfos or capabilities are non-empty"
            }
        }
        capabilities[Capability.READER_AUTH_ALL_SUPPORT]?.let { value ->
            require(value == Simple.TRUE) {
                "Capability READER_AUTH_ALL_SUPPORT must have value Simple.TRUE (was $value)"
            }
        }
        for (key in otherInfo.keys) {
            require(key !in RESERVED_KEYS) {
                "Key $key is reserved in DeviceEngagement"
            }
        }
    }

    /**
     * Generates CBOR compliant with the CDDL for `DeviceEngagement` according to ISO 18013-5
     * using [MdocEngagementType.DEVICE_QR].
     *
     * @return a [DataItem].
     */
    fun toDataItem(): DataItem = toDataItem(MdocEngagementType.DEVICE_QR)

    /**
     * Generates CBOR compliant with the CDDL for `DeviceEngagement` according to ISO 18013-5.
     *
     * @param engagementType the engagement context ([MdocEngagementType.DEVICE_QR],
     *   [MdocEngagementType.READER_QR], or [MdocEngagementType.CCE_SELECT]).
     * @return a [DataItem].
     */
    fun toDataItem(
        engagementType: MdocEngagementType,
    ): DataItem {
        require(
            engagementType == MdocEngagementType.DEVICE_QR ||
                engagementType == MdocEngagementType.READER_QR ||
                engagementType == MdocEngagementType.CCE_SELECT
        ) {
            "Invalid engagementType $engagementType for DeviceEngagement"
        }
        if (engagementType == MdocEngagementType.READER_QR) {
            require(connectionMethods.isEmpty()) {
                "DeviceRetrievalMethods must not be present in DeviceEngagement for READER_QR"
            }
        }
        val encodedMethods = MdocConnectionMethod.encodeDeviceRetrievalMethods(
            methods = connectionMethods,
            engagementType = engagementType,
        )
        return buildCborMap {
            put(0, version)
            putCborArray(1) {
                add(1) // cipher suite
                addTaggedEncodedCbor(Cbor.encode(this@DeviceEngagement.eDeviceKey.toCoseKey().toDataItem()))
            }
            if (encodedMethods.isNotEmpty()) {
                putCborArray(2) {
                    encodedMethods.forEach { add(it) }
                }
            }
            if (version.mdocVersionCompareTo("1.1") >= 0) {
                // OriginInfos MUST be present even if empty, for compatibility with ISO/IEC 18013-7:2024
                putCborArray(5) {
                    originInfos.forEach { originInfo ->
                        add(originInfo.toDataItem())
                    }
                }
            }
            if (capabilities.isNotEmpty()) {
                putCborMap(6) {
                    capabilities.forEach { (capability, value) ->
                        put(capability.identifier.toDataItem(), value)
                    }
                }
            }
            otherInfo.forEach { (key, value) ->
                put(key.toDataItem(), value)
            }
        }
    }

    companion object {
        private const val TAG = "DeviceEngagement"
        private val RESERVED_KEYS = setOf(0L, 1L, 2L, 5L, 6L)

        /**
         * URI prefix for ISO/IEC 18013-5 Device QR engagement (`mdoc:<base64url(DeviceEngagement)>`).
         */
        const val QR_URI_PREFIX = "mdoc:"

        /**
         * Parses CBOR compliant with the CDDL for `DeviceEngagement` according to ISO 18013-5.
         *
         * @param dataItem the `DeviceEngagement` CBOR.
         * @return the parsed [DeviceEngagement].
         */
        fun fromDataItem(dataItem: DataItem): DeviceEngagement =
            fromDataItem(dataItem = dataItem, engagementType = null)

        /**
         * Parses CBOR compliant with the CDDL for `DeviceEngagement` according to ISO 18013-5,
         * optionally enforcing context-specific constraints for [engagementType].
         *
         * @param dataItem the `DeviceEngagement` CBOR.
         * @param engagementType optional engagement context ([MdocEngagementType.DEVICE_QR],
         *   [MdocEngagementType.READER_QR], or [MdocEngagementType.CCE_SELECT]) to validate against.
         * @return the parsed [DeviceEngagement].
         */
        fun fromDataItem(
            dataItem: DataItem,
            engagementType: MdocEngagementType?,
        ): DeviceEngagement {
            if (engagementType == MdocEngagementType.READER_QR) {
                require(!dataItem.hasKey(2)) {
                    "DeviceRetrievalMethods must not be present in DeviceEngagement for READER_QR"
                }
            }
            val version = dataItem[0].asTstr
            if (version.mdocVersionCompareTo("1.1") < 0) {
                require(!dataItem.hasKey(5)) {
                    "OriginInfos (key 5) must not be present in DeviceEngagement version '$version'"
                }
                require(!dataItem.hasKey(6)) {
                    "Capabilities (key 6) must not be present in DeviceEngagement version '$version'"
                }
            }
            val security = dataItem[1]
            val cipherSuite = security[0].asNumber
            require(cipherSuite == 1L) { "Expected cipher suite 1, got $cipherSuite" }
            val eDeviceKey = security[1].asTaggedEncodedCbor.asCoseKey.ecPublicKey
            val eDeviceKeyBytes = ByteString(Cbor.encode(security[1]))
            val connectionMethodsArray = dataItem.getOrNull(2)
            val connectionMethods = connectionMethodsArray?.let {
                MdocConnectionMethod.decodeDeviceRetrievalMethods(
                    items = (it as CborArray).items,
                    senderRole = MdocRole.MDOC,
                )
            } ?: emptyList()
            val originInfos = mutableListOf<OriginInfo>()
            // 18013-7 defines key 5 as having origin info
            if (dataItem.hasKey(5)) {
                val originInfoItems: List<DataItem> = (dataItem[5] as CborArray?)!!.items
                for (oiDataItem in originInfoItems) {
                    try {
                        val originInfo = OriginInfo.fromDataItem(oiDataItem)
                        if (originInfo != null) {
                            originInfos.add(originInfo)
                        }
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        Logger.w(TAG, "OriginInfo is incorrectly formatted", e)
                    }
                }
            }
            val capabilities = mutableMapOf<Capability, DataItem>()
            dataItem.getOrNull(6)?.asMap?.let { capabilitiesMap ->
                require(capabilitiesMap.isNotEmpty()) {
                    "Capabilities (key 6) map must not be empty when present"
                }
                capabilitiesMap.forEach { (key, value) ->
                    val capabilityIdentifier = key.asNumber.toInt()
                    when (capabilityIdentifier) {
                        Capability.READER_AUTH_ALL_SUPPORT.identifier -> {
                            capabilities.put(Capability.READER_AUTH_ALL_SUPPORT, value)
                        }
                        Capability.EXTENDED_REQUEST_SUPPORT.identifier -> {
                            capabilities.put(Capability.EXTENDED_REQUEST_SUPPORT, value)
                        }
                        else -> {
                            Logger.w(TAG, "Ignoring capability with identifier $capabilityIdentifier")
                        }
                    }
                }
            }
            val otherInfo = buildMap {
                for ((keyItem, valueItem) in dataItem.asMap) {
                    require(keyItem is CborInt) {
                        "Expected integer keys in DeviceEngagement, got $keyItem"
                    }
                    val key = keyItem.asNumber
                    if (key !in RESERVED_KEYS) {
                        put(key, valueItem)
                    }
                }
            }
            return DeviceEngagement(
                version = version,
                eDeviceKey = eDeviceKey,
                eDeviceKeyBytes = eDeviceKeyBytes,
                connectionMethods = connectionMethods,
                originInfos = originInfos,
                capabilities = capabilities,
                otherInfo = otherInfo,
            )
        }
    }

    /**
     * A builder for [DeviceEngagement].
     *
     * @param eDeviceKey the ephemeral session encryption key for the mdoc.
     * @param version the version to use or `null` to automatically determine which version to use.
     */
    class Builder(
        val eDeviceKey: EcPublicKey,
        val version: String? = null
    ) {
        private val connectionMethods = mutableListOf<MdocConnectionMethod>()
        private val originInfos = mutableListOf<OriginInfo>()
        private val capabilities = mutableMapOf<Capability, DataItem>()
        private val otherInfo = mutableMapOf<Long, DataItem>()

        /**
         * Adds a [MdocConnectionMethod] to the device engagement being built.
         *
         * @param connectionMethod a [MdocConnectionMethod].
         * @return the builder.
         */
        fun addConnectionMethod(connectionMethod: MdocConnectionMethod): Builder {
            connectionMethods.add(connectionMethod)
            return this
        }

        /**
         * Adds a [OriginInfo] to the device engagement being built.
         *
         * @param originInfo a [OriginInfo].
         * @return the builder.
         */
        fun addOriginInfo(originInfo: OriginInfo): Builder {
            originInfos.add(originInfo)
            return this
        }

        /**
         * Adds a [Capability] to the device engagement being built.
         *
         * @param capability a [Capability].
         * @param value the value of the capability.
         * @return the builder.
         */
        fun addCapability(capability: Capability, value: DataItem): Builder {
            capabilities.put(capability, value)
            return this
        }

        /**
         * Adds an additional RFU (`uint`) or private extension (`nint` < 0) entry to the
         * device engagement being built.
         *
         * @param key the CBOR integer key (must not be `0`, `1`, `2`, `5`, or `6`).
         * @param value the CBOR [DataItem] value.
         * @return the builder.
         */
        fun addOtherInfo(key: Long, value: DataItem): Builder {
            require(key !in RESERVED_KEYS) {
                "Key $key is reserved in DeviceEngagement"
            }
            otherInfo[key] = value
            return this
        }

        /**
         * Builds the [DeviceEngagement].
         *
         * @return the [DeviceEngagement].
         */
        fun build(): DeviceEngagement {
            val versionToUse = if (version != null) {
                version
            } else {
                if (originInfos.isNotEmpty() || capabilities.isNotEmpty()) {
                    "1.1"
                } else {
                    "1.0"
                }
            }
            return DeviceEngagement(
                version = versionToUse,
                eDeviceKey = eDeviceKey,
                eDeviceKeyBytes = ByteString(
                    Cbor.encode(Tagged(Tagged.ENCODED_CBOR,
                        Bstr(Cbor.encode(eDeviceKey.toCoseKey().toDataItem()))
                    ))
                ),
                connectionMethods = connectionMethods.toList(),
                originInfos = originInfos,
                capabilities = capabilities,
                otherInfo = otherInfo.toMap(),
            )
        }
    }
}

/**
 * Builds a [DeviceEngagement].
 *
 * @param eDeviceKey the ephemeral session encryption key for the mdoc.
 * @param version the version to use or `null` to automatically determine which version to use.
 * @param builderAction the builder action.
 * @return a [DeviceEngagement].
 */
inline fun buildDeviceEngagement(
    eDeviceKey: EcPublicKey,
    version: String? = null,
    builderAction: DeviceEngagement.Builder.() -> Unit
): DeviceEngagement {
    val builder = DeviceEngagement.Builder(
        eDeviceKey = eDeviceKey,
        version = version
    )
    builder.builderAction()
    return builder.build()
}
