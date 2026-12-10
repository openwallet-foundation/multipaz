package org.multipaz.mdoc.request

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.longOrNull
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cbor.putCborMap

/**
 * Document request info according to ISO 18013-5.
 *
 * @property alternativeDataElements list of alternative data elements.
 * @property issuerIdentifiers list of issuer identifiers.
 * @property uniqueDocSetRequired whether a unique doc set is required or not or unspecified.
 * @property maximumResponseSize the maximum response size, if available.
 * @property zkRequest optional request for a Zero-Knowledge Proof.
 * @property docResponseEncryption optional request for encrypting the response.
 * @property docFormat optional document format.
 * @property dataElementIdentifierMapping optional data element identifier mapping.
 * @property transactionData optional information about requested transaction data.
 * @property nonKeyBoundSupported optional indication that a non key-bound credential may satisfy the request.
 * @property otherInfo other request info.
 */
data class DocRequestInfo(
    val alternativeDataElements: List<AlternativeDataElementSet> = emptyList(),
    val issuerIdentifiers: List<ByteString> = emptyList(),
    val uniqueDocSetRequired: Boolean? = null,
    val maximumResponseSize: Long? = null,
    val zkRequest: ZkRequest? = null,
    val docResponseEncryption: EncryptionParameters? = null,
    val docFormat: String? = null,
    val dataElementIdentifierMapping: Map<String, JsonArray> = emptyMap(),
    val transactionData: TransactionsInfo? = null,
    val nonKeyBoundSupported: Boolean? = null,
    val otherInfo: Map<String, DataItem> = emptyMap(),
) {
    init {
        require(maximumResponseSize == null || maximumResponseSize >= 0) {
            "maximumResponseSize must be non-negative (was $maximumResponseSize)"
        }
        require(dataElementIdentifierMapping.isEmpty() || (docFormat != null && docFormat != "mso_mdoc")) {
            "dataElementIdentifierMapping shall only be present when docFormat is present and not 'mso_mdoc'"
        }
        dataElementIdentifierMapping.forEach { (elementName, path) ->
            require(path.isNotEmpty()) {
                "dataElementIdentifierMapping path for '$elementName' must be non-empty"
            }
            path.forEach { component ->
                require(
                    component is JsonNull || (
                        component is JsonPrimitive && (
                            component.isString ||
                                component.booleanOrNull != null ||
                                component.longOrNull != null
                            )
                        )
                ) {
                    "Unsupported DataElementPathComponent '$component' for '$elementName'"
                }
            }
        }
    }

    internal fun toDataItem() = buildCborMap {
        if (alternativeDataElements.isNotEmpty()) {
            putCborArray("alternativeDataElements") {
                alternativeDataElements.forEach {
                    add(it.toDataItem())
                }
            }
        }
        if (issuerIdentifiers.isNotEmpty()) {
            putCborArray("issuerIdentifiers") {
                issuerIdentifiers.forEach {
                    add(it.toByteArray())
                }
            }
        }
        uniqueDocSetRequired?.let {
            put("uniqueDocSetRequired", uniqueDocSetRequired)
        }
        maximumResponseSize?.let {
            put("maximumResponseSize", it)
        }
        zkRequest?.let {
            put("zkRequest", it.toDataItem())
        }
        docResponseEncryption?.let {
            put("docResponseEncryption", Tagged(
                tagNumber = Tagged.ENCODED_CBOR,
                taggedItem = Bstr(Cbor.encode(it.dataItem))
            ))
        }
        docFormat?.let {
            put("docFormat", docFormat)
        }
        if (dataElementIdentifierMapping.isNotEmpty()) {
            putCborMap("dataElementIdentifierMapping") {
                dataElementIdentifierMapping.forEach { (dataElementName, jsonPath) ->
                    putCborArray(dataElementName) {
                        jsonPath.forEach { jsonElement ->
                            when (jsonElement) {
                                is JsonNull -> add(Simple.NULL)
                                is JsonPrimitive -> {
                                    if (jsonElement.isString) {
                                        add(jsonElement.content)
                                    } else {
                                        jsonElement.booleanOrNull?.let {
                                            add(if (it) Simple.TRUE else Simple.FALSE)
                                        } ?: jsonElement.longOrNull?.let {
                                            add(it)
                                        } ?: throw IllegalArgumentException(
                                            "Unsupported DataElementPathComponent in $jsonPath: $jsonElement"
                                        )
                                    }
                                }
                                else -> throw IllegalArgumentException("Unsupported path $jsonPath")
                            }
                        }
                    }
                }
            }
        }
        transactionData?.let {
            putCborMap("transactionData") {
                for ((type, data) in it.data) {
                    put(type, data)
                }
            }
        }
        nonKeyBoundSupported?.let {
            put("nonKeyBoundSupported", it)
        }
        otherInfo.forEach { (key, value) ->
            put(key, value)
        }
    }


    internal fun isUsingSecondEditionFeature(): Boolean {
        return alternativeDataElements.isNotEmpty() ||
                issuerIdentifiers.isNotEmpty() ||
                uniqueDocSetRequired != null ||
                maximumResponseSize != null ||
                zkRequest != null ||
                docResponseEncryption != null ||
                docFormat != null ||
                dataElementIdentifierMapping.isNotEmpty() ||
                transactionData != null ||
                nonKeyBoundSupported != null
    }

    companion object {
        internal fun fromDataItem(dataItem: DataItem): DocRequestInfo {
            require(dataItem.asMap.isNotEmpty()) {
                "DocRequestInfo must contain at least one key-value pair"
            }
            val alternativeDataElements = dataItem.getOrNull("alternativeDataElements")?.asArray?.map {
                AlternativeDataElementSet.fromDataItem(it)
            } ?: emptyList()
            val issuerIdentifiers = dataItem.getOrNull("issuerIdentifiers")?.asArray?.map {
                ByteString(it.asBstr)
            } ?: emptyList()
            val uniqueDocSetRequired = dataItem.getOrNull("uniqueDocSetRequired")?.asBoolean
            val maximumResponseSize = dataItem.getOrNull("maximumResponseSize")?.let { item ->
                require(item is Uint) { "maximumResponseSize must be a CBOR uint" }
                item.asNumber
            }
            val zkRequest = dataItem.getOrNull("zkRequest")?.let {
                ZkRequest.fromDataItem(it)
            }
            val docResponseEncryption = dataItem.getOrNull("docResponseEncryption")?.let {
                EncryptionParameters(it.asTaggedEncodedCbor)
            }
            val docFormat = dataItem.getOrNull("docFormat")?.asTstr
            val dataElementIdentifierMapping = dataItem.getOrNull("dataElementIdentifierMapping")?.let {
                require(it.asMap.isNotEmpty()) {
                    "dataElementIdentifierMapping must contain at least one entry"
                }
                it.asMap.map { (key, value) ->
                    val path = value.asArray
                    require(path.isNotEmpty()) {
                        "dataElementIdentifierMapping path for '${key.asTstr}' must be non-empty"
                    }
                    key.asTstr to path.map { element ->
                        when (element) {
                            is Simple -> when (element) {
                                Simple.NULL -> JsonNull
                                Simple.TRUE -> JsonPrimitive(true)
                                Simple.FALSE -> JsonPrimitive(false)
                                else -> throw IllegalArgumentException("Unexpected Simple element: $element")
                            }
                            is Tstr -> JsonPrimitive(element.asTstr)
                            is CborInt -> JsonPrimitive(element.asNumber)
                            else -> throw IllegalArgumentException("Unexpected element: $element")
                        }
                    }.let { JsonArray(it) }
                }.toMap()
            } ?: emptyMap()
            val transactionData = dataItem.getOrNull("transactionData")?.let {
                TransactionsInfo(
                    data = it.asMap.entries.associate { (k, v) -> Pair(k.asTstr, v) }
                )
            }
            val nonKeyBoundSupported = dataItem.getOrNull("nonKeyBoundSupported")?.asBoolean
            val otherInfo = mutableMapOf<String, DataItem>()
            for ((otherKeyDataItem, otherValue) in dataItem.asMap) {
                when (val otherKey = otherKeyDataItem.asTstr) {
                    "alternativeDataElements",
                    "issuerIdentifiers",
                    "uniqueDocSetRequired",
                    "maximumResponseSize",
                    "zkRequest",
                    "docResponseEncryption",
                    "docFormat",
                    "dataElementIdentifierMapping",
                    "transactionData",
                    "nonKeyBoundSupported" -> continue
                    else -> otherInfo[otherKey] = otherValue
                }
            }
            return DocRequestInfo(
                alternativeDataElements = alternativeDataElements,
                issuerIdentifiers = issuerIdentifiers,
                uniqueDocSetRequired = uniqueDocSetRequired,
                maximumResponseSize = maximumResponseSize,
                zkRequest = zkRequest,
                docResponseEncryption = docResponseEncryption,
                docFormat = docFormat,
                dataElementIdentifierMapping = dataElementIdentifierMapping,
                transactionData = transactionData,
                nonKeyBoundSupported = nonKeyBoundSupported,
                otherInfo = otherInfo
            )
        }
    }
}