package org.multipaz.revocation

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.MapBuilder
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborMap
import org.multipaz.crypto.X509Cert

/**
 * Data that describes how validity/revocation status of a credential can be obtained.
 *
 * SD-JWT revocation status if present should be [RevocationStatus.StatusList]. ISO mdoc
 * revocation status if present can be [RevocationStatus.StatusList],
 * [RevocationStatus.IdentifierList], or [RevocationStatus.Combined] (carrying both mechanisms in
 * the same MSO `status` map). Also, if the revocation status cannot be parsed it will
 * be [RevocationStatus.Unknown]. This simply means that the current version of the library
 * does not know how to parse it, not that the credential is invalid. An application should
 * make its own determination in such cases.
 */
sealed class RevocationStatus {

    /**
     * Status list is a format defined
     * [Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)
     * draft standard.
     *
     * [org.multipaz.revocation.StatusList] can be used to determine revocation status
     * of a credential.
     *
     * Theoretically, status lists can be used to manage a mixture of both ISO mdoc and SD-JWT
     * credentials, but this should not be done in most cases. The data format for status
     * list allows status codes with various number of bits, which may be required for SD-JWT.
     * However ISO mdoc is currently limited to one-bit status. This makes cross-format status
     * list sharing awkward.
     *
     * @property idx the index of the credential in the status list.
     * @property uri the URI where the status list token can be fetched.
     * @property certificate an optional [X509Cert] for verifying the status list token (ISO mdoc
     *   only; not supported in JSON serialization).
     */
    data class StatusList(
        val idx: Int,
        val uri: String,
        val certificate: X509Cert?
    ): RevocationStatus() {
        override fun toDataItem(): DataItem = buildCborMap {
            putStatusListEntry(this@StatusList)
        }

        override fun toJson() = buildJsonObject {
            putJsonObject("status_list") {
                put("idx", idx)
                put("uri", uri)
                if (certificate != null) {
                    throw IllegalArgumentException("certificate field is not supported in JSON")
                }
            }
        }
    }

    /**
     * Identifier list as defined in ISO/IEC 18013-5 Section 11.3.6.4 "Identifier list details".
     *
     * [org.multipaz.revocation.IdentifierList] can be used to determine revocation status of
     * a credential.
     *
     * @property id the unique identifier of the credential in the identifier list.
     * @property uri the URI where the identifier list CWT can be fetched.
     * @property certificate an optional [X509Cert] for verifying the identifier list token.
     */
    data class IdentifierList(
        val id: ByteString,
        val uri: String,
        val certificate: X509Cert?
    ): RevocationStatus() {
        override fun toDataItem(): DataItem = buildCborMap {
            putIdentifierListEntry(this@IdentifierList)
        }

        /**
         * Must not be called, [RevocationStatus.IdentifierList] is ISO-mdoc-specific revocation
         * status format and it cannot be encoded as JSON.
         */
        override fun toJson() = throw NotImplementedError("IdentifierList.toJson")
    }

    /**
     * Combined ISO mdoc revocation status containing both an IETF Token Status List
     * (`status_list`) and an ISO/IEC 18013-5 Identifier List (`identifier_list`) inside the same
     * MSO `status` map.
     *
     * @property statusList Token Status List reference (`status_list`).
     * @property identifierList ISO Identifier List reference (`identifier_list`).
     */
    data class Combined(
        val statusList: StatusList,
        val identifierList: IdentifierList,
    ): RevocationStatus() {
        override fun toDataItem(): DataItem = buildCborMap {
            putStatusListEntry(statusList)
            putIdentifierListEntry(identifierList)
        }

        /**
         * Must not be called, [RevocationStatus.Combined] contains an ISO-mdoc-specific
         * [IdentifierList] entry and cannot be encoded as JSON.
         */
        override fun toJson() = throw NotImplementedError("Combined.toJson")
    }

    /** Revocation status that is present in the credential, but cannot be parsed by the library. */
    sealed class Unknown: RevocationStatus()

    /**
     * ISO mdoc revocation status that could not be parsed.
     *
     * @property dataItem the unparsed CBOR [DataItem].
     */
    data class UnknownCbor(val dataItem: DataItem): Unknown() {
        override fun toDataItem() = dataItem
        override fun toJson() = throw NotImplementedError("UnknownCbor.toJson")
    }

    /**
     * SD-JWT revocation status that cannot be parsed.
     *
     * @property json the unparsed JSON [JsonElement].
     */
    data class UnknownJson(val json: JsonElement): Unknown() {
        override fun toDataItem() = throw NotImplementedError("UnknownJson.toDataItem")
        override fun toJson() = json
    }

    /**
     * Revocation status expressed as CBOR to use in ISO mdoc credentials.
     *
     * @return CBOR [DataItem] representation of this revocation status.
     */
    abstract fun toDataItem(): DataItem

    /**
     * Revocation status expressed as JSON to use in SD-JWT credentials.
     *
     * @return [JsonElement] representation of this revocation status.
     */
    abstract fun toJson(): JsonElement

    companion object {
        /**
         * Parses revocation status expressed as CBOR.
         *
         * @param dataItem CBOR [DataItem] containing revocation status.
         * @return parsed [RevocationStatus], or [UnknownCbor] if the format is not recognized.
         */
        fun fromDataItem(dataItem: DataItem): RevocationStatus {
            if (dataItem !is CborMap) {
                return UnknownCbor(dataItem)
            }
            val statusList = if (dataItem.hasKey("status_list")) {
                parseStatusListEntry(dataItem["status_list"]) ?: return UnknownCbor(dataItem)
            } else {
                null
            }
            val identifierList = if (dataItem.hasKey("identifier_list")) {
                parseIdentifierListEntry(dataItem["identifier_list"]) ?: return UnknownCbor(dataItem)
            } else {
                null
            }
            return when {
                statusList != null && identifierList != null -> Combined(statusList, identifierList)
                statusList != null -> statusList
                identifierList != null -> identifierList
                else -> UnknownCbor(dataItem)
            }
        }

        private fun parseStatusListEntry(item: DataItem): StatusList? {
            if (item !is CborMap || !item.hasKey("idx") || !item.hasKey("uri")) {
                return null
            }
            val idx = item["idx"]
            val uri = item["uri"]
            if (idx !is Uint || idx.value > Int.MAX_VALUE.toULong() || uri !is Tstr) {
                return null
            }
            val cert = if (item.hasKey("certificate")) {
                parseOptionalCertificate(item["certificate"]) ?: return null
            } else {
                null
            }
            return StatusList(idx.value.toInt(), uri.value, cert)
        }

        private fun parseIdentifierListEntry(item: DataItem): IdentifierList? {
            if (item !is CborMap || !item.hasKey("id") || !item.hasKey("uri")) {
                return null
            }
            val id = item["id"]
            val uri = item["uri"]
            if (id !is Bstr || uri !is Tstr) {
                return null
            }
            val cert = if (item.hasKey("certificate")) {
                parseOptionalCertificate(item["certificate"]) ?: return null
            } else {
                null
            }
            return IdentifierList(id.value, uri.value, cert)
        }

        private fun parseOptionalCertificate(item: DataItem): X509Cert? {
            val bstr = item as? Bstr ?: return null
            return try {
                // X509Cert.fromDataItem parses lazily; validate structure eagerly so malformed certs fail closed.
                bstr.asX509Cert.also { it.validateStructure() }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                null
            }
        }

        /**
         * Parses revocation status expressed as JSON.
         *
         * @param json [JsonElement] containing revocation status.
         * @return parsed [RevocationStatus], or [UnknownJson] if the format is not recognized.
         */
        fun fromJson(json: JsonElement): RevocationStatus {
            if (json is JsonObject) {
                val map = json["status_list"]
                if (map is JsonObject) {
                    val idx = map["idx"]
                    val uri = map["uri"]
                    if (idx is JsonPrimitive && idx.intOrNull != null && uri is JsonPrimitive) {
                        return StatusList(idx.int, uri.content, null)
                    }
                }
            }
            return UnknownJson(json)
        }
    }
}

private fun MapBuilder<*>.putStatusListEntry(statusList: RevocationStatus.StatusList) {
    putCborMap("status_list") {
        put("idx", statusList.idx)
        put("uri", statusList.uri)
        statusList.certificate?.let { put("certificate", it.toDataItem()) }
    }
}

private fun MapBuilder<*>.putIdentifierListEntry(identifierList: RevocationStatus.IdentifierList) {
    putCborMap("identifier_list") {
        put("id", identifierList.id)
        put("uri", identifierList.uri)
        identifierList.certificate?.let { put("certificate", it.toDataItem()) }
    }
}