package org.multipaz.claim

import org.multipaz.documenttype.DocumentAttribute
import org.multipaz.request.RequestedClaim
import kotlinx.datetime.TimeZone
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.buildCborMap
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.util.decodeFromStringBounded

/**
 * Base class used for representing a claim.
 *
 * @property displayName a short human readable string describing the claim.
 * @property attribute a [DocumentAttribute], if the claim is for a well-known attribute.
 */
@CborSerializationImplemented(schemaId = "")
sealed class Claim(
    open val displayName: String,
    open val attribute: DocumentAttribute?,
) {
    /**
     * Returns the value of a claim as a human readable string.
     *
     * If [Claim.attribute] is set, its type is used when rendering for example to resolve integer options to strings.
     *
     * @param timeZone the time zone to use for rendering dates and times.
     * @return textual representation of the claim.
     */
    abstract fun render(timeZone: TimeZone = TimeZone.currentSystemDefault()): String

    /**
     * Serializes [Claim] to CBOR.
     *
     * Note that [attribute] won't be serialized.
     *
     * @return a [DataItem].
     */
    fun toDataItem() = buildCborMap {
        put("displayName", displayName)
        when (this@Claim) {
            is JsonClaim -> {
                put("type", TYPE_JSON_CLAIM)
                put("vct", vct)
                put("claimPath", Json.encodeToString(claimPath))
                put("value", Json.encodeToString(value))
            }
            is MdocClaim -> {
                put("type", TYPE_MDOC_CLAIM)
                put("docType", docType)
                put("namespaceName", namespaceName)
                put("dataElementName", dataElementName)
                put("value", value)
            }
        }
    }

    companion object {
        private const val TYPE_JSON_CLAIM = 0
        private const val TYPE_MDOC_CLAIM = 1

        /**
         * Creates a [Claim] previously serialized with [Claim.toDataItem].
         *
         * @param dataItem a [DataItem].
         * @param documentTypeRepository if not `null`, will be used to look up a [DocumentAttribute] for the claim.
         * @param fallbackDocumentType if not `null`, will be used to look up a [DocumentAttribute] if not found in
         *   [documentTypeRepository] (e.g., from [org.multipaz.document.Document.getDocumentType]).
         * @return a [Claim].
         * @throws IllegalStateException if [dataItem] is missing required fields or has an unexpected type.
         */
        fun fromDataItem(
            dataItem: DataItem,
            documentTypeRepository: DocumentTypeRepository? = null,
            fallbackDocumentType: DocumentType? = null
        ): Claim {

            val displayName = dataItem["displayName"].asTstr
            when (dataItem["type"].asNumber.toInt()) {
                TYPE_JSON_CLAIM -> {
                    val vct = dataItem["vct"].asTstr
                    val claimPath = Json.decodeFromStringBounded(
                        JsonArray.serializer(),
                        dataItem["claimPath"].asTstr,
                    )
                    val attributeIdentifier = claimPath
                        .filter { it.isString }
                        .joinToString(".") { it.jsonPrimitive.content }
                    val docType = documentTypeRepository?.getDocumentTypeForJson(vct)
                        ?: fallbackDocumentType?.takeIf { it.jsonDocumentType?.vct == vct }
                    val attribute = docType
                        ?.jsonDocumentType
                        ?.getDocumentAttribute(attributeIdentifier)
                    return JsonClaim(
                        displayName = displayName,
                        attribute = attribute,
                        vct = vct,
                        claimPath = claimPath,
                        value = Json.decodeFromStringBounded(
                            JsonElement.serializer(),
                            dataItem["value"].asTstr,
                        ),
                    )
                }
                TYPE_MDOC_CLAIM -> {
                    val docType = dataItem["docType"].asTstr
                    val namespaceName = dataItem["namespaceName"].asTstr
                    val dataElementName = dataItem["dataElementName"].asTstr
                    val mdocDocType = documentTypeRepository?.getDocumentTypeForMdoc(docType)
                        ?: documentTypeRepository?.getDocumentTypeForMdocNamespace(namespaceName)
                        ?: fallbackDocumentType?.takeIf {
                            it.mdocDocumentType?.docType == docType ||
                                it.mdocDocumentType?.namespaces?.containsKey(namespaceName) == true
                        }
                    val attribute = mdocDocType?.mdocDocumentType
                        ?.namespaces[namespaceName]
                        ?.dataElements[dataElementName]
                        ?.attribute
                    return MdocClaim(
                        displayName = displayName,
                        attribute = attribute,
                        docType = docType,
                        namespaceName = namespaceName,
                        dataElementName = dataElementName,
                        value = dataItem["value"]
                    )
                }
                else -> throw IllegalStateException("Unexpected type")
            }
        }
    }
}

/**
 * Resolve a claim request against a list of claims.
 *
 * @param requestedClaim the claim that is requested.
 * @return a [Claim] instance with the value or `null` if not available in the list of claims.
 */
fun List<Claim>.findMatchingClaim(requestedClaim: RequestedClaim): Claim? {
    return when (requestedClaim) {
        is MdocRequestedClaim -> {
            mdocFindMatchingClaimValue(this, requestedClaim)
        }
        is JsonRequestedClaim -> {
            jsonFindMatchingClaimValue(this, requestedClaim)
        }
    }
}

/**
 * Resolves a list of claim requests against a list of claims
 *
 * @param requestedClaims a list of claim requests.
 * @return a list of [Claim] for the resolved claim requests.
 */
fun List<Claim>.findMatchingClaims(requestedClaims: List<RequestedClaim>): List<Claim> {
    return requestedClaims.mapNotNull { findMatchingClaim(it) }
}


private fun canonicalJsonNumber(raw: String): String? {
    if (raw.isEmpty()) return null
    var idx = 0
    val negative = raw[idx] == '-'
    if (negative) {
        idx++
        if (idx >= raw.length) return null
    }
    val intStart = idx
    while (idx < raw.length && raw[idx] in '0'..'9') {
        idx++
    }
    val intDigits = raw.substring(intStart, idx)
    if (intDigits.isEmpty()) return null

    var fracDigits = ""
    if (idx < raw.length && raw[idx] == '.') {
        idx++
        val fracStart = idx
        while (idx < raw.length && raw[idx] in '0'..'9') {
            idx++
        }
        fracDigits = raw.substring(fracStart, idx)
        if (fracDigits.isEmpty()) return null
    }

    var expNegative = false
    var expDigits = "0"
    if (idx < raw.length && (raw[idx] == 'e' || raw[idx] == 'E')) {
        idx++
        if (idx >= raw.length) return null
        if (raw[idx] == '+' || raw[idx] == '-') {
            expNegative = raw[idx] == '-'
            idx++
            if (idx >= raw.length) return null
        }
        val expStart = idx
        while (idx < raw.length && raw[idx] in '0'..'9') {
            idx++
        }
        expDigits = raw.substring(expStart, idx)
        if (expDigits.isEmpty()) return null
    }
    if (idx != raw.length) return null

    val allDigits = intDigits + fracDigits
    val firstNonZero = allDigits.indexOfFirst { it != '0' }
    if (firstNonZero == -1) {
        return "0"
    }
    val lastNonZero = allDigits.indexOfLast { it != '0' }
    val sig = allDigits.substring(firstNonZero, lastNonZero + 1)

    val trimmedExpDigits = expDigits.trimStart('0').ifEmpty { "0" }
    val delta = (intDigits.length - 1 - firstNonZero).toLong()
    val scale = if (trimmedExpDigits.length <= 16) {
        val rawExp = trimmedExpDigits.toLong()
        val signedExp = if (expNegative) -rawExp else rawExp
        (signedExp + delta).toString()
    } else {
        "${if (expNegative) "-" else ""}$trimmedExpDigits+$delta"
    }
    val signPrefix = if (negative) "-" else ""
    return "$signPrefix${sig}e$scale"
}

private fun jsonPrimitivesEqual(a: JsonPrimitive, b: JsonPrimitive): Boolean {
    if (a is JsonNull || b is JsonNull) {
        return a is JsonNull && b is JsonNull
    }
    if (a.isString || b.isString) {
        return a.isString && b.isString && a.content == b.content
    }
    val aBool = a.booleanOrNull
    val bBool = b.booleanOrNull
    if (aBool != null || bBool != null) {
        return aBool != null && bBool != null && aBool == bBool
    }
    val aLong = a.longOrNull
    val bLong = b.longOrNull
    if (aLong != null && bLong != null) {
        return aLong == bLong
    }
    val canonA = canonicalJsonNumber(a.content) ?: return false
    val canonB = canonicalJsonNumber(b.content) ?: return false
    return canonA == canonB
}

private fun matchesAnyAllowedValue(candidate: JsonElement, values: JsonArray): Boolean {
    return candidate is JsonPrimitive && values.any { it is JsonPrimitive && jsonPrimitivesEqual(candidate, it) }
}

private fun Claim.filterValueMatch(
    values: JsonArray?,
): Claim? {
    if (values == null) {
        return this
    }
    when (this) {
        is JsonClaim -> if (matchesAnyAllowedValue(value, values)) return this
        is MdocClaim -> if (matchesAnyAllowedValue(value.toJson(), values)) return this
    }
    return null
}

private fun mdocFindMatchingClaimValue(
    claims: List<Claim>,
    requestedClaim: RequestedClaim
): MdocClaim? {
    if (requestedClaim !is MdocRequestedClaim) {
        return null
    }
    for (credentialClaim in claims) {
        credentialClaim as MdocClaim
        if (credentialClaim.namespaceName == requestedClaim.namespaceName &&
            credentialClaim.dataElementName == requestedClaim.dataElementName) {
            return credentialClaim.filterValueMatch(requestedClaim.values) as MdocClaim?
        }
    }
    return null
}

private fun jsonFindMatchingClaimValue(
    claims: List<Claim>,
    requestedClaim: RequestedClaim,
): JsonClaim? {
    if (requestedClaim !is JsonRequestedClaim) {
        return null
    }
    if (requestedClaim.claimPath.isEmpty() || !requestedClaim.claimPath[0].isString) {
        return null
    }
    var ret: JsonClaim? = null
    for (credentialClaim in claims) {
        credentialClaim as JsonClaim
        if (credentialClaim.claimPath[0].jsonPrimitive.content == requestedClaim.claimPath[0].jsonPrimitive.content) {
            ret = credentialClaim
            break
        }
    }
    if (ret == null) {
        return null
    }
    if (requestedClaim.claimPath.size == 1) {
        return ret.filterValueMatch(requestedClaim.values) as JsonClaim?
    }

    // OK, path>1 so we descend into the object...
    var currentObject: JsonElement? = ret.value
    var currentAttribute: DocumentAttribute? = ret.attribute

    for (n in IntRange(1, requestedClaim.claimPath.size - 1)) {
        val pathComponent = requestedClaim.claimPath[n]
        if (pathComponent.isString) {
            val key = pathComponent.jsonPrimitive.content
            if (currentObject is JsonArray) {
                val newElements = mutableListOf<JsonElement>()
                for (element in currentObject) {
                    if (element !is JsonObject) {
                        return null
                    }
                    val subElement = element[key]
                    if (subElement != null) {
                        newElements.add(subElement)
                    }
                }
                if (newElements.isEmpty()) {
                    return null
                }
                currentObject = JsonArray(newElements)
                currentAttribute = currentAttribute?.embeddedAttributes?.find {
                    it.identifier == key
                }
            } else if (currentObject is JsonObject) {
                currentObject = currentObject[key] ?: return null
                currentAttribute = currentAttribute?.embeddedAttributes?.find {
                    it.identifier == key
                }
            } else {
                return null
            }
        } else if (pathComponent.isNumber) {
            val index = pathComponent.jsonPrimitive.intOrNull
            if (index == null || index < 0) {
                return null
            }
            if (currentObject !is JsonArray || index >= currentObject.size) {
                return null
            }
            currentObject = currentObject[index]
        } else if (pathComponent.isNull) {
            if (currentObject !is JsonArray || currentObject.isEmpty()) {
                return null
            }
        } else {
            return null
        }
    }
    if (currentObject == null) {
        return null
    }

    val (displayName, attribute) = if (currentAttribute != null) {
        Pair(currentAttribute.displayName, currentAttribute)
    } else {
        // Fall back, use path elements as the display name (e.g. address.street_address)
        val combinedPath = requestedClaim.claimPath
            .filter { !it.isNull }
            .joinToString(".", transform = { it.jsonPrimitive.content })
        Pair(combinedPath, null)
    }
    return JsonClaim(
        displayName = displayName,
        attribute = attribute,
        vct = ret.vct,
        claimPath = requestedClaim.claimPath,
        value = currentObject
    ).filterValueMatch(requestedClaim.values) as JsonClaim?
}


private val JsonElement.isNull: Boolean
    get() = this is JsonNull

private val JsonElement.isNumber: Boolean
    get() = this is JsonPrimitive && !isString && longOrNull != null

private val JsonElement.isString: Boolean
    get() = this is JsonPrimitive && isString
