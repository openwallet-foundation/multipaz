package org.multipaz.utopia.knowntypes

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNamingStrategy
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.credential.Credential
import org.multipaz.crypto.Algorithm
import org.multipaz.documenttype.CannedTransactionData
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.presentment.TransactionData

/**
 * A transaction type that binds acceptance of an exact plain-text statement to a
 * credential presentation.
 *
 * The text is deliberately restricted to plain text. Newlines (including CRLF) are preserved; all
 * other control, format, line/paragraph-separator and tag characters are rejected by Unicode
 * code point, to prevent a holder and verifier from seeing different statements.
 *
 * The holder-facing acceptance flow is not part of the wire format. The [Payload.summary] is shown
 * on the consent prompt and the full [Payload.text] on a details page with a confirmation
 * checkbox. An application signals that the holder has read and accepted the statement by
 * disabling the consent prompt's continue action until the acceptance is complete. See
 * [UserInput].
 */
object TextAcceptanceTransaction : TransactionType<TextAcceptanceTransaction.Payload>(
    displayName = "Text acceptance",
    identifier = "org.multipaz.transaction.text_acceptance",
) {
    /**
     * The holder must explicitly accept the statement: presentment is refused unless the wallet
     * supplies a renderer that shows the full text and collects [UserInput].
     */
    override val requiresUserAcceptance: Boolean = true

    override fun isUserInputAccepted(userInput: TransactionUserInput?): Boolean =
        userInput is UserInput && userInput.accepted

    private const val MAX_TEXT_LENGTH = 4_096
    private const val MAX_SUMMARY_LENGTH = 512

    /**
     * User input recording that the holder has read and accepted the statement.
     *
     * The value is not included in the device-signed response: the response already contains the
     * statement itself and is signed by the selected credential's device key, which proves that
     * the holder approved that exact statement.
     *
     * @property accepted whether the holder explicitly confirmed acceptance of the statement.
     */
    data class UserInput(
        val accepted: Boolean = false,
    ) : TransactionUserInput() {
        override fun generateMdocResponseElements(
            transactionData: TransactionData<*>,
            credential: Credential
        ): Map<String, DataItem> = emptyMap()

        override fun generateSdJwtResponseClaims(
            transactionData: TransactionData<*>,
            credential: Credential
        ): Map<String, JsonElement> = emptyMap()
    }

    /**
     * The payload of a text acceptance request, as sent by the verifier.
     *
     * @property summary a one- or two-sentence summary shown on the consent prompt.
     * @property text the exact statement the holder is asked to accept, signed verbatim.
     */
    data class Payload(
        val summary: String,
        val text: String,
    )

    /**
     * The JSON wire format used in OpenID4VP `transaction_data`, snake_case as required by the
     * protocol.
     */
    @Serializable
    private data class JsonData(
        val type: String,
        val credentialIds: List<String>,
        val transactionDataHashesAlg: List<String>?,
        val summary: String,
        val text: String,
    )

    override fun serializeIso18013Request(payload: Payload): DataItem {
        validate(payload)
        return buildCborMap {
            put("summary", payload.summary)
            put("text", payload.text)
        }
    }

    override fun parseIso18013Request(dataItem: DataItem): Payload {
        require(dataItem is CborMap) { "Text acceptance request must be a CBOR map" }
        require(dataItem.items.keys.map { it.asTstr }.toSet() == REQUIRED_FIELDS) {
            "Text acceptance request has missing or unrecognized fields"
        }
        return Payload(
            summary = dataItem.getOrNull("summary").requiredString("summary"),
            text = dataItem.getOrNull("text").requiredString("text"),
        ).also(::validate)
    }

    override fun serializeOpenId4VpRequest(
        payload: Payload,
        credentialIds: List<String>,
        hashAlgorithms: List<Algorithm>?
    ): String {
        validate(payload)
        return jsonFormat.encodeToString(
            value = JsonData(
                type = identifier,
                credentialIds = credentialIds,
                transactionDataHashesAlg = joseHashAlgorithms(hashAlgorithms),
                summary = payload.summary,
                text = payload.text,
            )
        )
    }

    override fun parseOpenId4VpRequest(jsonString: String): Payload {
        val data = jsonFormat.decodeFromString<JsonData>(jsonString)
        require(data.type == identifier) { "Unexpected transaction type '${data.type}'" }
        return Payload(
            summary = data.summary,
            text = data.text,
        ).also(::validate)
    }

    override suspend fun generateMdocResponseElements(
        transactionData: TransactionData<Payload>,
        credential: Credential,
        userInput: TransactionUserInput?,
        docRequestId: Int?
    ): Map<String, DataItem> = buildMap {
        // Re-validate at signing time, so a malformed statement is refused here instead of being
        // signed and rejected only by the verifier.
        validate(transactionData.payload)
        putAll(super.generateMdocResponseElements(transactionData, credential, userInput, docRequestId))
        put("summary", transactionData.payload.summary.toDataItem())
        put("text", transactionData.payload.text.toDataItem())
    }

    override suspend fun generateSdJwtResponseClaims(
        transactionData: TransactionData<Payload>,
        credential: Credential,
        userInput: TransactionUserInput?,
        docRequestId: Int?
    ): Map<String, JsonElement> = buildMap {
        // Re-validate at signing time, so a malformed statement is refused here instead of being
        // signed and rejected only by the verifier.
        validate(transactionData.payload)
        putAll(super.generateSdJwtResponseClaims(transactionData, credential, userInput, docRequestId))
        put("summary", JsonPrimitive(transactionData.payload.summary))
        put("text", JsonPrimitive(transactionData.payload.text))
    }

    override suspend fun verifyMdocResponse(
        transactionData: TransactionData<Payload>,
        responseElements: Map<String, DataItem>
    ) {
        super.verifyMdocResponse(transactionData, responseElements)
        verify(
            transactionData.payload,
            summary = (responseElements["summary"] as? Tstr)?.value,
            text = (responseElements["text"] as? Tstr)?.value,
        )
    }

    override suspend fun verifySdJwtResponse(
        transactionData: TransactionData<Payload>,
        responseClaims: Map<String, JsonElement>
    ) {
        super.verifySdJwtResponse(transactionData, responseClaims)
        verify(
            transactionData.payload,
            summary = responseClaims["summary"].asStringOrNull(),
            text = responseClaims["text"].asStringOrNull(),
        )
    }

    /**
     * Sample transaction data for this transaction type.
     *
     * Production callers should build the [Payload] themselves with statement text from their own
     * backend.
     */
    val sampleData: CannedTransactionData<Payload>
        get() = CannedTransactionData(
            transactionType = this,
            payload = Payload(summary = SAMPLE_SUMMARY, text = SAMPLE_TEXT),
        )

    private fun validate(payload: Payload) {
        require(payload.summary.isNotBlank() && payload.summary.length <= MAX_SUMMARY_LENGTH) {
            "Text acceptance summary must be between 1 and $MAX_SUMMARY_LENGTH characters"
        }
        require(payload.text.isNotBlank() && payload.text.length <= MAX_TEXT_LENGTH) {
            "Text acceptance text must be between 1 and $MAX_TEXT_LENGTH characters"
        }
        validateCodePoints(payload.summary, "summary", allowNewlines = false)
        validateCodePoints(payload.text, "text", allowNewlines = true)
    }

    /**
     * Rejects invisible and steering characters by Unicode code point, so the holder cannot be
     * shown a statement that renders differently from what is signed.
     *
     * Text may contain newlines: LF, or CR only as part of a CRLF pair. Everything else in the
     * control (Cc), format (Cf), line-separator (Zl) and paragraph-separator (Zp) categories is
     * rejected, including bidirectional controls, zero-width characters, supplementary tag
     * characters and variation selectors, which only exist to hide or alter text. Normalizing
     * instead of allowing CRLF would change the text and break the response comparison against
     * the verifier's copy.
     *
     * @param value the text to validate.
     * @param name the field name used in the error message.
     * @param allowNewlines whether LF and CRLF are permitted.
     * @throws IllegalArgumentException if the text contains a disallowed character.
     */
    private fun validateCodePoints(value: String, name: String, allowNewlines: Boolean) {
        var index = 0
        while (index < value.length) {
            val codePoint = codePointAt(value, index)
            val codePointWidth = if (codePoint > 0xFFFF) 2 else 1
            val allowedNewline = allowNewlines && codePoint == '\n'.code
            val allowedCrLf = allowNewlines && codePoint == '\r'.code &&
                index + 1 < value.length && value[index + 1] == '\n'
            if (!allowedNewline && !allowedCrLf && isDisallowedCodePoint(codePoint)) {
                throw IllegalArgumentException(
                    "Text acceptance $name contains a disallowed character: " +
                        formatCodePoint(codePoint)
                )
            }
            index += codePointWidth
        }
    }

    /**
     * Returns the Unicode code point starting at [index] in [text], decoding surrogate pairs.
     */
    private fun codePointAt(text: String, index: Int): Int {
        val high = text[index]
        if (high.isHighSurrogate() && index + 1 < text.length) {
            val low = text[index + 1]
            if (low.isLowSurrogate()) {
                return 0x10000 + ((high.code - Char.MIN_HIGH_SURROGATE.code) shl 10) +
                    (low.code - Char.MIN_LOW_SURROGATE.code)
            }
        }
        return high.code
    }

    private fun isDisallowedCodePoint(codePoint: Int): Boolean {
        if (codePoint <= 0xFFFF) {
            val category = codePoint.toChar().category
            return category == CharCategory.CONTROL ||
                category == CharCategory.FORMAT ||
                category == CharCategory.LINE_SEPARATOR ||
                category == CharCategory.PARAGRAPH_SEPARATOR ||
                category == CharCategory.SURROGATE
        }
        // Outside the BMP, in addition to the tag characters, Unicode defines format characters
        // and variation selectors that are invisible, so they are rejected explicitly.
        return DISALLOWED_SUPPLEMENTARY_RANGES.any { codePoint in it }
    }

    private fun formatCodePoint(codePoint: Int): String =
        "U+" + codePoint.toString(radix = 16).uppercase().padStart(4, '0')

    private fun verify(expected: Payload, summary: String?, text: String?) {
        try {
            validate(expected)
        } catch (e: IllegalArgumentException) {
            throw IllegalStateException("Invalid text acceptance transaction request", e)
        }
        if (summary != expected.summary || text != expected.text) {
            throw IllegalStateException(
                "Text acceptance transaction response does not match the request"
            )
        }
    }

    private fun JsonElement?.asStringOrNull(): String? =
        (this as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun DataItem?.requiredString(name: String): String =
        (this as? Tstr)?.value
            ?: throw IllegalArgumentException("Text acceptance request '$name' must be a string")

    private val REQUIRED_FIELDS = setOf("summary", "text")

    private val DISALLOWED_SUPPLEMENTARY_RANGES = listOf(
        0x110BD..0x110BD,   // KAITHI SIGN
        0x110CD..0x110CD,   // KAITHI NUMBER SIGN ABOVE
        0x13430..0x1343F,   // Egyptian hieroglyph format controls
        0x1BCA0..0x1BCA3,   // shorthand format controls
        0x1D173..0x1D17A,   // musical symbol format controls
        0xE0001..0xE0001,   // language tag
        0xE0020..0xE007F,   // tag characters
        0xE0100..0xE01EF,   // variation selectors supplement
    )

    private const val SAMPLE_SUMMARY =
        "I accept work order PLUMB-2026-0042 from Acme Plumbing Ltd. to repair the kitchen sink " +
            "trap for 2,000 Rupees on 16 October 2026."

    private const val SAMPLE_TEXT =
        "I accept contract number PLUMB-2026-0042 from Acme Plumbing Ltd.\n" +
            "\n" +
            "Scope of work: repair the kitchen sink trap, replace the flexible hose, and test the " +
            "drain for leaks.\n" +
            "\n" +
            "Price: 2,000 Rupees, payable on completion. No deposit is required.\n" +
            "\n" +
            "Work date: 16 October 2026, between 09:00 and 12:00. If the contractor cannot attend, " +
            "we will agree a new date in writing.\n" +
            "\n" +
            "The contractor will protect the work area, remove all replaced parts, and clean up on " +
            "completion.\n" +
            "\n" +
            "Any additional parts or labour require my approval before they are installed or " +
            "performed.\n" +
            "\n" +
            "The contractor confirms that the work will be performed by a qualified plumber and " +
            "that the repaired drain will be free from leaks for 30 days.\n" +
            "\n" +
            "I may cancel this agreement before the work date without charge. Cancelling on the " +
            "work date may incur a call-out fee of 500 Rupees.\n" +
            "\n" +
            "Payment: I will pay by bank transfer within 2 business days of completion. Late " +
            "payment may incur a 2% monthly charge.\n" +
            "\n" +
            "Access: I will provide safe access to the kitchen sink and a working power outlet. The " +
            "contractor will bring all tools and materials needed for the work.\n" +
            "\n" +
            "Changes: Any change to the scope, price, or date must be agreed in writing before the " +
            "change is made.\n" +
            "\n" +
            "Liability: The contractor is insured for accidental damage caused during the work. " +
            "Pre-existing faults are excluded.\n" +
            "\n" +
            "This acceptance covers the work, price, and date described above and no other work. " +
            "It does not create an ongoing maintenance contract."

    @OptIn(ExperimentalSerializationApi::class)
    private val jsonFormat = Json {
        explicitNulls = false
        namingStrategy = JsonNamingStrategy.SnakeCase
        ignoreUnknownKeys = false
    }
}
