package org.multipaz.utopia.knowntypes

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.Algorithm
import org.multipaz.credential.Credential
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.TransactionType
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.toBase64Url

class TextAcceptanceTransactionTest {
    // Building the CBOR request validates the payload up-front.
    private val payload = TextAcceptanceTransaction.Payload(
        summary = "I accept contract number PLUMB-2026-0042.",
        text = "I accept contract number PLUMB-2026-0042.\nIt is a fair deal.",
    ).also { TextAcceptanceTransaction.serializeIso18013Request(it) }

    @Test
    fun iso18013RoundTrip() {
        assertEquals(
            payload,
            TextAcceptanceTransaction.parseIso18013Request(
                TextAcceptanceTransaction.serializeIso18013Request(payload)
            )
        )
    }

    @Test
    fun iso18013RequestRejectsUnknownFields() {
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.parseIso18013Request(
                buildCborMap {
                    put("summary", payload.summary)
                    put("text", payload.text)
                    put("unexpectedCriticalField", true)
                }
            )
        }
    }

    @Test
    fun iso18013RequestRejectsNonStringFields() {
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.parseIso18013Request(
                buildCborMap {
                    put("summary", 1)
                    put("text", payload.text)
                }
            )
        }
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.parseIso18013Request(
                buildCborMap {
                    put("summary", payload.summary)
                    put("text", Bstr(payload.text.encodeToByteString()))
                }
            )
        }
    }

    @Test
    fun openId4VpRoundTrip() {
        val request = TextAcceptanceTransaction.serializeOpenId4VpRequest(payload, listOf("pid"), null)
        assertEquals(payload, TextAcceptanceTransaction.parseOpenId4VpRequest(request))
    }

    @Test
    fun parseJsonPreservesHashAlgorithmsAndBytes() {
        val request = TextAcceptanceTransaction.serializeOpenId4VpRequest(
            payload, listOf("pid"), listOf(Algorithm.SHA256))
        val serialized = ByteString(request.encodeToByteArray().toBase64Url().encodeToByteArray())
        val transactionData = TextAcceptanceTransaction.parseJson(serialized)
        assertEquals(payload, transactionData.payload)
        assertEquals(TransactionProtocol.OPENID4VP, transactionData.protocol)
        assertEquals(serialized, transactionData.rawBytes)
        assertEquals(listOf(Algorithm.SHA256), transactionData.hashAlgorithms)
    }

    @Test
    fun openId4VpRequestRejectsUnknownFields() {
        val request = TextAcceptanceTransaction.serializeOpenId4VpRequest(payload, listOf("pid"), null)
        val jsonWithExtraField = request.removeSuffix("}") + ", \"unexpected_critical_field\": true}"
        assertFailsWith<SerializationException> {
            TextAcceptanceTransaction.parseOpenId4VpRequest(jsonWithExtraField)
        }
    }

    @Test
    fun openId4VpRequestRejectsNonStringFields() {
        val request = TextAcceptanceTransaction.serializeOpenId4VpRequest(payload, listOf("pid"), null)
        val jsonWithNumericText = request.replace(
            "\"text\":\"${payload.text.replace("\n", "\\n")}\"",
            "\"text\":42"
        )
        assertTrue(jsonWithNumericText != request, "test setup must change the request")
        assertFailsWith<SerializationException> {
            TextAcceptanceTransaction.parseOpenId4VpRequest(jsonWithNumericText)
        }
    }

    @Test
    fun responseMustMatchSummaryAndText() = runTest {
        val transactionData = isoTransactionData()
        TextAcceptanceTransaction.verifyMdocResponse(transactionData, mapOf(
            "summary" to payload.summary.toDataItem(),
            "text" to payload.text.toDataItem(),
        ))
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifyMdocResponse(transactionData, mapOf(
                "summary" to "Changed".toDataItem(),
                "text" to payload.text.toDataItem(),
            ))
        }
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifyMdocResponse(transactionData, mapOf(
                "summary" to payload.summary.toDataItem(),
                "text" to "Changed".toDataItem(),
            ))
        }
    }

    @Test
    fun mdocResponseWithNonStringElementsIsRefusedAsVerificationFailure() = runTest {
        val transactionData = isoTransactionData()
        for (elements in listOf(
            mapOf(
                "summary" to 1.toDataItem(),
                "text" to payload.text.toDataItem(),
            ),
            mapOf(
                "summary" to payload.summary.toDataItem(),
                "text" to Bstr(payload.text.encodeToByteString()),
            ),
            mapOf(
                "summary" to Bstr(payload.summary.encodeToByteString()),
                "text" to 1.toDataItem(),
            ),
        )) {
            // A wrongly typed response element is a verification failure, not a malformed request.
            assertFailsWith<IllegalStateException> {
                TextAcceptanceTransaction.verifyMdocResponse(transactionData, elements)
            }
        }
    }

    @Test
    fun sdJwtResponseMustMatchSummaryAndText() = runTest {
        val transactionData = isoTransactionData()
        TextAcceptanceTransaction.verifySdJwtResponse(transactionData, mapOf(
            "summary" to JsonPrimitive(payload.summary),
            "text" to JsonPrimitive(payload.text),
        ))
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifySdJwtResponse(transactionData, mapOf(
                "summary" to JsonPrimitive("Changed"),
                "text" to JsonPrimitive(payload.text),
            ))
        }
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifySdJwtResponse(transactionData, mapOf(
                "summary" to JsonPrimitive(payload.summary),
                "text" to JsonPrimitive("Changed"),
            ))
        }
    }

    @Test
    fun sdJwtResponseWithNonStringClaimsIsRefusedAsVerificationFailure() = runTest {
        val transactionData = isoTransactionData()
        for (claims in listOf(
            mapOf(
                "summary" to JsonPrimitive(1),
                "text" to JsonPrimitive(payload.text),
            ),
            mapOf(
                "summary" to JsonPrimitive(payload.summary),
                "text" to JsonPrimitive(true),
            ),
            mapOf(
                "summary" to JsonPrimitive(payload.summary),
                "text" to JsonObject(mapOf("value" to JsonPrimitive(payload.text))),
            ),
            mapOf(
                "summary" to JsonArray(listOf(JsonPrimitive(payload.summary))),
                "text" to JsonPrimitive(payload.text),
            ),
            mapOf(
                "summary" to JsonPrimitive(payload.summary),
                "text" to JsonNull,
            ),
        )) {
            // A wrongly typed claim is a verification failure, not a malformed request, and a
            // number or boolean must not be coerced to a string.
            assertFailsWith<IllegalStateException> {
                TextAcceptanceTransaction.verifySdJwtResponse(transactionData, claims)
            }
        }
    }

    @Test
    fun openId4VpMdocResponseMustMatchSummaryAndText() = runTest {
        val transactionData = openId4VpTransactionData()
        val hash = transactionData.computeHash()
        fun response(
            summary: String = payload.summary,
            text: String = payload.text,
        ) = mapOf(
            "summary" to summary.toDataItem(),
            "text" to text.toDataItem(),
            "transactionDataHash" to hash.toDataItem(),
        )
        TextAcceptanceTransaction.verifyMdocResponse(transactionData, response())
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifyMdocResponse(transactionData, response(summary = "Changed"))
        }
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifyMdocResponse(transactionData, response(text = "Changed"))
        }
    }

    @Test
    fun openId4VpSdJwtResponseMustMatchSummaryAndText() = runTest {
        val transactionData = openId4VpTransactionData()
        fun response(
            summary: String = payload.summary,
            text: String = payload.text,
        ) = mapOf(
            "summary" to JsonPrimitive(summary),
            "text" to JsonPrimitive(text),
        )
        TextAcceptanceTransaction.verifySdJwtResponse(transactionData, response())
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifySdJwtResponse(transactionData, response(summary = "Changed"))
        }
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifySdJwtResponse(transactionData, response(text = "Changed"))
        }
    }

    private fun isoTransactionData(): TransactionData<TextAcceptanceTransaction.Payload> =
        TransactionData(
            type = TextAcceptanceTransaction,
            payload = payload,
            protocol = TransactionProtocol.ISO_18013_5,
            rawBytes = Cbor.encode(TextAcceptanceTransaction.serializeIso18013Request(payload))
        )

    private fun openId4VpTransactionData(): TransactionData<TextAcceptanceTransaction.Payload> {
        val request = TextAcceptanceTransaction.serializeOpenId4VpRequest(payload, listOf("pid"), null)
        return TextAcceptanceTransaction.parseJson(
            ByteString(request.encodeToByteArray().toBase64Url().encodeToByteArray()))
    }

    @Test
    fun sampleDataHasSummaryAndText() {
        val sample = TextAcceptanceTransaction.sampleData.payload
        assertTrue(sample.summary.isNotBlank())
        assertTrue(sample.text.length > 500)
        TextAcceptanceTransaction.serializeIso18013Request(sample)
    }

    @Test
    fun rejectsBlankOversizedAndControlCharacterText() {
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.serializeIso18013Request(payload.copy(text = " "))
        }
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.serializeIso18013Request(payload.copy(text = "a".repeat(4_097)))
        }
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.serializeIso18013Request(payload.copy(text = "accept\u202e"))
        }
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.serializeIso18013Request(payload.copy(text = "one\u0000two"))
        }
    }

    @Test
    fun rejectsBlankOversizedAndMultilineSummaries() {
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.serializeIso18013Request(payload.copy(summary = " "))
        }
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.serializeIso18013Request(payload.copy(summary = "s".repeat(513)))
        }
        for (summary in listOf("first line\nsecond line", "first line\r\nsecond line", "lone\rcr")) {
            assertFailsWith<IllegalArgumentException>("expected rejection for summary with newline") {
                TextAcceptanceTransaction.serializeIso18013Request(payload.copy(summary = summary))
            }
        }
    }

    @Test
    fun crlfTextIsAccepted() {
        // CRLF must pass unchanged: normalizing it would break the response comparison against
        // the verifier's copy of the statement.
        val crlf = payload.copy(text = "first line\r\nsecond line")
        assertEquals(crlf, TextAcceptanceTransaction.parseIso18013Request(
            TextAcceptanceTransaction.serializeIso18013Request(crlf)
        ))
    }

    @Test
    fun loneCarriageReturnIsRejected() {
        // A lone CR is not a newline the holder can see, and normalizing it would change the text.
        for (text in listOf("first line\rsecond line", "trailing\r")) {
            assertFailsWith<IllegalArgumentException> {
                TextAcceptanceTransaction.serializeIso18013Request(payload.copy(text = text))
            }
        }
    }

    @Test
    fun rejectsInvisibleAndSteeringCharactersByCodePoint() {
        // BMP invisible characters and supplementary tag characters, which only exist as
        // surrogate pairs and so were never checked by a per-Char scan.
        for (text in listOf(
            "line separator\u2028here",
            "zero width\u200bspace",
            "byte order\uFEFFmark",
            "soft\u00ADhyphen",
            "word\u2060joiner",
            "bidi\u061Cmark",
            "tag character\uDB40\uDC41here",
        )) {
            assertRejectedCodePoint(text)
        }
        // Non-BMP format characters and variation selectors are invisible carriers too.
        for (codePoint in listOf(
            0x110BD, 0x110CD, 0x13430, 0x1343F, 0x1BCA0, 0x1BCA3,
            0x1D173, 0x1D17A, 0xE0001, 0xE0020, 0xE007F, 0xE0100, 0xE01EF,
        )) {
            assertRejectedCodePoint("before${supplementaryChar(codePoint)}after")
        }
        // Unpaired UTF-16 surrogates are not valid Unicode and must not slip through.
        for (text in listOf(
            "before${Char.MIN_HIGH_SURROGATE}after",
            "before${Char.MAX_HIGH_SURROGATE}after",
            "before${Char.MIN_LOW_SURROGATE}after",
            "before${Char.MAX_LOW_SURROGATE}after",
        )) {
            assertRejectedCodePoint(text)
        }
        // Ordinary supplementary characters (emoji, and unassigned planes) stay allowed.
        for (text in listOf(
            "emoji \uD83E\uDD84 here",
            "not a format\uD803\uDC41here", // U+10C41, unassigned
        )) {
            TextAcceptanceTransaction.serializeIso18013Request(payload.copy(text = text))
        }
    }

    private fun assertRejectedCodePoint(text: String) {
        val error = assertFailsWith<IllegalArgumentException>("expected rejection for: ${text.codepointHex()}") {
            TextAcceptanceTransaction.serializeIso18013Request(payload.copy(text = text))
        }
        assertTrue(
            "disallowed character" in error.message.orEmpty(),
            "Expected the offending character in: ${error.message}"
        )
    }

    @Test
    fun presentmentRequiresExplicitAcceptance() {
        assertTrue(TextAcceptanceTransaction.requiresUserAcceptance)
        // No consent prompt or no application renderer means no user input.
        assertFalse(TextAcceptanceTransaction.isPresentationAllowed(null))
        assertFalse(TextAcceptanceTransaction.isPresentationAllowed(TextAcceptanceTransaction.UserInput()))
        assertFalse(
            TextAcceptanceTransaction.isPresentationAllowed(
                TextAcceptanceTransaction.UserInput(accepted = false)
            )
        )
        assertTrue(
            TextAcceptanceTransaction.isPresentationAllowed(
                TextAcceptanceTransaction.UserInput(accepted = true)
            )
        )
    }

    @Test
    fun transactionTypesWithoutAcceptanceDoNotRequireUserInput() {
        assertFalse(PingTransaction.requiresUserAcceptance)
        assertTrue(PingTransaction.isPresentationAllowed(null))
    }

    @Test
    fun requiringAcceptanceWithoutAnOverrideRejectsAllInput() {
        // A type that requires acceptance but forgets to override isUserInputAccepted() must
        // fail closed rather than silently present.
        val type = object : TransactionType<String>(
            displayName = "Acceptance without override",
            identifier = "org.multipaz.test.acceptance_without_override",
        ) {
            override val requiresUserAcceptance: Boolean = true
        }
        assertFalse(type.isPresentationAllowed(null))
        assertFalse(type.isPresentationAllowed(TextAcceptanceTransaction.UserInput(accepted = true)))
    }

    @Test
    fun generateRequiresAcceptance() = runTest {
        val transactionData = isoTransactionData()
        val credential = testCredential()
        val error = assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.generateMdocResponseElements(
                transactionData, credential, null, 0
            )
        }
        assertTrue(
            "requires the holder" in error.message.orEmpty(),
            "Expected the refusal to say acceptance is required, got: ${error.message}"
        )
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.generateSdJwtResponseClaims(transactionData, credential, null, 0)
        }
    }

    @Test
    fun generateWithAcceptedInputSucceeds() = runTest {
        val transactionData = isoTransactionData()
        val credential = testCredential()
        val acceptedInput = TextAcceptanceTransaction.UserInput(accepted = true)
        assertEquals(
            payload.summary,
            TextAcceptanceTransaction.generateMdocResponseElements(
                transactionData, credential, acceptedInput, 0
            )["summary"]?.asTstr
        )
        assertEquals(
            payload.text,
            TextAcceptanceTransaction.generateMdocResponseElements(
                transactionData, credential, acceptedInput, 0
            )["text"]?.asTstr
        )
        assertEquals(
            payload.summary,
            TextAcceptanceTransaction.generateSdJwtResponseClaims(
                transactionData, credential, acceptedInput, 0
            )["summary"]?.jsonPrimitive?.content
        )
        assertEquals(
            payload.text,
            TextAcceptanceTransaction.generateSdJwtResponseClaims(
                transactionData, credential, acceptedInput, 0
            )["text"]?.jsonPrimitive?.content
        )
    }

    @Test
    fun generateRejectsMalformedPayloadAtSigningTime() = runTest {
        // The wallet re-checks the payload when signing, so a caller that built an invalid
        // payload directly is refused instead of signing it.
        val malformed = payload.copy(text = "bad\u0000text")
        val transactionData = TransactionData(
            type = TextAcceptanceTransaction,
            payload = malformed,
            protocol = TransactionProtocol.ISO_18013_5,
            rawBytes = Cbor.encode(TextAcceptanceTransaction.serializeIso18013Request(payload))
        )
        val credential = testCredential()
        val acceptedInput = TextAcceptanceTransaction.UserInput(accepted = true)
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.generateMdocResponseElements(
                transactionData, credential, acceptedInput, 0
            )
        }
        assertFailsWith<IllegalArgumentException> {
            TextAcceptanceTransaction.generateSdJwtResponseClaims(
                transactionData, credential, acceptedInput, 0
            )
        }
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifyMdocResponse(transactionData, mapOf(
                "summary" to malformed.summary.toDataItem(),
                "text" to malformed.text.toDataItem(),
            ))
        }
        assertFailsWith<IllegalStateException> {
            TextAcceptanceTransaction.verifySdJwtResponse(transactionData, mapOf(
                "summary" to JsonPrimitive(malformed.summary),
                "text" to JsonPrimitive(malformed.text),
            ))
        }
    }

    private fun String.codepointHex(): String {
        val result = mutableListOf<String>()
        var index = 0
        while (index < length) {
            val codePoint = if (this[index].isHighSurrogate() && index + 1 < length &&
                this[index + 1].isLowSurrogate()) {
                val high = this[index]
                val low = this[index + 1]
                index += 2
                0x10000 + ((high.code - Char.MIN_HIGH_SURROGATE.code) shl 10) +
                    (low.code - Char.MIN_LOW_SURROGATE.code)
            } else {
                this[index++].code
            }
            result.add("U+" + codePoint.toString(radix = 16).uppercase().padStart(4, '0'))
        }
        return result.joinToString(" ")
    }

    private fun supplementaryChar(codePoint: Int): String {
        val value = codePoint - 0x10000
        return "${(0xD800 + (value shr 10)).toChar()}${(0xDC00 + (value and 0x3FF)).toChar()}"
    }

    // generate*() take a credential but never use it beyond passing it through; a keyless mdoc
    // credential on an ephemeral store keeps the tests light.
    private suspend fun testCredential(): Credential {
        val storage = EphemeralStorage()
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = SecureAreaRepository.Builder().build()
        ) {}
        val document = documentStore.createDocument(displayName = "Test Document")
        return KeylessMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "test",
            docType = "org.multipaz.test.doctype",
        )
    }
}
