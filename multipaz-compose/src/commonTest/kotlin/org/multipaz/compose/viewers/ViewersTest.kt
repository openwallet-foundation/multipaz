package org.multipaz.compose.viewers

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontStyle
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.util.DEFAULT_MAX_JSON_DEPTH
import org.multipaz.util.toBase64Url
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ViewersTest {

    @Test
    fun formatNumberWithCommasFormatsIntegers() {
        assertEquals("0", formatNumberWithCommas(0))
        assertEquals("1", formatNumberWithCommas(1))
        assertEquals("999", formatNumberWithCommas(999))
        assertEquals("1,000", formatNumberWithCommas(1000))
        assertEquals("12,345", formatNumberWithCommas(12345))
        assertEquals("1,234,567", formatNumberWithCommas(1234567))
        assertEquals("-12,345", formatNumberWithCommas(-12345))
    }

    @Test
    fun prettyPrintJsonFormatsElementAndStringAndHandlesErrorsSafely() {
        val element = buildJsonObject {
            put("a", 1)
            put("b", buildJsonArray {
                add(JsonPrimitive("hello"))
                add(JsonPrimitive(true))
            })
        }
        val expectedPretty = """
            {
              "a": 1,
              "b": [
                "hello",
                true
              ]
            }
        """.trimIndent()
        assertEquals(expectedPretty, prettyPrintJson(element))
        assertEquals(expectedPretty, prettyPrintJson("""{"a":1,"b":["hello",true]}"""))

        val invalidJson = "{not valid json"
        assertEquals(invalidJson, prettyPrintJson(invalidJson))

        val tooDeep = "[".repeat(DEFAULT_MAX_JSON_DEPTH + 10) + "1" + "]".repeat(DEFAULT_MAX_JSON_DEPTH + 10)
        assertEquals(tooDeep, prettyPrintJson(tooDeep))
    }

    @Test
    fun formatJsonAnnotatedStringHighlightsKeysStringsNumbersBoolsCommentsLightAndDark() {
        val input = """
            {
              // line comment
              /* block */
              "key": "val\"ue",
              "num": -1.5e+2,
              "flag": true,
              "empty": null
            }
        """.trimIndent()

        val light = formatJsonAnnotatedString(input, isDarkTheme = false)
        val dark = formatJsonAnnotatedString(input, isDarkTheme = true)

        assertEquals(input, light.text)
        assertEquals(input, dark.text)

        val keyIdx = input.indexOf("\"key\"")
        val strIdx = input.indexOf("\"val\\\"ue\"")
        val commentIdx = input.indexOf("// line comment")
        val blockIdx = input.indexOf("/* block */")

        val lightKeySpan = light.spanStyles.first { keyIdx in it.start until it.end }
        val lightStrSpan = light.spanStyles.first { strIdx in it.start until it.end }
        val darkKeySpan = dark.spanStyles.first { keyIdx in it.start until it.end }
        assertNotEquals(lightKeySpan.item.color, lightStrSpan.item.color)
        assertNotEquals(lightKeySpan.item.color, darkKeySpan.item.color)

        val commentSpan = light.spanStyles.first { commentIdx in it.start until it.end }
        val blockSpan = light.spanStyles.first { blockIdx in it.start until it.end }
        assertEquals(FontStyle.Italic, commentSpan.item.fontStyle)
        assertEquals(FontStyle.Italic, blockSpan.item.fontStyle)

        // Unterminated input completes cleanly without hanging
        val malformed = """{"unterminated": "abc"""
        assertEquals(malformed, formatJsonAnnotatedString(malformed, isDarkTheme = false).text)
    }

    @Test
    fun formatCborAnnotatedStringHighlightsCdnTokensAndHandlesMalformedInput() {
        val tripleQuote = "\"\"\""
        val cdn = """
            18([
              / protected / h'A10126', # alg comment
              {
                "name": "Alice",
                'bytes': b64'AQID',
                "tag": 24(<<{"inner": -42, "ratio": 1.25e-2, "ok": true}>>),
                "pem": '''-----BEGIN CERT-----''',
                "doc": ${tripleQuote}multi\"line${tripleQuote}
              },
              /* trailing */
              null
            ])
        """.trimIndent()

        val light = formatCborAnnotatedString(cdn, isDarkTheme = false)
        val dark = formatCborAnnotatedString(cdn, isDarkTheme = true)
        assertEquals(cdn, light.text)
        assertEquals(cdn, dark.text)

        val tagIdx = cdn.indexOf("24(")
        val embeddedIdx = cdn.indexOf("<<")
        val b64Idx = cdn.indexOf("b64'AQID'")
        val hashCommentIdx = cdn.indexOf("# alg comment")

        val tagSpan = light.spanStyles.first { tagIdx in it.start until it.end }
        val embeddedSpan = light.spanStyles.first { embeddedIdx in it.start until it.end }
        val b64Span = dark.spanStyles.first { b64Idx in it.start until it.end }
        val commentSpan = light.spanStyles.first { hashCommentIdx in it.start until it.end }

        assertEquals(Color(0xFF7E22CE), tagSpan.item.color)
        assertEquals(Color(0xFF0369A1), embeddedSpan.item.color)
        assertEquals(Color(0xFFFBBF24), b64Span.item.color)
        assertEquals(FontStyle.Italic, commentSpan.item.fontStyle)

        val unterminated = """{"broken": h'abcd"""
        assertEquals(unterminated, formatCborAnnotatedString(unterminated, isDarkTheme = false).text)
    }

    @Test
    fun parseJwtTokenHandlesStandardTwoAndThreePartJwts() {
        val headerB64 = """{"alg":"ES256","typ":"JWT"}""".encodeToByteString().toBase64Url()
        val payloadB64 = """{"sub":"123"}""".encodeToByteString().toBase64Url()

        val signed = parseJwtToken("$headerB64.$payloadB64.sig123")
        val stdSigned = assertIs<ParsedJwtToken.StandardJwt>(signed)
        assertTrue(stdSigned.jwt.headerPrettyJson.contains("\"alg\": \"ES256\""))
        assertTrue(stdSigned.jwt.payloadPrettyJson.contains("\"sub\": \"123\""))
        assertEquals("sig123", stdSigned.jwt.signature)

        val unsigned = parseJwtToken("$headerB64.$payloadB64")
        val stdUnsigned = assertIs<ParsedJwtToken.StandardJwt>(unsigned)
        assertNull(stdUnsigned.jwt.signature)
    }

    @Test
    fun parseJwtTokenHandlesGeneralAndFlattenedJwsJsonSerialization() {
        val payloadB64 = """{"nonce":"n1","response_mode":"dc_api"}""".encodeToByteString().toBase64Url()
        val prot1B64 = """{"typ":"oauth-authz-req+jwt","alg":"ES256","client_id":"x509_san_dns:a.example"}"""
            .encodeToByteString().toBase64Url()
        val prot2B64 = """{"typ":"oauth-authz-req+jwt","alg":"ES256","client_id":"x509_san_dns:b.example"}"""
            .encodeToByteString().toBase64Url()

        val generalJson = buildJsonObject {
            put("payload", payloadB64)
            put("signatures", JsonArray(listOf(
                buildJsonObject {
                    put("protected", prot1B64)
                    put("header", buildJsonObject { put("kid", "k1") })
                    put("signature", "sigOne")
                },
                buildJsonObject {
                    put("protected", prot2B64)
                    put("signature", "sigTwo")
                },
            )))
        }
        val parsedGeneral = assertIs<ParsedJwtToken.JwsJson>(parseJwtToken(generalJson.toString()))
        assertTrue(parsedGeneral.payloadPrettyJson.contains("\"nonce\": \"n1\""))
        assertEquals(2, parsedGeneral.signatures.size)
        assertEquals("x509_san_dns:a.example", parsedGeneral.signatures[0].clientId)
        assertTrue(parsedGeneral.signatures[0].protectedHeaderPrettyJson!!.contains("a.example"))
        assertTrue(parsedGeneral.signatures[0].unprotectedHeaderPrettyJson!!.contains("\"kid\": \"k1\""))
        assertEquals("sigOne", parsedGeneral.signatures[0].signature)
        assertEquals("x509_san_dns:b.example", parsedGeneral.signatures[1].clientId)
        assertNull(parsedGeneral.signatures[1].unprotectedHeaderPrettyJson)
        assertEquals("sigTwo", parsedGeneral.signatures[1].signature)

        val flattenedJson = buildJsonObject {
            put("payload", payloadB64)
            put("protected", prot1B64)
            put("signature", "flatSig")
        }
        val parsedFlat = assertIs<ParsedJwtToken.JwsJson>(parseJwtToken(flattenedJson.toString()))
        assertEquals(1, parsedFlat.signatures.size)
        assertEquals("x509_san_dns:a.example", parsedFlat.signatures[0].clientId)
        assertEquals("flatSig", parsedFlat.signatures[0].signature)
    }

    @Test
    fun parseJwtTokenHandlesSdJwtAndKb() {
        val headerB64 = """{"alg":"ES256","typ":"dc+sd-jwt"}""".encodeToByteString().toBase64Url()
        val payloadB64 = """{"vct":"urn:example"}""".encodeToByteString().toBase64Url()
        val discB64 = """["salt1","given_name","Erika"]""".encodeToByteString().toBase64Url()
        val kbHeaderB64 = """{"alg":"ES256","typ":"kb+jwt"}""".encodeToByteString().toBase64Url()
        val kbPayloadB64 = """{"nonce":"abc"}""".encodeToByteString().toBase64Url()

        val sdJwtOnly = "$headerB64.$payloadB64.issuerSig~$discB64~"
        val parsedOnly = assertIs<ParsedJwtToken.SdJwtToken>(parseJwtToken(sdJwtOnly))
        assertEquals(1, parsedOnly.disclosures.size)
        assertEquals("given_name", parsedOnly.disclosures[0].claimName)
        assertNull(parsedOnly.keyBindingJwt)

        val sdJwtKb = "$headerB64.$payloadB64.issuerSig~$discB64~$kbHeaderB64.$kbPayloadB64.kbSig"
        val parsedKb = assertIs<ParsedJwtToken.SdJwtToken>(parseJwtToken(sdJwtKb))
        assertEquals(1, parsedKb.disclosures.size)
        assertEquals("kbSig", parsedKb.keyBindingJwt?.signature)
    }

    @Test
    fun parseJwtTokenRejectsMalformedAndDeeplyNestedInputsSafely() {
        assertIs<ParsedJwtToken.ParseError>(parseJwtToken("not-a-jwt"))
        assertIs<ParsedJwtToken.ParseError>(parseJwtToken("""{"payload":"e30"}"""))

        val deeplyNested = "{".repeat(DEFAULT_MAX_JSON_DEPTH + 10) + "}" .repeat(DEFAULT_MAX_JSON_DEPTH + 10)
        assertIs<ParsedJwtToken.ParseError>(parseJwtToken(deeplyNested))
    }

    @Test
    fun viewersHandleLargePunctuationRunsInLinearTimeWithoutHanging() {
        val deepBrackets = "[".repeat(50_000) + "]".repeat(50_000)
        val mixedPunctuation = "{[(".repeat(30_000) + ")]}".repeat(30_000)

        assertEquals(deepBrackets, prettyPrintJson(deepBrackets))
        assertEquals(deepBrackets, formatJsonAnnotatedString(deepBrackets, isDarkTheme = false).text)
        assertEquals(mixedPunctuation, formatJsonAnnotatedString(mixedPunctuation, isDarkTheme = true).text)
        assertEquals(deepBrackets, formatCborAnnotatedString(deepBrackets, isDarkTheme = false).text)
        assertEquals(mixedPunctuation, formatCborAnnotatedString(mixedPunctuation, isDarkTheme = true).text)
    }
}
