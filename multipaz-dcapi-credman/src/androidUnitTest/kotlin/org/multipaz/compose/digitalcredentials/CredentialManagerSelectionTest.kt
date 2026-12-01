package org.multipaz.compose.digitalcredentials

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class CredentialManagerSelectionTest {

    private fun multiProtocolRequest() = Json.parseToJsonElement(
        """
            {
              "requests": [
                {
                  "protocol": "openid4vp-v1-signed",
                  "data": { "request": "header.payload-zero.sig" }
                },
                {
                  "protocol": "openid4vp-v1-signed",
                  "data": { "request": "header.payload-one.sig" }
                },
                {
                  "protocol": "org-iso-mdoc",
                  "data": { "deviceRequest": "abc" }
                }
              ]
            }
        """.trimIndent()
    ).jsonObject

    @Test
    fun parseSingleSelection_legacyFormatDefaultsToIndexZero() {
        val info = parseSingleSelection("0 openid4vp-v1-signed doc-0")
        assertEquals("openid4vp-v1-signed", info.protocol)
        assertEquals(0, info.requestIndex)
        assertEquals(listOf("doc-0"), info.documentIds)

        val selected = selectRequestFromJson(multiProtocolRequest(), info)
        assertEquals(
            "header.payload-zero.sig",
            selected["data"]!!.jsonObject["request"]!!.jsonPrimitive.content
        )
    }

    @Test
    fun parseSingleSelection_selectsDuplicateProtocolByRequestIndex() {
        val info = parseSingleSelection("0@1 openid4vp-v1-signed doc-1")
        assertEquals("openid4vp-v1-signed", info.protocol)
        assertEquals(1, info.requestIndex)
        assertEquals(listOf("doc-1"), info.documentIds)

        val selected = selectRequestFromJson(multiProtocolRequest(), info)
        assertEquals(
            "header.payload-one.sig",
            selected["data"]!!.jsonObject["request"]!!.jsonPrimitive.content
        )
    }

    @Test
    fun parseSetSelection_supportsRequestIndexAndMultiDoc() {
        val info = parseSetSelection(
            setId = "2@1 openid4vp-v1-signed",
            entryIds = listOf(
                "2@1 openid4vp-v1-signed doc-a",
                "2@1 openid4vp-v1-signed doc-b",
            )
        )
        assertEquals("openid4vp-v1-signed", info.protocol)
        assertEquals(1, info.requestIndex)
        assertEquals(listOf("doc-a", "doc-b"), info.documentIds)
    }

    @Test
    fun parseSelection_rejectsMismatchesAndInvalidIndices() {
        // Mismatched requestIndex between setId and credId
        assertFailsWith<IllegalArgumentException> {
            parseSetSelection(
                setId = "0@1 openid4vp-v1-signed",
                entryIds = listOf("0 openid4vp-v1-signed doc-a")
            )
        }
        // Mismatched protocol between setId and credId
        assertFailsWith<IllegalArgumentException> {
            parseSetSelection(
                setId = "0@1 openid4vp-v1-signed",
                entryIds = listOf("0@1 org-iso-mdoc doc-a")
            )
        }
        // Negative index or malformed prefix
        assertFailsWith<IllegalArgumentException> {
            parseSingleSelection("0@-1 openid4vp-v1-signed doc-a")
        }
        assertFailsWith<IllegalArgumentException> {
            parseSingleSelection("0@1@2 openid4vp-v1-signed doc-a")
        }
        // Out-of-bounds requestIndex
        assertFailsWith<IllegalArgumentException> {
            selectRequestFromJson(
                multiProtocolRequest(),
                SelectionInfo("openid4vp-v1-signed", requestIndex = 5, documentIds = listOf("doc-a"))
            )
        }
        // Protocol mismatch at requestIndex
        assertFailsWith<IllegalArgumentException> {
            selectRequestFromJson(
                multiProtocolRequest(),
                SelectionInfo("org-iso-mdoc", requestIndex = 0, documentIds = listOf("doc-a"))
            )
        }
    }
}
