package org.multipaz.util

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class JsonUtilTest {

    private fun nestedObjectJson(depth: Int, leaf: String = "1"): String {
        val sb = StringBuilder()
        repeat(depth) { sb.append("{\"a\":") }
        sb.append(leaf)
        repeat(depth) { sb.append('}') }
        return sb.toString()
    }

    private fun nestedArrayJson(depth: Int, leaf: String = "1"): String {
        val sb = StringBuilder()
        repeat(depth) { sb.append('[') }
        sb.append(leaf)
        repeat(depth) { sb.append(']') }
        return sb.toString()
    }

    private fun nestedMixedJson(depth: Int): String {
        val sb = StringBuilder()
        for (i in 0 until depth) {
            sb.append(if (i % 2 == 0) "{\"a\":" else "[")
        }
        sb.append("42")
        for (i in depth - 1 downTo 0) {
            sb.append(if (i % 2 == 0) "}" else "]")
        }
        return sb.toString()
    }

    @Test
    fun testValidNestingDepths() {
        // Depth 0: primitive
        checkJsonNestingDepth("42")
        assertEquals(JsonPrimitive(42), Json.parseToJsonElementBounded("42"))
        assertEquals(
            JsonPrimitive("hello"),
            Json.decodeFromStringBounded(JsonPrimitive.serializer(), "\"hello\""),
        )

        // Depth 1 and depth 10
        checkJsonNestingDepth(nestedObjectJson(1))
        checkJsonNestingDepth(nestedObjectJson(10))
        checkJsonNestingDepth(nestedArrayJson(1))
        checkJsonNestingDepth(nestedArrayJson(10))

        // Exact DEFAULT_MAX_JSON_DEPTH (100) for both objects and arrays
        val atLimitObj = nestedObjectJson(DEFAULT_MAX_JSON_DEPTH)
        val atLimitArr = nestedArrayJson(DEFAULT_MAX_JSON_DEPTH)
        checkJsonNestingDepth(atLimitObj)
        checkJsonNestingDepth(atLimitArr)
        assertTrue(Json.parseToJsonElementBounded(atLimitObj) is JsonObject)
        assertTrue(Json.decodeFromStringBounded(JsonArray.serializer(), atLimitArr).isNotEmpty())
    }

    @Test
    fun testBracesInsideStringsEscapesAndSurrogates() {
        val stringWithBraces = "\"[[[[[{{{{{]]]]]}}}}}\""
        checkJsonNestingDepth("{\"a\":$stringWithBraces}", maxDepth = 1)
        val parsed = Json.decodeFromStringBounded(
            JsonObject.serializer(),
            "{\"a\":$stringWithBraces}",
            maxDepth = 1,
        )
        assertEquals("[[[[[{{{{{]]]]]}}}}}", (parsed["a"] as JsonPrimitive).content)

        // Escaped quote (\" does not end string) and escaped backslash (\\ ends escape before ")
        val escapedQuotesAndBackslash = "{\"k\":\"val\\\"[[[[[{{{{{\\\\\",\"ok\":[1]}"
        checkJsonNestingDepth(escapedQuotesAndBackslash, maxDepth = 2)
        assertTrue(Json.parseToJsonElementBounded(escapedQuotesAndBackslash, maxDepth = 2) is JsonObject)

        // Ensure escaped backslash followed by closing quote does exit string mode, so subsequent
        // containers ARE counted.
        val afterEscapedBackslashJson = "{\"k\":\"\\\\\",\"nested\":[[1]]}"
        checkJsonNestingDepth(afterEscapedBackslashJson, maxDepth = 3)
        assertFailsWith<IllegalArgumentException> {
            checkJsonNestingDepth(afterEscapedBackslashJson, maxDepth = 2)
        }

        // UTF-16 surrogate pairs inside string literals (\uD83D\uDE00 and raw surrogate pair)
        val withSurrogates = "{\"emoji\":\"😀 \uD83D\uDE00 [[[[{{{{\",\"arr\":[1]}"
        checkJsonNestingDepth(withSurrogates, maxDepth = 2)
        assertTrue(Json.parseToJsonElementBounded(withSurrogates, maxDepth = 2) is JsonObject)
    }

    @Test
    fun testExcessiveNestingRejected() {
        for (depth in listOf(DEFAULT_MAX_JSON_DEPTH + 1, 4_000)) {
            val deepObj = nestedObjectJson(depth)
            assertFailsWith<IllegalArgumentException> {
                checkJsonNestingDepth(deepObj)
            }
            assertFailsWith<IllegalArgumentException> {
                Json.parseToJsonElementBounded(deepObj)
            }
            assertFailsWith<IllegalArgumentException> {
                Json.decodeFromStringBounded(JsonObject.serializer(), deepObj)
            }

            val deepArr = nestedArrayJson(depth)
            assertFailsWith<IllegalArgumentException> {
                checkJsonNestingDepth(deepArr)
            }
            assertFailsWith<IllegalArgumentException> {
                Json.parseToJsonElementBounded(deepArr)
            }
            assertFailsWith<IllegalArgumentException> {
                Json.decodeFromStringBounded(JsonArray.serializer(), deepArr)
            }
        }

        val deepMixed = nestedMixedJson(DEFAULT_MAX_JSON_DEPTH + 1)
        assertFailsWith<IllegalArgumentException> {
            checkJsonNestingDepth(deepMixed)
        }
        assertFailsWith<IllegalArgumentException> {
            Json.parseToJsonElementBounded(deepMixed)
        }
    }

    @Test
    fun testClosingBracketUnderflowGuardAndNegativeMaxDepth() {
        val underflowAttempt = "}".repeat(50) + "[".repeat(101) + "]".repeat(101)
        assertFailsWith<IllegalArgumentException> {
            checkJsonNestingDepth(underflowAttempt)
        }
        assertFailsWith<IllegalArgumentException> {
            Json.parseToJsonElementBounded(underflowAttempt)
        }
        assertFailsWith<IllegalArgumentException> {
            Json.decodeFromStringBounded(JsonArray.serializer(), underflowAttempt)
        }

        assertFailsWith<IllegalArgumentException> {
            checkJsonNestingDepth("{}", maxDepth = -1)
        }
        assertFailsWith<IllegalArgumentException> {
            Json.parseToJsonElementBounded("42", maxDepth = -1)
        }
        assertFailsWith<IllegalArgumentException> {
            Json.decodeFromStringBounded(JsonPrimitive.serializer(), "42", maxDepth = -1)
        }
    }
}
