package org.multipaz.util

import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement

/**
 * Default maximum JSON container (`{...}` / `[...]`) nesting depth permitted when parsing
 * untrusted JSON inputs.
 */
const val DEFAULT_MAX_JSON_DEPTH: Int = 100

/**
 * Validates that the container (`{...}` / `[...]`) nesting depth of [json] does not exceed
 * [maxDepth].
 *
 * This performs a single linear scan without allocating intermediate structures or recursing,
 * protecting JSON parsers (such as `kotlinx.serialization`'s `JsonTreeReader`) from stack
 * overflow on deeply nested inputs before parsing begins.
 *
 * @param json the raw JSON text to inspect.
 * @param maxDepth the maximum permitted nesting depth of JSON objects and arrays. Defaults to
 *   [DEFAULT_MAX_JSON_DEPTH].
 * @throws IllegalArgumentException if [maxDepth] is negative or if [json] nests deeper than
 *   [maxDepth] levels.
 */
@Throws(IllegalArgumentException::class)
fun checkJsonNestingDepth(
    json: String,
    maxDepth: Int = DEFAULT_MAX_JSON_DEPTH,
) {
    require(maxDepth >= 0) { "maxDepth must be non-negative, was $maxDepth" }
    var depth = 0
    var inString = false
    var escaped = false
    for (i in json.indices) {
        val c = json[i]
        if (inString) {
            if (escaped) {
                escaped = false
            } else if (c == '\\') {
                escaped = true
            } else if (c == '"') {
                inString = false
            }
        } else {
            when (c) {
                '"' -> inString = true
                '{', '[' -> {
                    depth++
                    if (depth > maxDepth) {
                        throw IllegalArgumentException(
                            "Maximum JSON nesting depth ($maxDepth) exceeded"
                        )
                    }
                }
                '}', ']' -> {
                    if (depth > 0) {
                        depth--
                    }
                }
            }
        }
    }
}

/**
 * Parses [string] into a [JsonElement] after checking that its container nesting depth does not
 * exceed [maxDepth].
 *
 * @receiver the [Json] instance used to parse [string].
 * @param string the JSON text to parse.
 * @param maxDepth the maximum permitted nesting depth of JSON objects and arrays. Defaults to
 *   [DEFAULT_MAX_JSON_DEPTH].
 * @return the parsed [JsonElement].
 * @throws IllegalArgumentException if [maxDepth] is negative, if [string] exceeds [maxDepth]
 *   nesting levels, or if [string] is not valid JSON.
 */
@Throws(IllegalArgumentException::class)
fun Json.parseToJsonElementBounded(
    string: String,
    maxDepth: Int = DEFAULT_MAX_JSON_DEPTH,
): JsonElement {
    checkJsonNestingDepth(string, maxDepth)
    return parseToJsonElement(string)
}

/**
 * Decodes [string] using [deserializer] after checking that its container nesting depth does not
 * exceed [maxDepth].
 *
 * @receiver the [Json] instance used to decode [string].
 * @param deserializer the [DeserializationStrategy] for type [T].
 * @param string the JSON text to decode.
 * @param maxDepth the maximum permitted nesting depth of JSON objects and arrays. Defaults to
 *   [DEFAULT_MAX_JSON_DEPTH].
 * @return the decoded value of type [T].
 * @throws IllegalArgumentException if [maxDepth] is negative, if [string] exceeds [maxDepth]
 *   nesting levels, or if [string] cannot be decoded into [T].
 */
@Throws(IllegalArgumentException::class)
fun <T> Json.decodeFromStringBounded(
    deserializer: DeserializationStrategy<T>,
    string: String,
    maxDepth: Int = DEFAULT_MAX_JSON_DEPTH,
): T {
    checkJsonNestingDepth(string, maxDepth)
    return decodeFromString(deserializer, string)
}
