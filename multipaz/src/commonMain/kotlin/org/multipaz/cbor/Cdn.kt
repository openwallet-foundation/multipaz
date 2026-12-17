package org.multipaz.cbor

import kotlinx.io.bytestring.ByteString

/**
 * Main entry point for Concise Diagnostic Notation (CDN) parsing and generation.
 *
 * CDN is specified by IETF `draft-ietf-cbor-edn-literals` and updates RFC 8949 / RFC 8610 Appendix G.
 */
object Cdn {
    /**
     * Parses a CDN text string into a single [DataItem].
     *
     * @param cdnText The Concise Diagnostic Notation text to parse.
     * @param options Options for parsing CDN.
     * @return The parsed [DataItem].
     * @throws CdnException If a syntax or token error occurs during parsing.
     */
    fun parse(
        cdnText: String,
        options: CdnParserOptions = CdnParserOptions.Default
    ): DataItem {
        val parser = CdnParser(cdnText, options)
        return parser.parseSingle()
    }

    /**
     * Parses a CDN text string containing zero or more data items (a CBOR sequence) into a [List] of [DataItem]s.
     *
     * @param cdnText The Concise Diagnostic Notation sequence text to parse.
     * @param options Options for parsing CDN.
     * @return A list of parsed [DataItem]s.
     * @throws CdnException If a syntax or token error occurs during parsing.
     */
    fun parseSequence(
        cdnText: String,
        options: CdnParserOptions = CdnParserOptions.Default
    ): List<DataItem> {
        val parser = CdnParser(cdnText, options)
        return parser.parseSequence()
    }

    /**
     * Serializes a [DataItem] into its Concise Diagnostic Notation text representation.
     *
     * Cumulative recursion across nested containers, [RawCbor], and embedded CBOR payloads is
     * bounded to [Cbor.MAX_DECODE_DEPTH], rendering `"..."` if the limit is exceeded.
     *
     * @param item The [DataItem] to encode.
     * @param options Options controlling formatting (e.g. pretty printing, byte string format).
     * @return The formatted CDN string.
     */
    fun encode(
        item: DataItem,
        options: CdnGeneratorOptions = CdnGeneratorOptions.Default
    ): String {
        val generator = CdnGenerator(options)
        return generator.generate(item)
    }

    /**
     * Decodes encoded CBOR bytes and serializes them into Concise Diagnostic Notation text.
     *
     * Cumulative recursion across nested containers, [RawCbor], and embedded CBOR payloads is
     * bounded to [Cbor.MAX_DECODE_DEPTH], rendering `"..."` if the limit is exceeded during CDN
     * generation.
     *
     * @param encodedCbor The raw CBOR bytes.
     * @param options Options controlling formatting.
     * @return The formatted CDN string.
     * @throws IllegalArgumentException if [encodedCbor] is not valid CBOR or exceeds
     *   [Cbor.MAX_DECODE_DEPTH] during top-level decoding.
     */
    @Throws(IllegalArgumentException::class)
    fun encode(
        encodedCbor: ByteString,
        options: CdnGeneratorOptions = CdnGeneratorOptions.Default
    ): String {
        val decoded = Cbor.decode(encodedCbor)
        return encode(decoded, options)
    }

    /**
     * Registers a custom [CdnExtension] with the default extension registry.
     *
     * @param extension The [CdnExtension] to register.
     */
    fun registerExtension(extension: CdnExtension) {
        CdnExtensionRegistry.Default.register(extension)
    }

    /**
     * Parses a CDN text string into a single [DataItem] using a custom extension registry.
     *
     * @param cdnText The Concise Diagnostic Notation text to parse.
     * @param extensionRegistry The [CdnExtensionRegistry] used to resolve extension literals.
     * @return The parsed [DataItem].
     * @throws CdnException If a syntax or token error occurs during parsing.
     */
    fun parse(
        cdnText: String,
        extensionRegistry: CdnExtensionRegistry
    ): DataItem = parse(cdnText, CdnParserOptions(extensionRegistry = extensionRegistry))

    /**
     * Parses a CDN text string containing zero or more data items into a [List] of [DataItem]s
     * using a custom extension registry.
     *
     * @param cdnText The Concise Diagnostic Notation sequence text to parse.
     * @param extensionRegistry The [CdnExtensionRegistry] used to resolve extension literals.
     * @return A list of parsed [DataItem]s.
     * @throws CdnException If a syntax or token error occurs during parsing.
     */
    fun parseSequence(
        cdnText: String,
        extensionRegistry: CdnExtensionRegistry
    ): List<DataItem> = parseSequence(cdnText, CdnParserOptions(extensionRegistry = extensionRegistry))

    /**
     * Serializes a [DataItem] into its CDN text representation using a custom extension registry.
     *
     * @param item The [DataItem] to encode.
     * @param extensionRegistry The [CdnExtensionRegistry] used to format extension literals.
     * @return The formatted CDN string.
     */
    fun encode(
        item: DataItem,
        extensionRegistry: CdnExtensionRegistry
    ): String = encode(item, CdnGeneratorOptions(extensionRegistry = extensionRegistry))

    /**
     * Decodes CBOR bytes and serializes them into CDN text representation using a custom extension
     * registry.
     *
     * @param encodedCbor The raw CBOR bytes.
     * @param extensionRegistry The [CdnExtensionRegistry] used to format extension literals.
     * @return The formatted CDN string.
     * @throws IllegalArgumentException if [encodedCbor] is not valid CBOR or exceeds
     *   [Cbor.MAX_DECODE_DEPTH] during top-level decoding.
     */
    fun encode(
        encodedCbor: ByteString,
        extensionRegistry: CdnExtensionRegistry
    ): String = encode(encodedCbor, CdnGeneratorOptions(extensionRegistry = extensionRegistry))
}

/**
 * Extension function to convert a [DataItem] to a CDN string representation.
 *
 * @param options Options controlling formatting.
 * @return The formatted CDN string.
 */
fun DataItem.toCdn(options: CdnGeneratorOptions = CdnGeneratorOptions.Default): String =
    Cdn.encode(this, options)

/**
 * Extension function to parse a CDN string representation into a [DataItem].
 *
 * @param options Options for parsing CDN.
 * @return The parsed [DataItem].
 * @throws CdnException If a syntax or token error occurs during parsing.
 */
fun String.toDataItemFromCdn(options: CdnParserOptions = CdnParserOptions.Default): DataItem =
    Cdn.parse(this, options)
