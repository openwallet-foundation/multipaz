package org.multipaz.graphhash

import kotlinx.io.bytestring.ByteString

/**
 * Structural cardinality/optionality kind of a directed graph [Edge].
 *
 * @property mark single-byte tag written into the node hash to distinguish edge kinds.
 */
// ErrorProne doesn't understand that all values here are immutable. Suppress its warning.
@Suppress("ImmutableEnum")
enum class EdgeKind(
    val mark: ByteString
) {
    /** Non-nullable, mandatory edge without a default value. */
    REQUIRED(ByteString((0xF0).toByte())),
    /** Nullable/optional edge without a default value. */
    OPTIONAL(ByteString((0xF1).toByte())),
    /** Alternative branch edge (for example, a sealed subclass). */
    ALTERNATIVE(ByteString((0xF2).toByte())),
    /** Edge whose property provides a default value. */
    DEFAULT(ByteString((0xF3).toByte())),
}