package org.multipaz.util

import kotlinx.io.bytestring.ByteString
import kotlin.io.encoding.Base64
import kotlin.io.encoding.Base64.PaddingOption
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Extension to encode a [ByteString] to a URL-safe base64 encoding without padding
 * as defined in Section 5 of RFC 4648.
 *
 * @return the URL-safe base64-encoded string without padding.
 */
@OptIn(ExperimentalEncodingApi::class)
fun ByteString.toBase64Url(): String =
    withUnsafeByteArray { Base64.UrlSafe.encode(it).trimEnd('=') }

/**
 * Extension to decode a [ByteString] from a URL-safe base64 encoded string
 * as defined in Section 5 of RFC 4648.
 *
 * This works for both strings with or without padding.
 *
 * @return the decoded [ByteString].
 */
@OptIn(ExperimentalEncodingApi::class)
fun String.fromBase64Url(): ByteString {
    return Base64.UrlSafe.withPadding(PaddingOption.ABSENT_OPTIONAL).decode(this).wrapAsByteStringUnsafe()
}

/**
 * Extension to encode a [ByteString] to a base64 encoding (not URL-safe base64) without padding
 * as defined in Section 4 of RFC 4648.
 *
 * @return the base64-encoded string without padding.
 */
@OptIn(ExperimentalEncodingApi::class)
fun ByteString.toBase64(): String =
    withUnsafeByteArray { Base64.encode(it).trimEnd('=') }

/**
 * Extension to decode a [ByteString] from a base64 encoded (not URL-safe base64) string
 * as defined in Section 4 of RFC 4648.
 *
 * This works for both strings with or without padding.
 *
 * @return the decoded [ByteString].
 */
@OptIn(ExperimentalEncodingApi::class)
fun String.fromBase64(): ByteString {
    return Base64.withPadding(PaddingOption.ABSENT_OPTIONAL).decode(this).wrapAsByteStringUnsafe()
}

@OptIn(ExperimentalEncodingApi::class)
internal fun ByteArray.toBase64UrlBytes(): String = Base64.UrlSafe.encode(this).trimEnd('=')

@OptIn(ExperimentalEncodingApi::class)
internal fun String.fromBase64UrlBytes(): ByteArray {
    return Base64.UrlSafe.withPadding(PaddingOption.ABSENT_OPTIONAL).decode(this)
}
