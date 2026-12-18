// ByteReadChannel.readAvailable and cancel live in io.ktor.utils.io; needed for bounded streaming reads.
@file:Suppress("ForbiddenImport")

package org.multipaz.util

import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder

private const val READ_CHUNK_SIZE_BYTES = 8192

/**
 * Streams an HTTP response body into a [ByteString], aborting and cancelling the underlying
 * channel if `Content-Length` or the streamed byte count exceeds [maxBytes].
 *
 * Callers must execute HTTP requests using streaming APIs (`prepareGet`, `preparePost`,
 * `prepareForm` + `.execute { ... }`) and validate status / headers before calling this helper.
 *
 * @receiver the streaming [HttpResponse] inside an `.execute { ... }` block.
 * @param maxBytes maximum permitted response body size in bytes (must be non-negative).
 * @param label human-readable description of the response included in size-limit error messages.
 * @return the full response body bytes.
 * @throws IllegalArgumentException if [maxBytes] is negative.
 * @throws IllegalStateException if `Content-Length` or the streamed body exceeds [maxBytes].
 */
internal suspend fun HttpResponse.readBodyBounded(
    maxBytes: Int,
    label: String,
): ByteString {
    require(maxBytes >= 0) { "maxBytes must be non-negative, was $maxBytes" }
    val channel = bodyAsChannel()
    val maxBytesLong = maxBytes.toLong()
    headers.getAll(HttpHeaders.ContentLength)?.forEach { rawHeader ->
        for (part in rawHeader.split(',')) {
            val contentLength = part.trim().toLongOrNull()
            if (contentLength != null && contentLength > maxBytesLong) {
                val err = IllegalStateException("$label response exceeds maximum size ($maxBytes bytes)")
                channel.cancel(err)
                throw err
            }
        }
    }
    val out = ByteStringBuilder()
    val buf = ByteArray(READ_CHUNK_SIZE_BYTES)
    var total = 0L
    while (true) {
        val read = channel.readAvailable(buf, 0, buf.size)
        if (read < 0) {
            break
        }
        if (read == 0) {
            currentCoroutineContext().ensureActive()
            continue
        }
        if (total + read.toLong() > maxBytesLong) {
            val err = IllegalStateException("$label response exceeds maximum size ($maxBytes bytes)")
            channel.cancel(err)
            throw err
        }
        total += read.toLong()
        out.append(buf, 0, read)
    }
    return out.toByteString()
}

/**
 * Streams at most [maxBytes] of an HTTP response body into a [ByteString] and cancels the
 * underlying channel once the prefix limit is reached, suitable for bounded non-2xx diagnostic
 * error snippets.
 *
 * @receiver the streaming [HttpResponse] inside an `.execute { ... }` block.
 * @param maxBytes maximum number of leading bytes to read (must be non-negative).
 * @return up to [maxBytes] leading bytes from the response body.
 * @throws IllegalArgumentException if [maxBytes] is negative.
 */
internal suspend fun HttpResponse.readBodyPrefixBounded(
    maxBytes: Int,
): ByteString {
    require(maxBytes >= 0) { "maxBytes must be non-negative, was $maxBytes" }
    val channel = bodyAsChannel()
    if (maxBytes == 0) {
        channel.cancel()
        return ByteString()
    }
    val out = ByteStringBuilder()
    val buf = ByteArray(minOf(READ_CHUNK_SIZE_BYTES, maxBytes))
    var total = 0
    while (total < maxBytes) {
        val remaining = maxBytes - total
        val read = channel.readAvailable(buf, 0, minOf(buf.size, remaining))
        if (read < 0) {
            break
        }
        if (read == 0) {
            currentCoroutineContext().ensureActive()
            continue
        }
        out.append(buf, 0, read)
        total += read
    }
    if (total >= maxBytes) {
        channel.cancel()
    }
    return out.toByteString()
}
