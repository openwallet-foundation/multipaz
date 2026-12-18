package org.multipaz.util

import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpResponseData
import io.ktor.http.Headers
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Source
import kotlin.concurrent.Volatile
import kotlin.test.assertTrue

// Matches Ktor's internal CHANNEL_MAX_SIZE (1 MiB) in io.ktor.utils.io.ByteChannelKt.
// Ktor's DefaultTransform pipes a ByteReadChannel response body into one internal ByteChannel
// whose flushBuffer and readBuffer can each hold up to 1 MiB + chunkSize - 1 bytes before
// flush() suspends, plus at most one chunk in flight in awaitContent() and one read slice.
// Using 3 MiB + 3 * chunkSize leaves a full 1 MiB margin above the worst-case single-channel
// buffer depth while staying strictly below totalBytes.
private const val KTOR_BYTE_CHANNEL_MAX_SIZE_BYTES = 1024 * 1024L
private const val STREAM_BUFFER_HEADROOM_BYTES = 3L * KTOR_BYTE_CHANNEL_MAX_SIZE_BYTES

/**
 * Demand-driven [ByteReadChannel] for tests that emits up to [totalBytes] of [fillByte] in slices
 * of at most [chunkSize] bytes inside [awaitContent], eliminating the extra producer `ByteChannel`
 * and background coroutine scheduling race.
 *
 * Follows Ktor's single-reader contract: [isClosedForRead], [readBuffer], and [awaitContent] are
 * accessed only by the channel consumer, while [cancel], [closedCause], [isCancelled], and
 * [bytesServed] are safe to read or invoke across threads.
 */
internal class StreamingByteReadChannel(
    val totalBytes: Long,
    val chunkSize: Int = 64 * 1024,
    fillByte: Byte = 0x41,
) : ByteReadChannel {
    init {
        require(totalBytes >= 0L) { "totalBytes must be non-negative, was $totalBytes" }
        require(chunkSize > 0) { "chunkSize must be positive, was $chunkSize" }
    }

    private val buffer = Buffer()
    private val chunk = ByteArray(chunkSize) { fillByte }

    @Volatile
    private var closedCauseBacking: Throwable? = null

    @Volatile
    private var cancelledBacking: Boolean = false

    @Volatile
    private var bytesServedBacking: Long = 0L

    override val closedCause: Throwable?
        get() = closedCauseBacking

    override val isClosedForRead: Boolean
        get() = closedCauseBacking != null || (bytesServedBacking >= totalBytes && buffer.exhausted())

    val isCancelled: Boolean
        get() = cancelledBacking

    val bytesServed: Long
        get() = bytesServedBacking

    @InternalAPI
    override val readBuffer: Source
        get() {
            closedCauseBacking?.let { throw it }
            return buffer
        }

    override suspend fun awaitContent(min: Int): Boolean {
        closedCauseBacking?.let { throw it }
        while (buffer.size < min && bytesServedBacking < totalBytes) {
            closedCauseBacking?.let { throw it }
            val n = minOf(chunk.size.toLong(), totalBytes - bytesServedBacking).toInt()
            buffer.write(chunk, 0, n)
            bytesServedBacking += n
        }
        return buffer.size >= min
    }

    override fun cancel(cause: Throwable?) {
        if (closedCauseBacking == null) {
            closedCauseBacking = cause ?: IOException("Channel was cancelled")
        }
        cancelledBacking = true
    }

    fun assertAbortedEarly(
        limitBytes: Long,
        label: String = "Response",
        requireBytesServed: Boolean = false,
    ) {
        require(limitBytes >= 0L) { "limitBytes must be non-negative, was $limitBytes" }
        val maxExpected = limitBytes + STREAM_BUFFER_HEADROOM_BYTES + 3L * chunkSize
        require(totalBytes > maxExpected) {
            "$label test must configure totalBytes ($totalBytes) > maxExpected ($maxExpected)"
        }
        val served = bytesServed
        assertTrue(
            isCancelled,
            "$label stream was not cancelled early (served $served of $totalBytes bytes)",
        )
        if (requireBytesServed) {
            assertTrue(
                served >= 1L,
                "$label expected at least 1 byte served before abort, got $served",
            )
        }
        assertTrue(
            served <= maxExpected,
            "$label served $served bytes (expected <= $maxExpected for limit $limitBytes, total $totalBytes)",
        )
    }
}

internal fun MockRequestHandleScope.respondStreamingBytes(
    totalBytes: Long,
    chunkSize: Int = 64 * 1024,
    fillByte: Byte = 0x41,
    status: HttpStatusCode = HttpStatusCode.OK,
    headers: Headers = headersOf(),
    onStreamCreated: (StreamingByteReadChannel) -> Unit = {},
): HttpResponseData {
    val stream = StreamingByteReadChannel(
        totalBytes = totalBytes,
        chunkSize = chunkSize,
        fillByte = fillByte,
    )
    onStreamCreated(stream)
    return respond(
        content = stream,
        status = status,
        headers = headers,
    )
}
