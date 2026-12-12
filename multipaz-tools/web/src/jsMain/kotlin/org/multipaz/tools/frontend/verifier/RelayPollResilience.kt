@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.await
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.suspendCancellableCoroutine
import org.w3c.dom.events.Event
import org.w3c.fetch.Headers
import org.w3c.fetch.RequestInit
import kotlin.coroutines.resume
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/** Maximum consecutive transient poll failures before aborting a relay session. */
internal const val MAX_CONSECUTIVE_POLL_NETWORK_ERRORS = 12

/**
 * Response payload returned by [fetchRelayPollWithRetry] for a non-retryable HTTP status.
 *
 * @property statusCode HTTP status code returned by the relay poll endpoint.
 * @property ok `true` when the HTTP status is in the 2xx range.
 * @property body Response text body (empty for HTTP 204).
 */
internal data class RelayPollHttpResult(
    val statusCode: Int,
    val ok: Boolean,
    val body: String,
)

/**
 * Returns `true` if [statusCode] represents a transient HTTP condition suitable for polling retry.
 *
 * Authentication, validation, not-found, gone (410), and 500 errors return `false` so closed or
 * unauthorized relay sessions terminate immediately.
 */
internal fun isRetryablePollHttpStatus(statusCode: Int): Boolean =
    statusCode == 408 || statusCode == 429 || statusCode == 502 || statusCode == 503 || statusCode == 504

/**
 * Returns `true` when [t] is likely a transient `fetch` / network interruption (such as a mobile
 * browser suspending a backgrounded tab during app-switching) rather than a cancellation, fatal
 * runtime [Error], or local protocol validation error.
 */
internal fun isRetryablePollException(t: Throwable): Boolean {
    if (t is CancellationException || t is Error) return false
    if (t is IllegalStateException || t is IllegalArgumentException) return false
    return true
}

/**
 * Computes bounded exponential backoff (`500ms`, `1000ms`, `2000ms`, capped at `3000ms`) for
 * 1-based transient relay poll retry [attempt].
 */
internal fun pollRetryBackoff(attempt: Int): Duration {
    val shift = (attempt - 1).coerceIn(0, 3)
    val delayMs = (500L shl shift).coerceAtMost(3000L)
    return delayMs.milliseconds
}

/**
 * Suspends for up to [delayDuration], returning early if the page transitions back to `"visible"`
 * via `document`'s `visibilitychange` event so mobile users switching back from a wallet app do
 * not wait out the full backoff interval.
 */
internal suspend fun waitForRetryOrVisibility(delayDuration: Duration) {
    val delayMs = delayDuration.inWholeMilliseconds.toInt().coerceAtLeast(1)
    suspendCancellableCoroutine { cont ->
        var completed = false
        var timerId: Int? = null
        var visibilityListener: ((Event) -> Unit)? = null

        fun cleanup() {
            timerId?.let { window.clearTimeout(it) }
            timerId = null
            visibilityListener?.let { document.removeEventListener("visibilitychange", it) }
            visibilityListener = null
        }

        fun completeOnce() {
            if (completed) return
            completed = true
            cleanup()
            if (cont.isActive) {
                cont.resume(Unit)
            }
        }

        val listener: (Event) -> Unit = {
            val state = document.asDynamic().visibilityState as? String
            if (state == "visible") {
                completeOnce()
            }
        }
        visibilityListener = listener
        document.addEventListener("visibilitychange", listener)
        timerId = window.setTimeout({ completeOnce() }, delayMs)

        cont.invokeOnCancellation {
            completed = true
            cleanup()
        }
    }
}

/**
 * Executes an idempotent `GET` relay poll request against [url], retrying transient network or
 * gateway interruptions (such as mobile browser tab suspension) up to
 * [MAX_CONSECUTIVE_POLL_NETWORK_ERRORS] times or until [expiresAtEpochMs] elapses.
 *
 * Returns `null` if [isCancelled] becomes `true`, or [RelayPollHttpResult] for any non-retryable
 * HTTP response.
 */
internal suspend fun fetchRelayPollWithRetry(
    url: String,
    headers: Headers,
    expiresAtEpochMs: Long?,
    isCancelled: () -> Boolean,
    retryDelay: suspend (Duration) -> Unit = ::waitForRetryOrVisibility,
    onRetryNotice: () -> Unit = {},
    clock: Clock = Clock.System,
): RelayPollHttpResult? {
    var consecutiveErrors = 0
    var loggedRetryNotice = false
    while (currentCoroutineContext().isActive && !isCancelled()) {
        var retryCause: Throwable? = null
        try {
            val init = js("({})").unsafeCast<RequestInit>()
            init.method = "GET"
            init.headers = headers
            val resp = window.fetch(url, init).await()
            if (isCancelled()) return null
            val statusCode = resp.status.toInt()
            if (!resp.ok && isRetryablePollHttpStatus(statusCode)) {
                retryCause = IllegalStateException("Relay poll transient HTTP $statusCode")
            } else {
                val body = if (statusCode == 204) "" else resp.text().await()
                return RelayPollHttpResult(
                    statusCode = statusCode,
                    ok = resp.ok,
                    body = body,
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Error) {
            throw e
        } catch (e: Throwable) {
            if (!isRetryablePollException(e)) {
                throw e
            }
            retryCause = e
        }

        if (isCancelled()) return null
        consecutiveErrors++
        val expired = expiresAtEpochMs != null &&
            expiresAtEpochMs > 0L &&
            clock.now().toEpochMilliseconds() >= expiresAtEpochMs
        if (expired || consecutiveErrors >= MAX_CONSECUTIVE_POLL_NETWORK_ERRORS) {
            throw (retryCause ?: IllegalStateException("Relay poll connection lost"))
        }
        if (!loggedRetryNotice) {
            loggedRetryNotice = true
            onRetryNotice()
        }
        retryDelay(pollRetryBackoff(consecutiveErrors))
    }
    return null
}
