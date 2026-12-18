package org.multipaz.rpc.transport

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import org.multipaz.util.readBodyBounded
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * [HttpTransport] implemented using ktor http client library.
 */
class KtorHttpTransport: HttpTransport {
    companion object {
        // TODO: make it possible to set the requestTimeout for each post call individually,
        //   so timeout for notification polling can be different from regular RPC calls.
        private val REQUEST_TIMEOUT: Duration = 5.minutes

        /**
         * Default maximum HTTP response size accepted by [KtorHttpTransport] (16 MiB).
         */
        const val DEFAULT_MAX_RESPONSE_BYTES: Int = 16 * 1024 * 1024
    }

    private val baseUrl: String
    private val httpClient: HttpClient
    private val maxResponseBytes: Int

    /**
     * Creates [KtorHttpTransport] using HTTP engine (creating its own [HttpClient] internally).
     *
     * @param engine HTTP engine to use.
     * @param baseUrl RPC server endpoint.
     * @param maxResponseBytes maximum permitted response body size in bytes. Defaults to
     *   [DEFAULT_MAX_RESPONSE_BYTES].
     * @throws IllegalArgumentException if [maxResponseBytes] is not positive.
     */
    constructor(
        engine: HttpClientEngineFactory<*>,
        baseUrl: String,
        maxResponseBytes: Int = DEFAULT_MAX_RESPONSE_BYTES,
    ) {
        require(maxResponseBytes > 0) {
            "maxResponseBytes must be positive, was $maxResponseBytes"
        }
        httpClient = HttpClient(engine) {
            install(HttpTimeout) {
                requestTimeoutMillis = REQUEST_TIMEOUT.inWholeMilliseconds
            }
        }
        this.baseUrl = baseUrl
        this.maxResponseBytes = maxResponseBytes
    }

    /**
     * Creates [KtorHttpTransport] using existing HTTP client.
     *
     * Note that [HttpClient] must have timeout plug-in installed.
     *
     * @param httpClient HTTP client to use.
     * @param baseUrl RPC server endpoint.
     * @param maxResponseBytes maximum permitted response body size in bytes. Defaults to
     *   [DEFAULT_MAX_RESPONSE_BYTES].
     * @throws IllegalArgumentException if [maxResponseBytes] is not positive.
     */
    constructor(
        httpClient: HttpClient,
        baseUrl: String,
        maxResponseBytes: Int = DEFAULT_MAX_RESPONSE_BYTES,
    ) {
        require(maxResponseBytes > 0) {
            "maxResponseBytes must be positive, was $maxResponseBytes"
        }
        this.httpClient = httpClient
        this.baseUrl = baseUrl
        this.maxResponseBytes = maxResponseBytes
    }

    override suspend fun post(
        url: String,
        data: ByteString
    ): ByteString {
        return try {
            httpClient.preparePost("$baseUrl/$url") {
                timeout {
                    requestTimeoutMillis = REQUEST_TIMEOUT.inWholeMilliseconds
                }
                setBody(data.toByteArray())
            }.execute { response ->
                HttpTransport.processStatus(url, response.status.value, response.status.description)
                response.readBodyBounded(maxResponseBytes, "RPC")
            }
        } catch (e: HttpRequestTimeoutException) {
            throw HttpTransport.TimeoutException("Timed out", e)
        } catch (e: CancellationException) {
            throw e
        } catch (e: HttpTransport.HttpClientException) {
            throw e
        } catch (e: UnsupportedOperationException) {
            throw e
        } catch (e: IllegalStateException) {
            throw e
        } catch (e: Exception) {
            throw HttpTransport.ConnectionException("Error", e)
        }
    }
}