package org.multipaz.rpc.transport

import kotlinx.io.bytestring.ByteString

/**
 * Simple HTTP client interface used by flow-based RPC. Note that urls passed to this interface
 * are relative and should be resolved relative to some base URL.
 *
 * Note: HTTP codes that indicate errors are represented by exceptions.
 */
interface HttpTransport {
    /**
     * Sends an HTTP POST request to the relative [url] with [data] as the request body.
     *
     * Throws subclasses of [HttpClientException] on connection or HTTP errors (or
     * [UnsupportedOperationException] / [IllegalStateException] for HTTP 404 / 405 via [processStatus]).
     *
     * @param url relative request path resolved against the transport's base URL.
     * @param data raw request body bytes.
     * @return raw response body bytes returned by the server.
     */
    suspend fun post(url: String, data: ByteString): ByteString

    /**
     * Base class for all exceptions thrown by [HttpTransport]
     */
    open class HttpClientException: Exception {
        constructor(message: String) : super(message)
        constructor(message: String, cause: Throwable) : super(message, cause)
    }

    /**
     * Base class for exceptions related to connection problems in [HttpTransport].
     */
    open class ConnectionException: HttpClientException {
        constructor(message: String) : super(message)
        constructor(message: String, cause: Throwable) : super(message, cause)
    }

    /**
     * Should be thrown by [HttpTransport] methods when the method fails because the connection
     * to the remote server was refused.
     */
    class ConnectionRefusedException: ConnectionException {
        constructor(message: String) : super(message)
        constructor(message: String, cause: Throwable) : super(message, cause)
    }

    /**
     * Should be thrown by [HttpTransport] methods when a connection was established to the remote
     * server but the connection was terminated before the server responded.
     */
    class TimeoutException: ConnectionException {
        constructor(message: String) : super(message)
        constructor(message: String, cause: Throwable) : super(message, cause)
    }

    /**
     * Should be thrown by [HttpTransport] if the remote server encountered an error during
     * the processing of the request.
     */
    class RemoteException: HttpClientException {
        constructor(message: String) : super(message)
        constructor(message: String, cause: Throwable) : super(message, cause)
    }

    companion object {
        /**
         * Validates an HTTP response [status] code and throws an exception when [status] is not `200`.
         *
         * @param url request URL included in exception messages.
         * @param status HTTP status code returned by the server.
         * @param statusText HTTP status description text returned by the server.
         * @throws UnsupportedOperationException if [status] is `404`.
         * @throws IllegalStateException if [status] is `405`.
         * @throws RemoteException for any other non-`200` HTTP status code.
         */
        fun processStatus(url: String, status: Int, statusText: String) {
            when (status) {
                200 -> {}  // noop
                404 -> throw UnsupportedOperationException("$url [$statusText]")
                405 -> throw IllegalStateException("$url [$statusText]")
                else -> throw RemoteException("$url [$status $statusText]")
            }
        }
    }
}