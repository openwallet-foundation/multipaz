package org.multipaz.revocation

import kotlinx.io.Buffer
import kotlinx.io.bytestring.ByteString
import kotlinx.io.readByteString
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.X509Cert
import org.multipaz.webtoken.WebTokenCheck
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.zlibDeflate
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Status list as defined in
 * [OAuth Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)
 * in the uncompressed form.
 *
 * Conceptually status list is just a compact array of status codes, where each status code can
 * take at most [bitsPerItem] bits for its representation. Status lists use compression when
 * serialized and thus are relatively compact when most of the status codes are zero.
 *
 * Use this (uncompressed) form of the list to query credential's status.
 *
 * @param bitsPerItem number of bits per status code, must be 1, 2, 4, or 8
 * @param statusList uncompressed status values packed as an array as defined by the spec above
 */
class StatusList(
    val bitsPerItem: Int,
    private val statusList: ByteString
) {
    private val itemsPerByte = 8 / bitsPerItem
    private val mask = (-1 shl bitsPerItem).inv()

    init {
        require(bitsPerItem == 1 || bitsPerItem == 2 || bitsPerItem == 4 || bitsPerItem == 8)
    }

    /**
     * Gets the status of the credential with the given index
     *
     * @param index index of the credential (from `idx` field)
     * @return status code of the credential, 0 typically means valid
     * @throws IndexOutOfBoundsException if [index] is negative or out of bounds
     */
    operator fun get(index: Int): Int {
        if (index < 0) {
            throw IndexOutOfBoundsException("Index out of range: $index")
        }
        val byteIndex = index / itemsPerByte
        if (byteIndex >= statusList.size) {
            throw IndexOutOfBoundsException(
                "Index $index out of bounds for status list of size ${statusList.size * itemsPerByte}"
            )
        }
        val shift = bitsPerItem * (index % itemsPerByte)
        return (statusList[byteIndex].toInt() shr shift) and mask
    }

    /**
     * Creates compressed form of the status list.
     *
     * @param timeToLive validity duration of the compressed status list.
     * @param aggregationUri optional URI of a revocation list aggregation endpoint (`aggregation_uri`).
     * @return the compressed [CompressedStatusList].
     * @throws IllegalArgumentException if [aggregationUri] is blank.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun compress(
        timeToLive: Duration = 20.minutes,
        aggregationUri: String? = null,
    ): CompressedStatusList {
        val creationTime = Clock.System.now()
        return CompressedStatusList(
            bitsPerItem = bitsPerItem,
            compressedStatusList = statusList.zlibDeflate(9),
            creationTime = creationTime,
            expirationTime = creationTime + timeToLive,
            aggregationUri = aggregationUri,
        )
    }

    /**
     * Builder class for [StatusList].
     *
     * This helps to create [StatusList] from a set of per-index status codes. Only non-zero
     * status values need to be supplied.
     *
     * @param bitsPerItem number of bits per status code, must be 1, 2, 4, or 8.
     * @param minSize minimum number of items in the built status list.
     */
    class Builder(
        val bitsPerItem: Int,
        val minSize: Int = 0
    ) {
        // TODO: if/once we have a Sink which can deflate as we write, we could switch to that
        private var buffer: Buffer = Buffer()
        private var lastIndex: Int = -1
        private var currentByte: Int = 0

        // Shift needed to transform bit index to byte index
        private val perByteShift: Int = when (bitsPerItem) {
            1 -> 3
            2 -> 2
            4 -> 1
            8 -> 0
            else -> throw IllegalArgumentException("bitsPerItem = $bitsPerItem")
        }

        // Mask to extract a bit in byte index from bit index
        private val bitIndexMask: Int = (-1 shl perByteShift).inv()
        private val maxStatus: Int = (-1 shl bitsPerItem).inv()

        init {
            require(bitsPerItem == 1 || bitsPerItem == 2 || bitsPerItem == 4 || bitsPerItem == 8)
            require(minSize >= 0) { "minSize must be non-negative: $minSize" }
        }

        /**
         * Adds a new status code.
         *
         * @param index index of the credential to which the status code belongs; indices must
         *     be given without duplication and in increasing order
         * @param status status code for the credential with the given index, calls for status
         *     codes equal to zero may be omitted
         * @throws IllegalArgumentException if [status] is out of range for [bitsPerItem] or [index] is not
         *     strictly increasing.
         */
        fun addStatus(index: Int, status: Int) {
            require(status in 0..maxStatus) { "Invalid status: $status" }
            if (index <= lastIndex) {
                throw IllegalArgumentException("non-increasing index: $index")
            }
            val bytesWritten = if (lastIndex < 0) { 0 } else { lastIndex shr perByteShift }
            val requiredByteIndex = index shr perByteShift
            repeat(requiredByteIndex - bytesWritten) {
                buffer.writeByte(currentByte.toByte())
                currentByte = 0
            }
            val shift = bitsPerItem * (index and bitIndexMask)
            currentByte = currentByte or (status shl shift)
            lastIndex = index
        }

        /**
         * Builds a new [StatusList] object for the data provided.
         *
         * @return the constructed [StatusList].
         */
        fun build(): StatusList {
            if (lastIndex < minSize - 1) {
                addStatus(minSize - 1, 0)
            }
            buffer.writeByte(currentByte.toByte())
            return StatusList(
                bitsPerItem = bitsPerItem,
                statusList = buffer.readByteString()
            )
        }
    }

    companion object {
        /**
         * Parses and validates JWT that holds the status list.
         *
         * @param jwt status list JWT representation
         * @param trustedRootCert root certificate to check CWT signature
         * @param checks additional checks for JWT validation
         * @return parsed [StatusList]
         * @throws IllegalArgumentException when [jwt] cannot be parsed as JWT status list
         * @throws InvalidRequestException when JWT validation fails
         */
        suspend fun fromJwt(
            jwt: String,
            trustedRootCert: X509Cert,
            checks: Map<WebTokenCheck, String> = mapOf()
        ): StatusList =
            CompressedStatusList.fromJwt(jwt, trustedRootCert, checks).decompress()

        /**
         * Parses JSON as status list.
         *
         * This method is mostly useful for testing, as JSON is typically wrapped in JWT.
         *
         * @param json JSON status list representation
         * @param expirationTime time when this status list expires
         * @return parsed [StatusList]
         * @throws IllegalArgumentException when [json] does not represent status list
         */
        suspend fun fromJson(json: JsonObject, expirationTime: Instant): StatusList =
            CompressedStatusList.fromJson(json, expirationTime).decompress()

        /**
         * Parses and validates CWT that holds the status list.
         *
         * @param cwt status list CWT representation
         * @param trustedRootCert root certificate to check CWT signature
         * @param checks additional checks for JWT validation
         * @param atTime time instant to check for expiration
         * @param maxValidity maximum CWT validity duration to accept
         * @return parsed [StatusList]
         * @throws IllegalArgumentException when [cwt] cannot be parsed as CWT status list
         * @throws InvalidRequestException when CWT validation fails
         */
        suspend fun fromCwt(
            cwt: ByteString,
            trustedRootCert: X509Cert,
            checks: Map<WebTokenCheck, String> = mapOf(),
            atTime: Instant = Clock.System.now(),
            maxValidity: Duration = 365.days
        ): StatusList =
            CompressedStatusList.fromCwt(cwt, trustedRootCert, checks, atTime, maxValidity).decompress()

        /**
         * Parses CBOR as status list.
         *
         * This method is mostly useful for testing, as CBOR is typically wrapped in JWT.
         *
         * @param dataItem CBOR status list representation
         * @param expirationTime time when this status list expires
         * @return parsed [CompressedStatusList]
         * @throws IllegalArgumentException when [dataItem] does not represent status list
         */
        suspend fun fromDataItem(dataItem: DataItem, expirationTime: Instant): StatusList =
            CompressedStatusList.fromStatusListClaim(dataItem, expirationTime).decompress()
    }
}
