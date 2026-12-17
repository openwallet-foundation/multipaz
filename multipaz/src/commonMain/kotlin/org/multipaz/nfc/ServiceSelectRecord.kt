package org.multipaz.nfc

import org.multipaz.util.appendUInt8
import org.multipaz.util.getUInt8
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.decodeToString

/**
 * Service Select Record.
 *
 * Reference: NFC Forum Tag NDEF Exchange Protocol (TNEP) specification.
 *
 * @property serviceName the name URI of the TNEP service to select.
 */
data class ServiceSelectRecord(
    val serviceName: String
) {

    /**
     * Converts this record into an [NdefRecord].
     *
     * @return an [NdefRecord] encoding this Service Select record.
     * @throws IllegalArgumentException if [serviceName] length is 256 or greater.
     */
    fun toNdefRecord(): NdefRecord {
        require(serviceName.length < 256) { "Service Name length must be shorter than 256" }
        val bsb = ByteStringBuilder()
        bsb.appendUInt8(serviceName.length)
        bsb.append(serviceName.encodeToByteArray())
        return NdefRecord(
            tnf = NdefRecord.Tnf.WELL_KNOWN,
            type = Nfc.RTD_SERVICE_SELECT,
            payload = bsb.toByteString()
        )
    }

    companion object {
        /**
         * Checks if [record] is a Service Select record and parses it if so.
         *
         * @param record the [NdefRecord] to check and parse.
         * @return a [ServiceSelectRecord], or `null` if [record] is not a Service Select record.
         * @throws IllegalArgumentException if [record] has the Service Select type but an invalid
         *   payload length.
         */
        fun fromNdefRecord(record: NdefRecord): ServiceSelectRecord? {
            if (record.tnf != NdefRecord.Tnf.WELL_KNOWN ||
                record.type != Nfc.RTD_SERVICE_SELECT) {
                return null
            }

            require(record.payload.size >= 1) { "Unexpected length of Service Select Record" }
            val serviceNameLen = record.payload.getUInt8(0).toInt()
            require(record.payload.size == serviceNameLen + 1) { "Unexpected length of body in Service Select Record" }
            return ServiceSelectRecord(record.payload.toByteArray().decodeToString(1))
        }
    }
}