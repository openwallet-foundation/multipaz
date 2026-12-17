package org.multipaz.nfc

import org.multipaz.util.getUInt8
import kotlinx.io.bytestring.ByteString

/**
 * TNEP Status Record.
 *
 * Reference: NFC Forum Tag NDEF Exchange Protocol (TNEP) section 4.3.
 *
 * @property status the TNEP status code byte.
 */
data class TnepStatusRecord(
    val status: Int
) {

    /**
     * Converts this record into an [NdefRecord].
     *
     * @return an [NdefRecord] encoding this TNEP Status record.
     * @throws IllegalStateException if [status] is 255 or greater.
     */
    fun toNdefRecord(): NdefRecord {
        check(status < 255) { "Status must fit in a bit" }
        return NdefRecord(
            tnf = NdefRecord.Tnf.WELL_KNOWN,
            type = Nfc.RTD_TNEP_STATUS,
            payload = ByteString(status.toByte())
        )
    }

    companion object {
        /**
         * Checks if [record] is a TNEP Status record and parses it if so.
         *
         * @param record the [NdefRecord] to check and parse.
         * @return a [TnepStatusRecord], or `null` if [record] is not a TNEP Status record.
         * @throws IllegalArgumentException if [record] has the TNEP Status type but its payload size
         *   is not 1 byte.
         */
        fun fromNdefRecord(record: NdefRecord): TnepStatusRecord? {
            if (record.tnf != NdefRecord.Tnf.WELL_KNOWN ||
                record.type != Nfc.RTD_TNEP_STATUS) {
                return null
            }
            require(record.payload.size == 1)
            return TnepStatusRecord(record.payload.getUInt8(0).toInt())
        }
    }
}