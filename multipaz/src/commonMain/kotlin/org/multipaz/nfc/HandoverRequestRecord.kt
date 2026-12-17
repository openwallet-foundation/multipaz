package org.multipaz.nfc

import org.multipaz.util.appendByteString
import org.multipaz.util.appendUInt8
import org.multipaz.util.getUInt8
import kotlinx.io.bytestring.ByteStringBuilder

/**
 * Handover Request record.
 *
 * Reference: NFC Forum Connection Handover section 6.1 Handover Request Record
 *
 * @property version the Connection Handover version byte.
 * @property embeddedMessage the nested [NdefMessage] embedded in the record.
 */
data class HandoverRequestRecord(
    val version: Int,
    val embeddedMessage: NdefMessage
) {

    /**
     * Generates an [NdefRecord] representing this Handover Request record.
     *
     * @return an [NdefRecord] encoding this record.
     * @throws IllegalStateException if [version] is 256 or greater.
     * @throws IllegalArgumentException if [version] is negative.
     */
    fun generateNdefRecord(): NdefRecord {
        check(version < 256) { "Version must fit in one byte" }
        val bsb = ByteStringBuilder()
        bsb.appendUInt8(version)
        bsb.appendByteString(embeddedMessage.encode())
        return NdefRecord(
            tnf = NdefRecord.Tnf.WELL_KNOWN,
            type = Nfc.RTD_HANDOVER_REQUEST,
            payload = bsb.toByteString()
        )
    }

    companion object {
        /**
         * Checks if [record] is a Handover Request record and parses it if so.
         *
         * @param record the [NdefRecord] to check and parse.
         * @return a [HandoverRequestRecord], or `null` if [record] is not a Handover Request record.
         * @throws IllegalArgumentException if [record] has the Handover Request type but has an
         *   empty payload or an invalid embedded NDEF message.
         */
        fun fromNdefRecord(record: NdefRecord): HandoverRequestRecord? {
            if (record.tnf != NdefRecord.Tnf.WELL_KNOWN ||
                record.type != Nfc.RTD_HANDOVER_REQUEST) {
                return null
            }
            val version = record.payload.getUInt8(0)
            val embeddedMessage = NdefMessage.fromEncoded(record.payload.substring(1))
            return HandoverRequestRecord(version.toInt(), embeddedMessage)
        }
    }
}