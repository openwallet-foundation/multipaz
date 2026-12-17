package org.multipaz.asn1

/**
 * Universal ASN.1 tag numbers for time values represented by [ASN1Time].
 *
 * @property tag the universal ASN.1 tag number.
 */
enum class ASN1TimeTag(val tag: Int) {
    /** Universal tag number for ASN.1 UTCTime (`0x17`). */
    UTC_TIME(0x17),

    /** Universal tag number for ASN.1 GeneralizedTime (`0x18`). */
    GENERALIZED_TIME(0x18)
}