package org.multipaz.asn1

/**
 * Universal ASN.1 tag numbers for integer-encoded values represented by [ASN1Integer].
 *
 * @property tag the universal ASN.1 tag number.
 */
enum class ASN1IntegerTag(val tag: Int) {
    /** Universal tag number for ASN.1 INTEGER (`0x02`). */
    INTEGER(0x02),

    /** Universal tag number for ASN.1 ENUMERATED (`0x0a`). */
    ENUMERATED(0x0a),
}