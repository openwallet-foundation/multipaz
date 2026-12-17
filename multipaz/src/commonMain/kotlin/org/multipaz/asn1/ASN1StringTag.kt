package org.multipaz.asn1

/**
 * Universal ASN.1 tag numbers for character string types represented by [ASN1String].
 *
 * @property tag the universal ASN.1 tag number.
 */
enum class ASN1StringTag(val tag: Int) {
    /** Universal tag number for ASN.1 UTF8String (`0x0c`). */
    UTF8_STRING(0x0c),

    /** Universal tag number for ASN.1 NumericString (`0x12`). */
    NUMERIC_STRING(0x12),

    /** Universal tag number for ASN.1 PrintableString (`0x13`). */
    PRINTABLE_STRING(0x13),

    /** Universal tag number for ASN.1 TeletexString / T61String (`0x14`). */
    TELETEX_STRING(0x14),

    /** Universal tag number for ASN.1 VideotexString (`0x15`). */
    VIDEOTEX_STRING(0x15),

    /** Universal tag number for ASN.1 IA5String (`0x16`). */
    IA5_STRING(0x16),

    /** Universal tag number for ASN.1 GraphicString (`0x19`). */
    GRAPHIC_STRING(0x19),

    /** Universal tag number for ASN.1 VisibleString / ISO646String (`0x1a`). */
    VISIBLE_STRING(0x1a),

    /** Universal tag number for ASN.1 GeneralString (`0x1b`). */
    GENERAL_STRING(0x1b),

    /** Universal tag number for ASN.1 UniversalString (`0x1c`). */
    UNIVERSAL_STRING(0x1c),

    /** Universal tag number for ASN.1 CHARACTER STRING (`0x1d`). */
    CHARACTER_STRING(0x1d),

    /** Universal tag number for ASN.1 BMPString (`0x1e`). */
    BMP_STRING(0x1e)
}