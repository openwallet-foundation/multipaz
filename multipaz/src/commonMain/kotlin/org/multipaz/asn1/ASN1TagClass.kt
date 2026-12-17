package org.multipaz.asn1

/**
 * ASN.1 tag class encoded in the two most significant bits of the first identifier octet.
 *
 * @property value the identifier octet bit mask (`0x00`, `0x40`, `0x80`, or `0xc0`) for this tag class.
 */
enum class ASN1TagClass(val value: Int) {
    /** Universal tag class (`0x00`), defined by the ASN.1 standard. */
    UNIVERSAL(0x00),

    /** Application tag class (`0x40`), specific to an application specification. */
    APPLICATION(0x40),

    /** Context-specific tag class (`0x80`), scoped to the enclosing constructed type. */
    CONTEXT_SPECIFIC(0x80),

    /** Private tag class (`0xc0`), reserved for private or enterprise use. */
    PRIVATE(0xc0)

    ;

    companion object {
        internal fun parse(idOctet0: Byte): ASN1TagClass {
            val upperBits = (idOctet0.toInt().and(0xc0))
            return ASN1TagClass.entries.first() { it.value == upperBits }
        }
    }
}