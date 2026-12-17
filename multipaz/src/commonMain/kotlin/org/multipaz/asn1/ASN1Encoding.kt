package org.multipaz.asn1

/**
 * ASN.1 encoding form encoded in bit 5 of the first identifier octet.
 *
 * @property value the identifier octet bit mask (`0x00` or `0x20`) representing this encoding form.
 */
enum class ASN1Encoding(val value: Int) {
    /** Primitive encoding form (`0x00`), where content octets directly represent a value. */
    PRIMITIVE(0x00),

    /** Constructed encoding form (`0x20`), where content octets contain nested ASN.1 elements. */
    CONSTRUCTED(0x20)

    ;

    companion object {
        internal fun parse(idOctet0: Byte): ASN1Encoding {
            val bits = (idOctet0.toInt().and(0x20))
            return ASN1Encoding.entries.first() { it.value == bits }
        }
    }
}