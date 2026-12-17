package org.multipaz.asn1

/**
 * Abstract base class for universal ASN.1 primitive values.
 *
 * @param tag the universal ASN.1 tag number.
 */
abstract class ASN1PrimitiveValue(
    override val tag: Int,
): ASN1Object(
    cls = ASN1TagClass.UNIVERSAL,
    enc = ASN1Encoding.PRIMITIVE,
    tag = tag) {
}
