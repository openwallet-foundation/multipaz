package org.multipaz.crypto

import org.multipaz.asn1.ASN1BitString

/**
 * X.509 certificate key usage bits as defined in
 * [RFC 5280 Section 4.2.1.3](https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.3).
 *
 * @property bitNumber the zero-based bit index in the ASN.1 `KeyUsage` `BIT STRING`.
 * @property description a human-readable description of the key usage.
 */
enum class X509KeyUsage(val bitNumber: Int, val description: String) {
    /** Bit 0 (`digitalSignature`): verifying digital signatures other than certificate or CRL signatures. */
    DIGITAL_SIGNATURE(0, "Digital Signature"),

    /** Bit 1 (`nonRepudiation` / `contentCommitment`): verifying signatures for non-repudiation. */
    NON_REPUDIATION(1, "Non-repudiation"),

    /** Bit 2 (`keyEncipherment`): enciphering private or secret keys (key transport). */
    KEY_ENCIPHERMENT(2, "Key Encipherment"),

    /** Bit 3 (`dataEncipherment`): directly enciphering raw user data other than cryptographic keys. */
    DATA_ENCIPHERMENT(3, "Data Encipherment"),

    /** Bit 4 (`keyAgreement`): use in key agreement protocols. */
    KEY_AGREEMENT(4, "Key Agreement"),

    /** Bit 5 (`keyCertSign`): verifying signatures on public key certificates. */
    KEY_CERT_SIGN(5, "Key Certificate Sign"),

    /** Bit 6 (`cRLSign`): verifying signatures on certificate revocation lists (CRLs). */
    CRL_SIGN(6, "CRL Sign"),

    /** Bit 7 (`encipherOnly`): with [KEY_AGREEMENT], enciphering data only during key agreement. */
    ENCIPHER_ONLY(7, "Encipher Only"),

    /** Bit 8 (`decipherOnly`): with [KEY_AGREEMENT], deciphering data only during key agreement. */
    DECIPHER_ONLY(8, "Decipher Only")

    ;

    companion object {

        /**
         * Encodes a set of [X509KeyUsage] values as an ASN.1 `BIT STRING` with trailing zero bits omitted.
         *
         * @param usages the set of key usages to encode.
         * @return the encoded [ASN1BitString].
         */
        fun encodeSet(usages: Set<X509KeyUsage>): ASN1BitString {
            // Because the definitions is
            //
            //       KeyUsage ::= BIT STRING {
            //           digitalSignature        (0),
            //           nonRepudiation          (1), -- recent editions of X.509 have
            //                                -- renamed this bit to contentCommitment
            //           keyEncipherment         (2),
            //           dataEncipherment        (3),
            //           keyAgreement            (4),
            //           keyCertSign             (5),
            //           cRLSign                 (6),
            //           encipherOnly            (7),
            //           decipherOnly            (8) }
            //
            // we need to drop trailing zero-bits.
            //
            val booleans = (entries.map { usages.contains(it) })
            val idx = booleans.indexOfLast( { it == true } )
            val booleansReduced = if (idx < 0) {
                emptyList<Boolean>()
            } else {
                booleans.slice(IntRange(0, idx))
            }
            return ASN1BitString(booleansReduced.toBooleanArray())
        }

        /**
         * Decodes an ASN.1 `BIT STRING` `KeyUsage` extension value into a set of [X509KeyUsage] values.
         *
         * @param encodedValue the [ASN1BitString] containing the encoded key usage bits.
         * @return the set of [X509KeyUsage] flags set in [encodedValue].
         */
        fun decodeSet(encodedValue: ASN1BitString): Set<X509KeyUsage> {
            val booleans = encodedValue.asBooleans()
            val result = mutableSetOf<X509KeyUsage>()
            for (usage in entries) {
                if (usage.bitNumber < booleans.size) {
                    if (booleans[usage.bitNumber]) {
                        result.add(usage)
                    }
                }
            }
            return result
        }

    }
}
