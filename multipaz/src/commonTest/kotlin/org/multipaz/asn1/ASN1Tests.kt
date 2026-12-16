package org.multipaz.asn1

import org.multipaz.crypto.X509Cert
import org.multipaz.util.fromHex
import org.multipaz.util.fromHexByteString
import org.multipaz.util.toHex
import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toInstant
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class ASN1Tests {

    private fun encodeTLV(
        cls: ASN1TagClass,
        enc: ASN1Encoding,
        tag: Int,
        length: Int
    ): ByteArray {
        val bsb = ByteStringBuilder()
        ASN1.appendIdentifierAndLength(bsb, cls, enc, tag, length)
        return bsb.toByteString().toByteArray()
    }

    private fun decodeTagFromTLV(
        encoded: ByteArray
    ): Int {
        val (offset, identifierOctects) = ASN1.decodeIdentifierOctets(encoded, 0)
        return identifierOctects.tag
    }

    @Test
    fun testTLVEncoding() {
        assertEquals("1e00", encodeTLV(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, 0x1e, 0).toHex())
        assertEquals("1f1f00", encodeTLV(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, 0x1f, 0).toHex())
        assertEquals("1f7f00", encodeTLV(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, 0x7f, 0).toHex())
        assertEquals("1f810000", encodeTLV(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, 0x80, 0).toHex())
        assertEquals("1f820000", encodeTLV(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, 0x100, 0).toHex())
        assertEquals("1fbf7f00", encodeTLV(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, 0x1fff, 0).toHex())

        assertEquals(0x1e, decodeTagFromTLV("1e00".fromHex()))
        assertEquals(0x1f, decodeTagFromTLV("1f1f00".fromHex()))
        assertEquals(0x7f, decodeTagFromTLV("1f7f00".fromHex()))
        assertEquals(0x80, decodeTagFromTLV("1f810000".fromHex()))
        assertEquals(0x100, decodeTagFromTLV("1f820000".fromHex()))
        assertEquals(0x1fff, decodeTagFromTLV("1fbf7f00".fromHex()))
    }

    @Test
    fun testBoolean() {
        assertEquals("010100".fromHexByteString(), ASN1.encode(ASN1Boolean(false)))
        assertEquals("0101ff".fromHexByteString(), ASN1.encode(ASN1Boolean(true)))

        assertEquals(ASN1Boolean(false), ASN1.decode("010100".fromHexByteString()))
        assertEquals(ASN1Boolean(true), ASN1.decode("0101ff".fromHexByteString()))

        // X.690 8.2.2 makes any non-zero octet TRUE, and Android KeyMint emits 0x01 in the
        // `critical` flag of X.509 extensions, so decoding has to accept it. Note that equality
        // is semantic and ignores the octet, so it cannot catch the octet being dropped — the
        // re-encoding below is what pins that.
        assertEquals(ASN1Boolean(true), ASN1.decode("010101".fromHexByteString()))

        // The octet is preserved rather than normalized to 0xff, keeping decode/encode
        // byte-exact as testCertificate() requires.
        assertEquals("010101".fromHexByteString(), ASN1.encode(ASN1.decode("010101".fromHexByteString())!!))

        // Well-formedness is still enforced: the contents are exactly one octet (X.690 8.2.1).
        assertFailsWith(IllegalArgumentException::class) {
            ASN1.decode("01020000".fromHexByteString())
        }

        assertEquals(
            """
            SEQUENCE (2 elem)
              BOOLEAN true
              BOOLEAN false
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1Boolean(true),
                ASN1Boolean(false),
            ))).trim()
        )
    }

    @Test
    fun testBooleanNonCanonicalInExtension() {
        // The keyUsage extension of an Android Keystore certificate whose KeyMint encodes the
        // `critical` flag as 0x01 — SEQUENCE { OID 2.5.29.15, BOOLEAN 01, OCTET STRING }.
        // This nested form is the one that actually failed: a certificate's extensions live in a
        // CONTEXT_SPECIFIC [3] whose content ASN1.decode passes through untouched, so they are
        // only decoded when accessed, via X509Signed.getExtensionsSeq().
        val extension = "300e0603551d0f010101040403020780".fromHexByteString()

        val decoded = ASN1.decode(extension) as ASN1Sequence

        assertTrue((decoded.elements[1] as ASN1Boolean).value)
        assertEquals(extension, ASN1.encode(decoded))
    }

    @Test
    fun testInteger() {
        // See also ASN1TestsJvm.kt which tests that Long.derEncodeToByteArray() and
        // ByteArray.derDecodeAsLong() works as expected.
        //
        assertEquals("020100", ASN1.encode(ASN1Integer(0)).toHex())
        assertEquals("020101", ASN1.encode(ASN1Integer(1)).toHex())
        assertEquals("02020080", ASN1.encode(ASN1Integer(128L)).toHex())
        assertEquals("0201ff", ASN1.encode(ASN1Integer(-1L)).toHex())
        assertEquals("0202ff01", ASN1.encode(ASN1Integer(-255L)).toHex())
        assertEquals("0202ff00", ASN1.encode(ASN1Integer(-256L)).toHex())

        assertEquals(ASN1Integer(0L), ASN1.decode("020100".fromHexByteString()))
        assertEquals(ASN1Integer(1L), ASN1.decode("020101".fromHexByteString()))
        assertEquals(ASN1Integer(128L), ASN1.decode("02020080".fromHexByteString()))
        assertEquals(ASN1Integer(-1L), ASN1.decode("0201ff".fromHexByteString()))
        assertEquals(ASN1Integer(-255L), ASN1.decode("0202ff01".fromHexByteString()))
        assertEquals(ASN1Integer(-256L), ASN1.decode("0202ff00".fromHexByteString()))

        assertEquals(
            """
            SEQUENCE (6 elem)
              INTEGER 0
              INTEGER 1
              INTEGER 128
              INTEGER -1
              INTEGER -255
              INTEGER -256
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1Integer(0L),
                ASN1Integer(1L),
                ASN1Integer(128L),
                ASN1Integer(-1L),
                ASN1Integer(-255L),
                ASN1Integer(-256L),
            ))).trim()
        )
    }

    @Test
    fun testEnumerated() {
        assertEquals("0a0100", ASN1.encode(ASN1Integer(0, ASN1IntegerTag.ENUMERATED.tag)).toHex())
        assertEquals("0a0101", ASN1.encode(ASN1Integer(1, ASN1IntegerTag.ENUMERATED.tag)).toHex())
        assertEquals("0a020080", ASN1.encode(ASN1Integer(128L, ASN1IntegerTag.ENUMERATED.tag)).toHex())
        assertEquals("0a01ff", ASN1.encode(ASN1Integer(-1L, ASN1IntegerTag.ENUMERATED.tag)).toHex())
        assertEquals("0a02ff01", ASN1.encode(ASN1Integer(-255L, ASN1IntegerTag.ENUMERATED.tag)).toHex())
        assertEquals("0a02ff00", ASN1.encode(ASN1Integer(-256L, ASN1IntegerTag.ENUMERATED.tag)).toHex())

        assertEquals(ASN1Integer(0L, ASN1IntegerTag.ENUMERATED.tag), ASN1.decode("0a0100".fromHexByteString()))
        assertEquals(ASN1Integer(1L, ASN1IntegerTag.ENUMERATED.tag), ASN1.decode("0a0101".fromHexByteString()))
        assertEquals(ASN1Integer(128L, ASN1IntegerTag.ENUMERATED.tag), ASN1.decode("0a020080".fromHexByteString()))
        assertEquals(ASN1Integer(-1L, ASN1IntegerTag.ENUMERATED.tag), ASN1.decode("0a01ff".fromHexByteString()))
        assertEquals(ASN1Integer(-255L, ASN1IntegerTag.ENUMERATED.tag), ASN1.decode("0a02ff01".fromHexByteString()))
        assertEquals(ASN1Integer(-256L, ASN1IntegerTag.ENUMERATED.tag), ASN1.decode("0a02ff00".fromHexByteString()))

        assertEquals(
            """
            SEQUENCE (6 elem)
              ENUMERATED 0
              ENUMERATED 1
              ENUMERATED 128
              ENUMERATED -1
              ENUMERATED -255
              ENUMERATED -256
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1Integer(0L, ASN1IntegerTag.ENUMERATED.tag),
                ASN1Integer(1L, ASN1IntegerTag.ENUMERATED.tag),
                ASN1Integer(128L, ASN1IntegerTag.ENUMERATED.tag),
                ASN1Integer(-1L, ASN1IntegerTag.ENUMERATED.tag),
                ASN1Integer(-255L, ASN1IntegerTag.ENUMERATED.tag),
                ASN1Integer(-256L, ASN1IntegerTag.ENUMERATED.tag),
            ))).trim()
        )
    }

    @Test
    fun testNull() {
        assertEquals("0500".fromHexByteString(), ASN1.encode(ASN1Null()))

        assertEquals(ASN1Null(), ASN1.decode("0500".fromHexByteString()))

        assertEquals(
            """
            SEQUENCE (2 elem)
              NULL
              NULL
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1Null(),
                ASN1Null(),
            ))).trim()
        )
    }

    @Test
    fun testSequence() {
        assertEquals(
            "3009020100020101020102",
            ASN1.encode(
                ASN1Sequence(
                    listOf(
                        ASN1Integer(0),
                        ASN1Integer(1),
                        ASN1Integer(2),
                    )
                )
            ).toHex()
        )

        assertEquals(
            ASN1Sequence(
                listOf(
                    ASN1Integer(0),
                    ASN1Integer(1),
                    ASN1Integer(2),
                )
            ),
            ASN1.decode("3009020100020101020102".fromHexByteString())
        )

        assertEquals(
            """
            SEQUENCE (3 elem)
              INTEGER 0
              INTEGER 1
              INTEGER 2
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1Integer(0),
                ASN1Integer(1),
                ASN1Integer(2),
            ))).trim()
        )
    }

    @Test
    fun testSet() {
        assertEquals(
            "3109020100020101020102",
            ASN1.encode(
                ASN1Set(
                    listOf(
                        ASN1Integer(0),
                        ASN1Integer(1),
                        ASN1Integer(2),
                    )
                )
            ).toHex()
        )

        assertEquals(
            ASN1Set(
                listOf(
                    ASN1Integer(0),
                    ASN1Integer(1),
                    ASN1Integer(2),
                )
            ),
            ASN1.decode("3109020100020101020102".fromHexByteString())
        )

        assertEquals(
            """
            SET (3 elem)
              INTEGER 0
              INTEGER 1
              INTEGER 2
            """.trimIndent(),
            ASN1.print(ASN1Set(listOf(
                ASN1Integer(0),
                ASN1Integer(1),
                ASN1Integer(2),
            ))).trim()
        )
    }

    @Test
    fun testObjectIdentifier() {
        assertEquals(
            "06082a8648ce3d040303",
            ASN1.encode(ASN1ObjectIdentifier("1.2.840.10045.4.3.3")).toHex()
        )
        assertEquals(
            "0603551d0e",
            ASN1.encode(ASN1ObjectIdentifier("2.5.29.14")).toHex()
        )
        assertEquals(
            "06052b81040022",
            ASN1.encode(ASN1ObjectIdentifier("1.3.132.0.34")).toHex()
        )

        assertEquals(
            ASN1ObjectIdentifier("1.2.840.10045.4.3.3"),
            ASN1.decode("06082a8648ce3d040303".fromHexByteString())
        )
        assertEquals(
            ASN1ObjectIdentifier("2.5.29.14"),
            ASN1.decode("0603551d0e".fromHexByteString())
        )
        assertEquals(
            ASN1ObjectIdentifier("1.3.132.0.34"),
            ASN1.decode("06052b81040022".fromHexByteString())
        )

        assertEquals(
            """
            SEQUENCE (2 elem)
              OBJECT IDENTIFIER 2.5.29.14 subjectKeyIdentifier (X.509 extension)
              OBJECT IDENTIFIER 1.3.132.0.34 EC Curve P-384
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1ObjectIdentifier(OID.X509_EXTENSION_SUBJECT_KEY_IDENTIFIER.oid),
                ASN1ObjectIdentifier(OID.EC_CURVE_P384.oid)
            ))).trim()
        )
    }

    @Test
    fun testTime() {
        val pairs = mapOf<ASN1Object, ByteString>(
            ASN1Time(
                LocalDateTime(1950, 2, 1, 0, 0, 0).toInstant(TimeZone.UTC),
                ASN1TimeTag.UTC_TIME.tag
            ) to "500201000000Z".encodeToByteArray().prependPrimitiveTLV(0x17),
            ASN1Time(
                LocalDateTime(1999, 12, 31, 10, 20, 30).toInstant(TimeZone.UTC),
                ASN1TimeTag.UTC_TIME.tag
            ) to "991231102030Z".encodeToByteArray().prependPrimitiveTLV(0x17),
            ASN1Time(
                LocalDateTime(2000, 1, 1, 0, 0, 0).toInstant(TimeZone.UTC),
                ASN1TimeTag.UTC_TIME.tag
            ) to "000101000000Z".encodeToByteArray().prependPrimitiveTLV(0x17),
            ASN1Time(
                LocalDateTime(2024, 12, 6, 9, 57, 10).toInstant(TimeZone.UTC),
                ASN1TimeTag.UTC_TIME.tag
            ) to "241206095710Z".encodeToByteArray().prependPrimitiveTLV(0x17),

            ASN1Time(
                LocalDateTime(2024, 1, 1, 0, 0, 0).toInstant(TimeZone.UTC),
                ASN1TimeTag.GENERALIZED_TIME.tag
            ) to "20240101000000Z".encodeToByteArray().prependPrimitiveTLV(0x18),
            ASN1Time(
                LocalDateTime(2024, 1, 1, 0, 0, 0,
                    0.5.seconds.inWholeNanoseconds.toInt()
                ).toInstant(TimeZone.UTC),
                ASN1TimeTag.GENERALIZED_TIME.tag
            ) to "20240101000000.5Z".encodeToByteArray().prependPrimitiveTLV(0x18),
            ASN1Time(
                LocalDateTime(2024, 1, 1, 0, 0, 0,
                    0.54321.seconds.inWholeNanoseconds.toInt()
                ).toInstant(TimeZone.UTC),
                ASN1TimeTag.GENERALIZED_TIME.tag
            ) to "20240101000000.54321Z".encodeToByteArray().prependPrimitiveTLV(0x18),
        )
        for ((obj, encoded) in pairs) {
            assertEquals(obj, ASN1.decode(encoded), "error decoding ${encoded.toHex()}")
            assertEquals(encoded.toHex(), ASN1.encode(obj).toHex(), "error encoding $obj (should be ${encoded.toHex()})")
        }

        assertEquals(
            """
            SEQUENCE (2 elem)
              GeneralizedTime 2024-01-01T00:00:00.500Z
              UTCTime 1999-12-31T10:20:30Z
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1Time(
                    LocalDateTime(2024, 1, 1, 0, 0, 0,
                        0.5.seconds.inWholeNanoseconds.toInt()
                    ).toInstant(TimeZone.UTC),
                    ASN1TimeTag.GENERALIZED_TIME.tag
                ),
                ASN1Time(
                    LocalDateTime(1999, 12, 31, 10, 20, 30).toInstant(TimeZone.UTC),
                    ASN1TimeTag.UTC_TIME.tag
                )
            ))).trim()
        )
    }

    @Test
    fun testStrings() {
        val pairs = mutableMapOf<ASN1Object, ByteString>(
            ASN1String("foobar") to ByteString("0c06".fromHex() + "foobar".encodeToByteArray())
        )
        // Tests for all string tags
        for (tag in ASN1StringTag.entries) {
            pairs.put(
                ASN1String(value = "foo", tag = tag.tag),
                ByteString(byteArrayOf(tag.tag.toByte(), 3) + "foo".encodeToByteArray())
            )
        }
        for ((obj, encoded) in pairs) {
            assertEquals(obj, ASN1.decode(encoded))
            assertEquals(encoded.toHex(), ASN1.encode(obj).toHex())
        }

        assertEquals(
            """
            SEQUENCE (12 elem)
              UTF8String String with tag value 12
              NumericString String with tag value 18
              PrintableString String with tag value 19
              TeletexString String with tag value 20
              VideotexString String with tag value 21
              IA5String String with tag value 22
              GraphicString String with tag value 25
              VisibleString String with tag value 26
              GeneralString String with tag value 27
              UniversalString String with tag value 28
              CharacterString String with tag value 29
              BmpString String with tag value 30
            """.trimIndent(),
            ASN1.print(ASN1Sequence(
                ASN1StringTag.entries.map { ASN1String("String with tag value ${it.tag}", it.tag) }
            )).trim()
        )
    }

    @Test
    fun testBitString() {
        val pairs = mapOf<ASN1Object, Pair<ByteString, String>>(
            ASN1BitString(numUnusedBits = 0, value = "4401".fromHexByteString()) to
                    Pair("0303004401".fromHexByteString(), "0100010000000001"),

            ASN1BitString(numUnusedBits = 2, value = "44f8".fromHexByteString()) to
                    Pair("03030244f8".fromHexByteString(), "01000100111110")
        )
        for ((obj, encodedAndTextual) in pairs) {
            assertEquals(obj, ASN1.decode(encodedAndTextual.first))
            assertEquals(encodedAndTextual.first.toHex(), ASN1.encode(obj).toHex())
            assertEquals(encodedAndTextual.second, (obj as ASN1BitString).renderBitString())
        }

        assertEquals(
            """
            SEQUENCE (6 elem)
              BIT STRING (3 bit) 111
              BIT STRING (5 bit) 11000
              BIT STRING (5 bit) 11111
              BIT STRING (8 bit) 11111111
              BIT STRING (16 bit) 1111111100000000
              BIT STRING (17 bit) 11111111000000001
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1BitString(5, "e0".fromHexByteString()),
                ASN1BitString(3, "c0".fromHexByteString()),
                ASN1BitString(3, "f8".fromHexByteString()),
                ASN1BitString(0, "ff".fromHexByteString()),
                ASN1BitString(0, "ff00".fromHexByteString()),
                ASN1BitString(7, "ff0080".fromHexByteString()),
            ))).trim()
        )

        // to/from boolean arrays
        //
        assertEquals(
            "BIT STRING (1 bit) 0",
            ASN1.print(ASN1BitString(listOf(false).toBooleanArray())).trim()
        )
        assertEquals(
            "BIT STRING (1 bit) 1",
            ASN1.print(ASN1BitString(listOf(true).toBooleanArray())).trim()
        )
        assertEquals(
            "BIT STRING (2 bit) 01",
            ASN1.print(ASN1BitString(listOf(false, true).toBooleanArray())).trim()
        )
        assertEquals(
            "BIT STRING (7 bit) 1011010",
            ASN1.print(ASN1BitString(listOf(true, false, true, true, false, true, false).toBooleanArray())).trim()
        )

        assertContentEquals(
            listOf(false).toBooleanArray(),
            ASN1BitString(listOf(false).toBooleanArray()).asBooleans()
        )
        assertContentEquals(
            listOf(true).toBooleanArray(),
            ASN1BitString(listOf(true).toBooleanArray()).asBooleans()
        )
        assertContentEquals(
            listOf(false, true).toBooleanArray(),
            ASN1BitString(listOf(false, true).toBooleanArray()).asBooleans()
        )
        assertContentEquals(
            listOf(true, false, true, true, false, true, false, true, true).toBooleanArray(),
            ASN1BitString(listOf(true, false, true, true, false, true, false, true, true).toBooleanArray()).asBooleans()
        )
    }

    @Test
    fun testOctetString() {
        val pairs = mapOf<ASN1Object, ByteString>(
            ASN1OctetString(value = "fffe".fromHexByteString()) to "0402fffe".fromHexByteString(),
            ASN1OctetString(value = "".fromHexByteString()) to "0400".fromHexByteString(),
        )
        for ((obj, encoded) in pairs) {
            assertEquals(obj, ASN1.decode(encoded))
            assertEquals(encoded.toHex(), ASN1.encode(obj).toHex())
        }

        assertEquals(
            """
                SEQUENCE (6 elem)
                  OCTET STRING (1 byte) e0 ("�")
                  OCTET STRING (1 byte) c0 ("�")
                  OCTET STRING (1 byte) f8 ("�")
                  OCTET STRING (1 byte) ff ("�")
                  OCTET STRING (2 byte) ff 00 ("�.")
                  OCTET STRING (3 byte) ff 00 80 ("�.�")
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1OctetString("e0".fromHexByteString()),
                ASN1OctetString("c0".fromHexByteString()),
                ASN1OctetString("f8".fromHexByteString()),
                ASN1OctetString("ff".fromHexByteString()),
                ASN1OctetString("ff00".fromHexByteString()),
                ASN1OctetString("ff0080".fromHexByteString()),
            ))).trim()
        )
    }

    @Test
    fun testUnsupportedTag() {
        // Checks that an unsupported tag appears as ASN1RawObject
        //
        val obj = ASN1Sequence(
            listOf(
                ASN1Integer(0),
                ASN1Integer(1),
                ASN1RawObject(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, 0x09, ByteString(16, 17)),
                ASN1Integer(2),
            )
        )
        val encoded = "300d02010002010109021011020102".fromHexByteString()

        assertEquals(obj, ASN1.decode(encoded))
        assertEquals(encoded.toHex(), ASN1.encode(obj).toHex())

        assertEquals(
            """
                SEQUENCE (1 elem)
                  UNSUPPORTED TAG class=UNIVERSAL encoding=PRIMITIVE tag=9 value=10 11 ("..")
            """.trimIndent(),
            ASN1.print(ASN1Sequence(listOf(
                ASN1RawObject(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, 0x09, ByteString(16, 17))
            ))).trim()
        )
    }


    // This is Maryland's IACA certificate (IACA_Root_2024.cer) downloaded from
    //
    //  https://mva.maryland.gov/Pages/MDMobileID_Googlewallet.aspx
    //
    private val exampleX509Cert = X509Cert.fromPem(
        """
-----BEGIN CERTIFICATE-----
MIICxjCCAmygAwIBAgITJkV7El8K11IXqY7mz96n/EhiITAKBggqhkjOPQQDAjBq
MQ4wDAYDVQQIEwVVUy1NRDELMAkGA1UEBhMCVVMxFDASBgNVBAcTC0dsZW4gQnVy
bmllMRUwEwYDVQQKEwxNYXJ5bGFuZCBNVkExHjAcBgNVBAMTFUZhc3QgRW50ZXJw
cmlzZXMgUm9vdDAeFw0yNDAxMDUwNTAwMDBaFw0yOTAxMDQwNTAwMDBaMGoxDjAM
BgNVBAgTBVVTLU1EMQswCQYDVQQGEwJVUzEUMBIGA1UEBxMLR2xlbiBCdXJuaWUx
FTATBgNVBAoTDE1hcnlsYW5kIE1WQTEeMBwGA1UEAxMVRmFzdCBFbnRlcnByaXNl
cyBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaWcKIqlAWboV93RAa5ad
0LJBn8W0/yYwtOyUlxuTxoo4SPkorKmOz3EhThC+U4WRrt13aSnCsJtK+waBFghX
u6OB8DCB7TAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNV
HQ4EFgQUTprRzaFBJ1SLjJsO01tlLCQ4YF0wPAYDVR0SBDUwM4EWbXZhY3NAbWRv
dC5zdGF0ZS5tZC51c4YZaHR0cHM6Ly9tdmEubWFyeWxhbmQuZ292LzBYBgNVHR8E
UTBPME2gS6BJhkdodHRwczovL215bXZhLm1hcnlsYW5kLmdvdjo1NDQzL01EUC9X
ZWJTZXJ2aWNlcy9DUkwvbURML3Jldm9jYXRpb25zLmNybDAQBgkrBgEEAYPFIQEE
A01EUDAKBggqhkjOPQQDAgNIADBFAiEAnX3+E4E5dQ+5G1rmStJTW79ZAiDTabyL
8lJuYL/nDxMCIHHkAyIJcQlQmKDUVkBr3heUd5N9Y8GWdbWnbHuwe7Om
-----END CERTIFICATE-----
        """.trimIndent())

    @Test
    fun testCertificate() {
        // Check that we encode to exactly the same bits as we decoded...
        val certificate = ASN1.decode(exampleX509Cert.encoded)
        val reencoded = ASN1.encode(certificate!!)
        assertEquals(exampleX509Cert.encoded.toHex(), reencoded.toHex())
    }

    @Test
    fun testPrettyPrint() {
        val certificate = ASN1.decode(exampleX509Cert.encoded)
        assertEquals(
            """
                SEQUENCE (3 elem)
                  SEQUENCE (8 elem)
                    [0] (1 elem)
                      INTEGER 2
                    INTEGER 26 45 7b 12 5f 0a d7 52 17 a9 8e e6 cf de a7 fc 48 62 21
                    SEQUENCE (1 elem)
                      OBJECT IDENTIFIER 1.2.840.10045.4.3.2 ECDSA coupled with SHA-256
                    SEQUENCE (5 elem)
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.8 stateOrProvinceName (X.520 DN component)
                          PrintableString US-MD
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.6 countryName (X.520 DN component)
                          PrintableString US
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.7 localityName (X.520 DN component)
                          PrintableString Glen Burnie
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.10 organizationName (X.520 DN component)
                          PrintableString Maryland MVA
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.3 commonName (X.520 DN component)
                          PrintableString Fast Enterprises Root
                    SEQUENCE (2 elem)
                      UTCTime 2024-01-05T05:00:00Z
                      UTCTime 2029-01-04T05:00:00Z
                    SEQUENCE (5 elem)
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.8 stateOrProvinceName (X.520 DN component)
                          PrintableString US-MD
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.6 countryName (X.520 DN component)
                          PrintableString US
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.7 localityName (X.520 DN component)
                          PrintableString Glen Burnie
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.10 organizationName (X.520 DN component)
                          PrintableString Maryland MVA
                      SET (1 elem)
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.4.3 commonName (X.520 DN component)
                          PrintableString Fast Enterprises Root
                    SEQUENCE (2 elem)
                      SEQUENCE (2 elem)
                        OBJECT IDENTIFIER 1.2.840.10045.2.1 Elliptic curve public key cryptography
                        OBJECT IDENTIFIER 1.2.840.10045.3.1.7 NIST Curve P-256
                      BIT STRING (520 bit) 0000010001101001011001110000101000100010101010010100000001011001101110100001010111110111011101000100000001101011100101101001110111010000101100100100000110011111110001011011010011111111001001100011000010110100111011001001010010010111000110111001001111000110100010100011100001001000111110010010100010101100101010011000111011001111011100010010000101001110000100001011111001010011100001011001000110101110110111010111011101101001001010011100001010110000100110110100101011111011000001101000000100010110000010000101011110111011
                    [3] (1 elem)
                      SEQUENCE (6 elem)
                        SEQUENCE (3 elem)
                          OBJECT IDENTIFIER 2.5.29.15 keyUsage (X.509 extension)
                          BOOLEAN true
                          OCTET STRING (4 byte) 03 02 01 06 ("....")
                        SEQUENCE (3 elem)
                          OBJECT IDENTIFIER 2.5.29.19 basicConstraints (X.509 extension)
                          BOOLEAN true
                          OCTET STRING (8 byte) 30 06 01 01 ff 02 01 00 ("0...�...")
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.29.14 subjectKeyIdentifier (X.509 extension)
                          OCTET STRING (22 byte) 04 14 4e 9a d1 cd a1 41 27 54 8b 8c 9b 0e d3 5b 65 2c 24 38 60 5d ("..N��͡A'T���.�[e,${'$'}8`]")
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.29.18 issuerAltName (X.509 extension)
                          OCTET STRING (53 byte) 30 33 81 16 6d 76 61 63 73 40 6d 64 6f 74 2e 73 74 61 74 65 2e 6d 64 2e 75 73 86 19 68 74 74 70 73 3a 2f 2f 6d 76 61 2e 6d 61 72 79 6c 61 6e 64 2e 67 6f 76 2f ("03�.mvacs@mdot.state.md.us�.https://mva.maryland.gov/")
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 2.5.29.31 cRLDistributionPoints (X.509 extension)
                          OCTET STRING (81 byte) 30 4f 30 4d a0 4b a0 49 86 47 68 74 74 70 73 3a 2f 2f 6d 79 6d 76 61 2e 6d 61 72 79 6c 61 6e 64 2e 67 6f 76 3a 35 34 34 33 2f 4d 44 50 2f 57 65 62 53 65 72 76 69 63 65 73 2f 43 52 4c 2f 6d 44 4c 2f 72 65 76 6f 63 61 74 69 6f 6e 73 2e 63 72 6c ("0O0M�K�I�Ghttps://mymva.maryland.gov:5443/MDP/WebServices/CRL/mDL/revocations.crl")
                        SEQUENCE (2 elem)
                          OBJECT IDENTIFIER 1.3.6.1.4.1.58017.1
                          OCTET STRING (3 byte) 4d 44 50 ("MDP")
                  SEQUENCE (1 elem)
                    OBJECT IDENTIFIER 1.2.840.10045.4.3.2 ECDSA coupled with SHA-256
                  BIT STRING (568 bit) 0011000001000101000000100010000100000000100111010111110111111110000100111000000100111001011101010000111110111001000110110101101011100110010010101101001001010011010110111011111101011001000000100010000011010011011010011011110010001011111100100101001001101110011000001011111111100111000011110001001100000010001000000111000111100100000000110010001000001001011100010000100101010000100110001010000011010100010101100100000001101011110111100001011110010100011101111001001101111101011000111100000110010110011101011011010110100111011011000111101110110000011110111011001110100110
            """.trimIndent(),
            ASN1.print(certificate!!).trim()
        )
    }

    @Test
    fun testASN1IntegerFromRandom() {
        // Test invalid numBits
        assertFailsWith<IllegalArgumentException> {
            ASN1Integer.fromRandom(0)
        }
        assertFailsWith<IllegalArgumentException> {
            ASN1Integer.fromRandom(-8)
        }
        assertFailsWith<IllegalArgumentException> {
            ASN1Integer.fromRandom(7)
        }
        assertFailsWith<IllegalArgumentException> {
            ASN1Integer.fromRandom(15)
        }

        // Test with different bit sizes and ensure all generated numbers are positive
        for (numBits in listOf(8, 16, 24, 32, 64, 128, 160, 256)) {
            val numBytes = numBits / 8
            var sawPrependedZero = false
            var sawNoPrependedZero = false
            for (i in 0 until 500) {
                val asn1Integer = ASN1Integer.fromRandom(numBits)
                // MSB of first byte must be 0 for a positive integer in two's complement DER
                assertTrue((asn1Integer.value[0].toInt() and 0x80) == 0, "MSB must be 0 for positive integer")

                // If leading byte is 0x00, second byte must have MSB=1 to satisfy X.690 8.3.2
                if (asn1Integer.value.size > 1 && asn1Integer.value[0] == 0.toByte()) {
                    sawPrependedZero = true
                    assertTrue(asn1Integer.value.size <= numBytes + 1)
                    assertTrue(
                        (asn1Integer.value[1].toInt() and 0x80) != 0,
                        "When leading byte is 0x00, bit 8 of second byte must be 1"
                    )
                } else {
                    sawNoPrependedZero = true
                    assertTrue(asn1Integer.value.size <= numBytes)
                    assertTrue(asn1Integer.value[0].toInt() != 0)
                }

                if (asn1Integer.value.size <= 8) {
                    assertTrue(asn1Integer.toLong() > 0, "toLong() must be positive")
                }

                // Encode and decode roundtrip
                val encoded = ASN1.encode(asn1Integer)
                val decoded = ASN1.decode(encoded) as ASN1Integer
                assertEquals(asn1Integer, decoded)
            }
            assertTrue(sawPrependedZero, "Expected to encounter cases with prepended 0x00 for numBits=$numBits")
            assertTrue(sawNoPrependedZero, "Expected to encounter cases without prepended 0x00 for numBits=$numBits")
        }
    }

    @Test
    fun testPrintPrimitiveTaggedObjectDoesNotDecodeContentAsAsn1() {
        // A 20-byte SHA-1 digest whose second byte happens to be 0x12 (18, matching the remaining
        // 18 bytes) would look like a valid ASN.1 TLV ([APPLICATION 14] of length 18) if decoded.
        // An IMPLICIT primitive [0] tag (such as keyIdentifier in AuthorityKeyIdentifier) must
        // print its raw octets rather than attempting to decode them as nested ASN.1.
        val keyIdBytes = "4e12cf67d07c206a79c1ffa418abd3c5715270d8".fromHexByteString()
        val authorityKeyIdentifier = ASN1Sequence(
            listOf(
                ASN1TaggedObject(
                    ASN1TagClass.CONTEXT_SPECIFIC,
                    ASN1Encoding.PRIMITIVE,
                    0,
                    keyIdBytes
                )
            )
        )
        assertEquals(
            """
                SEQUENCE (1 elem)
                  [0] (1 elem)
                    ${keyIdBytes.toHex(byteDivider = " ", decodeAsString = true)}
            """.trimIndent().trim(),
            ASN1.print(authorityKeyIdentifier).trim()
        )
    }

    @Test
    fun testRejectsNegativeAndOverflowingFourByteLengths() {
        // GHSA-4426-vj7r-m9qq: 4-byte length with high bit set (0xfffffffa -> -6 when cast to Int)
        // previously caused contentOffset + length to equal the element's own offset, resulting in
        // an infinite loop in decodeMultiple() and OutOfMemoryError.
        val malformedInputs = listOf(
            "30060484fffffffa", // SEQUENCE { OCTET STRING len=0xfffffffa (-6) }
            "3006048480000000", // SEQUENCE { OCTET STRING len=0x80000000 (Int.MIN_VALUE) }
            "30060484ffffffff", // SEQUENCE { OCTET STRING len=0xffffffff (-1) }
            "300604847fffffff", // SEQUENCE { OCTET STRING len=Int.MAX_VALUE (contentOffset+length overflows) }
            "300604847ffffffa", // SEQUENCE { OCTET STRING len=0x7ffffffa (contentOffset+length == Int.MIN_VALUE) }
            "31060484fffffffa", // SET { OCTET STRING len=0xfffffffa (-6) }
            "0484fffffffa",     // Top-level OCTET STRING len=0xfffffffa
            "048480000000",     // Top-level OCTET STRING len=0x80000000
            "04847fffffff",     // Top-level OCTET STRING len=Int.MAX_VALUE
        )
        for (hex in malformedInputs) {
            val bytes = hex.fromHexByteString()
            assertFailsWith<IllegalArgumentException>("Expected ASN1.decode to reject $hex") {
                ASN1.decode(bytes)
            }
            assertFailsWith<IllegalArgumentException>("Expected ASN1.decodeMultiple to reject $hex") {
                ASN1.decodeMultiple(bytes)
            }
        }

        // Certificate entry point from GHSA-4426-vj7r-m9qq
        assertFailsWith<IllegalArgumentException> {
            X509Cert("30060484fffffffa".fromHexByteString()).subject
        }
    }

    @Test
    fun testRejectsMalformedLengthsAndTags() {
        val malformedInputs = listOf(
            "04",               // Missing length byte
            "0480",             // Indeterminate length
            "04ff00",           // Reserved length 0xff
            "0485000000000100", // 5-byte length (unsupported)
            "0481",             // Truncated 1-byte length
            "048201",           // Truncated 2-byte length
            "04830102",         // Truncated 3-byte length
            "0484010203",       // Truncated 4-byte length
            "04050102",         // Content shorter than declared length
            "300604050102",     // Nested element content shorter than declared length
            "1f",               // Truncated high-tag-number
            "1f81",             // Unterminated high-tag-number
            "1f8fffffff7f00",   // High-tag-number overflowing 31-bit signed Int
        )
        for (hex in malformedInputs) {
            val bytes = hex.fromHexByteString()
            assertFailsWith<IllegalArgumentException>("Expected ASN1.decode to reject $hex") {
                ASN1.decode(bytes)
            }
            assertFailsWith<IllegalArgumentException>("Expected ASN1.decodeMultiple to reject $hex") {
                ASN1.decodeMultiple(bytes)
            }
        }
    }

    @Test
    fun testThreeByteLengthRoundTrip() {
        val payload = ByteString(ByteArray(0x10000) { (it and 0xff).toByte() })
        val encoded = ASN1.encode(ASN1OctetString(payload))
        // 04 83 01 00 00 <65536 bytes>
        assertEquals(5 + payload.size, encoded.size)
        assertEquals("0483010000", encoded.substring(0, 5).toHex())
        val decoded = ASN1.decode(encoded) as ASN1OctetString
        assertEquals(payload, decoded.value)
    }

    @Test
    fun testRejectsExcessiveNestingDepth() {
        fun wrapNestedSequences(levels: Int): ByteString {
            var current: ASN1Object = ASN1Sequence(emptyList())
            for (i in 1 until levels) {
                current = ASN1Sequence(listOf(current))
            }
            return ASN1.encode(current)
        }

        // Depth at MAX_DECODE_DEPTH + 1 nested sequences (outer at depth 0, innermost at depth MAX_DECODE_DEPTH) succeeds
        val atLimit = wrapNestedSequences(ASN1.MAX_DECODE_DEPTH + 1)
        assertTrue(ASN1.decode(atLimit) is ASN1Sequence)

        // One level deeper exceeds MAX_DECODE_DEPTH and must throw IllegalArgumentException (not StackOverflowError)
        val overLimit = wrapNestedSequences(ASN1.MAX_DECODE_DEPTH + 2)
        assertFailsWith<IllegalArgumentException> {
            ASN1.decode(overLimit)
        }
    }

    @Test
    fun testPrintDeeplyNestedConstructedTaggedObjectsDoesNotOverflowStack() {
        var current = ByteString(0x05, 0x00) // ASN1Null
        for (i in 0 until ASN1.MAX_DECODE_DEPTH + 20) {
            current = ASN1.encode(
                ASN1TaggedObject(ASN1TagClass.CONTEXT_SPECIFIC, ASN1Encoding.CONSTRUCTED, 0, current)
            )
        }
        val decoded = ASN1.decode(current)!!
        val printed = ASN1.print(decoded)
        assertTrue(printed.startsWith("[0] (1 elem)"))
    }

    @Test
    fun testRejectsNonMinimalLengthsAndTags() {
        val nonMinimalInputs = listOf(
            "04810100",                   // short length 1 encoded in 1-byte long form
            "04817f" + "aa".repeat(0x7f), // short length 127 encoded in 1-byte long form
            "3081020500",                 // SEQUENCE length 2 in 1-byte long form
            "04820080" + "aa".repeat(0x80), // leading zero octet in 2-byte length
            "30830000020500",             // leading zero octets in 3-byte length
            "0483000100" + "aa".repeat(0x100), // leading zero octet in 3-byte length
            "048400000080" + "aa".repeat(0x80), // leading zero octets in 4-byte length
            "1f0200",                     // tag 2 encoded in high-tag-number form
            "1f1e00",                     // tag 30 encoded in high-tag-number form
            "1f801f00",                   // high-tag-number with leading 0x80
            "1f80810000",                 // high-tag-number with leading 0x80
        )
        for (hex in nonMinimalInputs) {
            val bytes = hex.fromHexByteString()
            assertFailsWith<IllegalArgumentException>("Expected ASN1.decode to reject $hex") {
                ASN1.decode(bytes)
            }
            assertFailsWith<IllegalArgumentException>("Expected ASN1.decodeMultiple to reject $hex") {
                ASN1.decodeMultiple(bytes)
            }
        }
    }

    @Test
    fun testBitStringValidation() {
        val malformed = listOf(
            "0300",     // empty BIT STRING content (missing unused-bits octet)
            "03020800", // numUnusedBits = 8 (> 7)
            "0302ff00", // numUnusedBits = 255
            "030101",   // empty bit sequence with non-zero unused bits
            "03020101", // 1 unused bit set to 1
            "0302077f", // 7 unused bits non-zero
        )
        for (hex in malformed) {
            assertFailsWith<IllegalArgumentException>("Expected BIT STRING rejection for $hex") {
                ASN1.decode(hex.fromHexByteString())
            }
        }

        // Exact 8-bit BooleanArray produces 0 unused bits rather than 8.
        val eightBits = ASN1BitString(BooleanArray(8) { it % 2 == 0 })
        assertEquals(0, eightBits.numUnusedBits)
        val decodedEightBits = ASN1.decode(ASN1.encode(eightBits)) as ASN1BitString
        assertEquals(eightBits, decodedEightBits)
        assertContentEquals(BooleanArray(8) { it % 2 == 0 }, decodedEightBits.asBooleans())

        // Equality distinguishes numUnusedBits.
        assertNotEquals(ASN1BitString(0, ByteString(0x00)), ASN1BitString(1, ByteString(0x00)))
    }

    @Test
    fun testIntegerValidation() {
        val malformed = listOf(
            "0200",     // empty INTEGER
            "02020001", // redundant leading 0x00
            "0202ff80", // redundant leading 0xff
            "0a020001", // ENUMERATED with redundant leading 0x00
        )
        for (hex in malformed) {
            assertFailsWith<IllegalArgumentException>("Expected INTEGER rejection for $hex") {
                ASN1.decode(hex.fromHexByteString())
            }
        }

        // Minimal two's-complement boundary encodings still succeed.
        assertEquals(ASN1Integer(0L), ASN1.decode("020100".fromHexByteString()))
        assertEquals(ASN1Integer(128L), ASN1.decode("02020080".fromHexByteString()))
        assertEquals(ASN1Integer(-1L), ASN1.decode("0201ff".fromHexByteString()))
        assertEquals(ASN1Integer(-129L), ASN1.decode("0202ff7f".fromHexByteString()))
    }

    @Test
    fun testObjectIdentifierEdgeCasesAndValidation() {
        // Round-trip every constant in OID.
        for (entry in OID.entries) {
            assertTrue(OID.isOid(entry.oid), "OID.isOid should accept ${entry.oid}")
            val encoded = ASN1.encode(ASN1ObjectIdentifier(entry.oid))
            val decoded = ASN1.decode(encoded) as ASN1ObjectIdentifier
            assertEquals(entry.oid, decoded.oid)
        }

        // Boundary and multi-octet first subidentifiers, plus 33-bit+ and 128-bit UUID arcs.
        val validCases = listOf(
            "0.0" to "060100",
            "0.39" to "060127",
            "1.0" to "060128",
            "1.39" to "06014f",
            "2.0" to "060150",
            "2.47" to "06017f",
            "2.48" to "06028100",
            "2.999" to "06028837",
            "2.999.3" to "0603883703",
            "2.5.29.4294967333" to "0607551d9080808025",
            "2.5.29.4294967315" to "0607551d9080808013",
            "2.5.29.4294967311" to "0607551d908080800f",
            "2.25.329800735698586629295641978511506172918" to "06146983f09da7ebcfdee0c7a1a7b2c0948cc8f9d776",
            "2.329800735698586629295641978511506172918" to "061383f09da7ebcfdee0c7a1a7b2c0948cc8f9d846",
        )
        for ((oidStr, expectedHex) in validCases) {
            assertTrue(OID.isOid(oidStr), "OID.isOid should accept $oidStr")
            val encoded = ASN1.encode(ASN1ObjectIdentifier(oidStr))
            assertEquals(expectedHex, encoded.toHex(), "Unexpected DER encoding for $oidStr")
            val decoded = ASN1.decode(encoded) as ASN1ObjectIdentifier
            assertEquals(oidStr, decoded.oid)
        }

        // Malformed, non-minimal, truncated, and oversized OID content octets must be rejected.
        val oversizedSubid = "55" + "81".repeat(64) + "01"
        val tooManyComponents = "55" + "01".repeat(127) // 2 + 127 = 129 components
        val invalidOidContents = listOf(
            "",                  // empty content
            "2a864886",          // final byte has continuation bit set
            "88",                // single-byte first subidentifier with continuation bit set
            "2a80864886f70d",    // leading 0x80 in subsequent subidentifier
            "802a",              // leading 0x80 in first subidentifier
            "2a018001",          // leading 0x80 in middle subidentifier
            oversizedSubid,      // exceeds MAX_SUBIDENTIFIER_OCTETS (64)
            tooManyComponents,   // exceeds MAX_COMPONENTS (128)
        )
        for (contentHex in invalidOidContents) {
            assertFailsWith<IllegalArgumentException>("ASN1ObjectIdentifier.parse should reject $contentHex") {
                ASN1ObjectIdentifier.parse(contentHex.fromHexByteString())
            }
            val contentBytes = contentHex.fromHex()
            val tlv = encodeTLV(ASN1TagClass.UNIVERSAL, ASN1Encoding.PRIMITIVE, ASN1ObjectIdentifier.TAG_NUMBER, contentBytes.size) +
                contentBytes
            assertFailsWith<IllegalArgumentException>("ASN1.decode should reject OID content $contentHex") {
                ASN1.decode(ByteString(tlv))
            }
        }

        // Invalid OID strings must be rejected by OID.isOid() and ASN1ObjectIdentifier.encode().
        val invalidOidStrings = listOf(
            "",
            "1",
            "3.1",
            "0.40",
            "1.40",
            "1.-1",
            "1.02",
            "1.2.",
            ".1.2",
            "1.2." + "1.".repeat(128) + "1",
        )
        for (badOid in invalidOidStrings) {
            assertFalse(OID.isOid(badOid), "OID.isOid should reject '$badOid'")
            assertFailsWith<IllegalArgumentException>("ASN1.encode should reject '$badOid'") {
                ASN1.encode(ASN1ObjectIdentifier(badOid))
            }
        }
    }
}

private fun ByteArray.prependPrimitiveTLV(tagNum: Int): ByteString {
    val bsb = ByteStringBuilder()
    ASN1.appendUniversalTagEncodingLength(bsb, tagNum, ASN1Encoding.PRIMITIVE, this.size)
    bsb.append(this)
    return bsb.toByteString()
}

