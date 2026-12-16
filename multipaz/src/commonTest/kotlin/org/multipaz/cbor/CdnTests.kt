package org.multipaz.cbor

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.buildX509Cert
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Instant

class CdnTests {

    @Test
    fun testIntegers() {
        assertEquals(Uint(12345UL), Cdn.parse("12345"))
        assertEquals(Nint(12345UL), Cdn.parse("-12345"))
        assertEquals(Uint(0UL), Cdn.parse("0"))
        assertEquals(Uint(255UL), Cdn.parse("0xff"))
        assertEquals(Uint(511UL), Cdn.parse("0o777"))
        assertEquals(Uint(10UL), Cdn.parse("0b1010"))

        assertEquals("12345", Cdn.encode(Uint(12345UL)))
        assertEquals("-12345", Cdn.encode(Nint(12345UL)))
    }

    @Test
    fun testFloats() {
        assertEquals(CborDouble(3.14159), Cdn.parse("3.14159"))
        assertEquals(CborDouble(-0.5), Cdn.parse("-0.5"))
        assertEquals(CborDouble(Double.POSITIVE_INFINITY), Cdn.parse("Infinity"))
        assertEquals(CborDouble(Double.NEGATIVE_INFINITY), Cdn.parse("-Infinity"))

        val nanParsed = Cdn.parse("NaN")
        assertTrue(nanParsed is CborDouble && nanParsed.value.isNaN())
    }

    @Test
    fun testSimpleValues() {
        assertEquals(Simple.TRUE, Cdn.parse("true"))
        assertEquals(Simple.FALSE, Cdn.parse("false"))
        assertEquals(Simple.NULL, Cdn.parse("null"))
        assertEquals(Simple.UNDEFINED, Cdn.parse("undefined"))
        assertEquals(Simple(23U), Cdn.parse("simple(23)"))

        assertEquals("true", Cdn.encode(Simple.TRUE))
        assertEquals("false", Cdn.encode(Simple.FALSE))
        assertEquals("null", Cdn.encode(Simple.NULL))
        assertEquals("undefined", Cdn.encode(Simple.UNDEFINED))
    }

    @Test
    fun testTextStrings() {
        assertEquals(Tstr("hello world"), Cdn.parse("\"hello world\""))
        assertEquals(Tstr("hello\nworld"), Cdn.parse("\"hello\\nworld\""))
        assertEquals(Tstr("A"), Cdn.parse("\"\\u0041\""))
        assertEquals(Tstr("multi\nline"), Cdn.parse("\"\"\"multi\nline\"\"\""))

        assertEquals("\"hello world\"", Cdn.encode(Tstr("hello world")))
    }

    @Test
    fun testByteStrings() {
        assertEquals(Bstr(ByteString(0x01, 0x02, 0x03, 0x04)), Cdn.parse("h'01020304'"))
        assertEquals(Bstr(ByteString(0x01, 0x02, 0x03, 0x04)), Cdn.parse("b64'AQIDBA=='"))
        assertEquals(Bstr("hello".encodeToByteString()), Cdn.parse("'hello'"))
        assertEquals(Bstr("raw bytes".encodeToByteString()), Cdn.parse("'''raw bytes'''"))

        val bstr = Bstr(ByteString(0x01, 0x02))
        assertEquals("h'0102'", Cdn.encode(bstr, CdnGeneratorOptions(byteStringFormat = ByteStringFormat.HEX)))
        val encodedB64 = Cdn.encode(bstr, CdnGeneratorOptions(byteStringFormat = ByteStringFormat.BASE64))
        assertTrue(encodedB64.startsWith("b64'AQI"))
    }

    @Test
    fun testArrays() {
        val expected = buildCborArray { add(1); add(2); add(3) }
        assertEquals(expected, Cdn.parse("[1, 2, 3]"))

        val indefExpected = CborArray(mutableListOf<DataItem>(Uint(1UL), Uint(2UL)), indefiniteLength = true)
        assertEquals(indefExpected, Cdn.parse("[_ 1, 2]"))

        assertEquals("[1, 2, 3]", Cdn.encode(expected))
        assertEquals("[_ 1, 2]", Cdn.encode(indefExpected))
    }

    @Test
    fun testMaps() {
        val expected = buildCborMap { put("key", "value"); put(1, 2) }
        assertEquals(expected, Cdn.parse("{\"key\": \"value\", 1: 2}"))
        assertEquals(expected, Cdn.parse("{\"key\" => \"value\", 1 => 2}"))

        val indefExpected = CborMap(mutableMapOf<DataItem, DataItem>(Tstr("a") to Uint(1UL)), indefiniteLength = true)
        assertEquals(indefExpected, Cdn.parse("{_ \"a\": 1}"))
    }

    @Test
    fun testIndefiniteLengthStrings() {
        val parsedBstr = Cdn.parse("(_ h'0102', h'0304')")
        assertTrue(parsedBstr is IndefLengthBstr)
        assertEquals(2, parsedBstr.chunks.size)
        assertEquals(ByteString(1, 2), parsedBstr.chunks[0])
        assertEquals(ByteString(3, 4), parsedBstr.chunks[1])

        val tstrIndef = IndefLengthTstr(listOf("hello ", "world"))
        assertEquals(tstrIndef, Cdn.parse("(_ \"hello \", \"world\")"))
    }

    @Test
    fun testTaggedAndEmbeddedCbor() {
        val tagged = Tagged(32L, Tstr("https://example.com"))
        assertEquals(tagged, Cdn.parse("32(\"https://example.com\")"))

        val embeddedCbor = Cdn.parse("<< 1234 >>")
        assertTrue(embeddedCbor is Bstr)
        assertEquals(Uint(1234UL), Cbor.decode(embeddedCbor.asBstr))
        assertEquals("<< 1234 >>", Cdn.encode(embeddedCbor, CdnGeneratorOptions(useEmbeddedCborOpportunistically = true)))

        val taggedEmbeddedCbor = Cdn.parse("24(<< 1234 >>)")
        assertTrue(taggedEmbeddedCbor is Tagged && taggedEmbeddedCbor.tagNumber == Tagged.ENCODED_CBOR)
        assertEquals(Uint(1234UL), Cbor.decode((taggedEmbeddedCbor.taggedItem as Bstr).value))
        assertEquals("24(<< 1234 >>)", Cdn.encode(taggedEmbeddedCbor))
    }

    @Test
    fun testUseEmbeddedCborOpportunistically() {
        val protectedHeader = Cbor.encode(buildCborMap { put(1L, -7L) })
        val payload = Cbor.encode(buildCborMap { put("foo", "bar") })
        val coseSign1 = Tagged(
            18L,
            buildCborArray {
                add(protectedHeader)
                add(buildCborMap {})
                add(payload)
                add(ByteString(0x01, 0x02))
            }
        )

        val cdnWithEmbedded = Cdn.encode(coseSign1, CdnGeneratorOptions(useEmbeddedCborOpportunistically = true, annotateCoseOpportunistically = false))
        assertEquals("18([<< {1: -7} >>, {}, << {\"foo\": \"bar\"} >>, h'0102'])", cdnWithEmbedded)

        val cdnWithoutEmbedded = Cdn.encode(coseSign1, CdnGeneratorOptions(useEmbeddedCborOpportunistically = false, annotateCoseOpportunistically = false))
        assertEquals("18([h'a10126', {}, h'a163666f6f63626172', h'0102'])", cdnWithoutEmbedded)

        val mapWithEmbeddedBstr = buildCborMap {
            put("plain_bytes", ByteString(0x01, 0x02))
            put("cbor_bytes", Cbor.encode(Tstr("hello")))
        }
        val cdnMapWithEmbedded = Cdn.encode(mapWithEmbeddedBstr, CdnGeneratorOptions(useEmbeddedCborOpportunistically = true))
        assertEquals("{\"plain_bytes\": h'0102', \"cbor_bytes\": << \"hello\" >>}", cdnMapWithEmbedded)

        // Verify round trip parsing: << ... >> parses into untagged Bstr
        val parsedBstr = Cdn.parse("<< \"hello\" >>")
        assertEquals(Bstr(Cbor.encode(Tstr("hello"))), parsedBstr)

        // Verify round trip parsing: 24(<< ... >>) parses into Tagged(24, Bstr)
        val parsedTagged = Cdn.parse("24(<< \"hello\" >>)")
        assertEquals(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(Tstr("hello")))), parsedTagged)
    }

    @Test
    fun testUseEmbeddedCertsOpportunistically() = runTest {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val cert = buildX509Cert(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, Algorithm.ES256),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test Cert"),
            issuer = X500Name.fromName("CN=Test Cert"),
            validFrom = Instant.fromEpochMilliseconds(1000000000000L),
            validUntil = Instant.fromEpochMilliseconds(2000000000000L)
        ) {}

        val certBstr = Bstr(cert.encoded)
        val cdnWithCert = Cdn.encode(certBstr, CdnGeneratorOptions(useEmbeddedCertsOpportunistically = true))
        assertTrue(cdnWithCert.startsWith("cert'''\n# Subject DN: CN=Test Cert\n# Issuer DN: CN=Test Cert\n-----BEGIN CERTIFICATE-----\n"))
        assertTrue(cdnWithCert.endsWith("\n-----END CERTIFICATE-----\n'''"))

        val prettyCertCdn = Cdn.encode(buildCborMap { put(33L, certBstr) }, CdnGeneratorOptions.Pretty)
        assertTrue(prettyCertCdn.contains("33:\n  # Subject DN: CN=Test Cert\n  # Issuer DN: CN=Test Cert\n  cert'''\n    -----BEGIN CERTIFICATE-----\n"))

        val certArrayMap = buildCborMap {
            put(33L, buildCborArray {
                add(certBstr)
                add(certBstr)
            })
        }
        val prettyCertArrayCdn = Cdn.encode(certArrayMap, CdnGeneratorOptions.Pretty)
        assertTrue(prettyCertArrayCdn.contains("33: [\n    # Subject DN: CN=Test Cert\n    # Issuer DN: CN=Test Cert\n    cert'''\n"))
        assertFalse(prettyCertArrayCdn.contains("[\n\n"))
        assertFalse(prettyCertArrayCdn.contains("''',\n\n"))

        val parsedBack = Cdn.parse(cdnWithCert)
        assertEquals(certBstr, parsedBack)

        val cdnWithoutCert = Cdn.encode(certBstr, CdnGeneratorOptions(useEmbeddedCertsOpportunistically = false))
        assertTrue(cdnWithoutCert.startsWith("h'"))
    }

    @Test
    fun testComments() {
        val cdnWithComments = """
            // This is a line comment
            {
                /* block comment */
                "foo": /* inside map */ "bar" // trailing comment
            }
        """.trimIndent()

        val parsed = Cdn.parse(cdnWithComments)
        assertEquals(buildCborMap { put("foo", "bar") }, parsed)
    }

    @Test
    fun testApplicationExtensions() {
        val dtParsed = Cdn.parse("dt'2026-07-27T16:00:00Z'")
        assertEquals(Tagged(Tagged.DATE_TIME_STRING, Tstr("2026-07-27T16:00:00Z")), dtParsed)

        val ipv4Parsed = Cdn.parse("ip'192.168.1.1'")
        assertEquals(Tagged(52L, Bstr(ByteString(192.toByte(), 168.toByte(), 1, 1))), ipv4Parsed)

        val ipv6Parsed = Cdn.parse("ip'2001:db8::1'")
        assertTrue(ipv6Parsed is Tagged && ipv6Parsed.tagNumber == 54L)

        assertEquals("dt'2026-07-27T16:00:00Z'", Cdn.encode(dtParsed))
        assertEquals("ip'192.168.1.1'", Cdn.encode(ipv4Parsed))
    }

    @Test
    fun testSequenceParsing() {
        val seqText = "1, 2, \"hello\", true"
        val sequence = Cdn.parseSequence(seqText)
        assertEquals(4, sequence.size)
        assertEquals(Uint(1UL), sequence[0])
        assertEquals(Uint(2UL), sequence[1])
        assertEquals(Tstr("hello"), sequence[2])
        assertEquals(Simple.TRUE, sequence[3])
    }

    @Test
    fun testPrettyPrintOptions() {
        val map = buildCborMap { put("a", 1); put("b", 2) }
        val prettyCdn = Cdn.encode(map, CdnGeneratorOptions.Pretty)
        assertTrue(prettyCdn.contains("\n"))
        assertTrue(prettyCdn.contains("  \"a\": 1"))
    }

    @Test
    fun testSyntaxErrors() {
        val ex = assertFailsWith<CdnException> {
            Cdn.parse("{ invalid json }")
        }
        assertTrue(ex.message!!.contains("CDN parse error"))
    }

    @Test
    fun testCustomExtensionRegistryPassing() {
        val customRegistry = CdnExtensionRegistry()
        customRegistry.register(object : CdnExtension {
            override val identifier: String = "custom"
            override fun parseLiteral(content: String, delimiter: Char): DataItem {
                return Tstr("CUSTOM:$content")
            }
            override fun format(item: DataItem, options: CdnGeneratorOptions, indent: Int): String? {
                if (item is Tstr && item.value.startsWith("CUSTOM:")) {
                    return "custom'${item.value.removePrefix("CUSTOM:")}'"
                }
                return null
            }
        })

        val item = Cdn.parse("custom'hello'", customRegistry)
        assertEquals(Tstr("CUSTOM:hello"), item)
        val formatted = Cdn.encode(item, customRegistry)
        assertEquals("custom'hello'", formatted)
    }

    @Test
    fun testFloatExponentAndEmbeddedSequence() {
        val floatItem = Cdn.parse("1.5e-3")
        assertTrue(floatItem is CborDouble)
        assertEquals(0.0015, (floatItem as CborDouble).value, 1e-9)

        val embeddedSeq = Cdn.parse("<< 10, 20 >>")
        assertTrue(embeddedSeq is Bstr)
        val bytes = embeddedSeq.asBstr
        val (offset1, decoded1) = Cbor.decode(bytes, 0)
        val (_, decoded2) = Cbor.decode(bytes, offset1)
        assertEquals(Uint(10UL), decoded1)
        assertEquals(Uint(20UL), decoded2)

        val taggedSeq = Cdn.parse("24(<< 10, 20 >>)")
        assertTrue(taggedSeq is Tagged && taggedSeq.tagNumber == 24L)
        val taggedBytes = (taggedSeq.taggedItem as Bstr).value
        val (tOffset1, tDecoded1) = Cbor.decode(taggedBytes, 0)
        val (_, tDecoded2) = Cbor.decode(taggedBytes, tOffset1)
        assertEquals(Uint(10UL), tDecoded1)
        assertEquals(Uint(20UL), tDecoded2)
    }

    @Test
    fun testUserCoseKeySnippetWithSlashAndHashComments() {
        val snippet = """
            {
             /kty/ 1 : 4, # Symmetric
             /alg/ 3 : 5, # HMAC 256-256
              /k/ -1 : h'6684523ab17337f173500e5728c628547cb37df
                         e68449c65f885d1b73b49eae1'
            }
        """.trimIndent()
        val item = Cdn.parse(snippet)
        assertTrue(item is CborMap)
        val map = item as CborMap
        assertEquals(Uint(4UL), map[Uint(1UL)])
        assertEquals(Uint(5UL), map[Uint(3UL)])
        assertTrue(map[Nint(1UL)] is Bstr)
        val kBytes = (map[Nint(1UL)] as Bstr).value
        assertEquals(32, kBytes.size)
    }

    @Test
    fun testRoundtrip() {
        val items = listOf(
            Uint(42UL),
            Nint(99UL),
            CborDouble(12.34),
            Tstr("roundtrip test"),
            Bstr(ByteString(0x0a, 0x0b, 0x0c)),
            buildCborArray { add("element"); add(true) },
            buildCborMap { put("x", 10); put("y", 20) },
            Tagged(0L, Tstr("2026-07-27T16:00:00Z"))
        )

        for (item in items) {
            val cdnStr = Cdn.encode(item)
            val decodedItem = Cdn.parse(cdnStr)
            assertEquals(item, decodedItem, "Roundtrip failed for item: $item")
        }
    }

    @Test
    fun testOpportunisticCoseSign1() {
        val protectedMap = buildCborMap {
            put(1, -7)
            put(33, Bstr("certData".encodeToByteString()))
        }
        val protectedBytes = Cbor.encode(protectedMap)
        val coseSign1 = Tagged(
            18L,
            buildCborArray {
                add(Bstr(protectedBytes))
                add(buildCborMap {})
                add(Bstr("payload".encodeToByteString()))
                add(Bstr("signature".encodeToByteString()))
            }
        )

        val prettyAnnotated = Cdn.encode(coseSign1, CdnGeneratorOptions.Pretty)
        assertTrue(prettyAnnotated.contains("# COSE_Sign1"))
        assertTrue(prettyAnnotated.contains("/protected/"))
        assertTrue(prettyAnnotated.contains("/unprotected/"))
        assertTrue(prettyAnnotated.contains("/payload/"))
        assertTrue(prettyAnnotated.contains("/signature/"))
        assertTrue(prettyAnnotated.contains("/alg/"))
        assertTrue(prettyAnnotated.contains("# ES256: ECDSA with SHA-256"))
        assertTrue(prettyAnnotated.contains("/x5chain/"))

        val roundtripItem = Cdn.parse(prettyAnnotated)
        assertEquals(coseSign1, roundtripItem)
    }

    @Test
    fun testOpportunisticCoseMac0() {
        val protectedMap = buildCborMap {
            put(1, 5)
        }
        val protectedBytes = Cbor.encode(protectedMap)
        val coseMac0 = Tagged(
            17L,
            buildCborArray {
                add(Bstr(protectedBytes))
                add(buildCborMap {})
                add(Bstr("payload".encodeToByteString()))
                add(Bstr("macTag".encodeToByteString()))
            }
        )

        val prettyAnnotated = Cdn.encode(coseMac0, CdnGeneratorOptions.Pretty)
        assertTrue(prettyAnnotated.contains("# COSE_Mac0"))
        assertTrue(prettyAnnotated.contains("/protected/"))
        assertTrue(prettyAnnotated.contains("/unprotected/"))
        assertTrue(prettyAnnotated.contains("/payload/"))
        assertTrue(prettyAnnotated.contains("/tag/"))
        assertTrue(prettyAnnotated.contains("/alg/"))
        assertTrue(prettyAnnotated.contains("# HMAC_SHA256: HMAC with SHA-256"))

        val roundtripItem = Cdn.parse(prettyAnnotated)
        assertEquals(coseMac0, roundtripItem)
    }

    @Test
    fun testOpportunisticUntaggedCoseMac0() {
        val protectedMap = buildCborMap {
            put(1, 5)
        }
        val protectedBytes = Cbor.encode(protectedMap)
        val untaggedCoseMac0 = buildCborArray {
            add(Bstr(protectedBytes))
            add(buildCborMap {})
            add(Bstr("payload".encodeToByteString()))
            add(Bstr("macTag".encodeToByteString()))
        }

        val prettyAnnotated = Cdn.encode(untaggedCoseMac0, CdnGeneratorOptions.Pretty)
        assertTrue(prettyAnnotated.contains("# COSE_Mac0"))
        assertTrue(prettyAnnotated.contains("/protected/"))
        assertTrue(prettyAnnotated.contains("/unprotected/"))
        assertTrue(prettyAnnotated.contains("/payload/"))
        assertTrue(prettyAnnotated.contains("/tag/"))
        assertTrue(prettyAnnotated.contains("/alg/"))
        assertTrue(prettyAnnotated.contains("# HMAC_SHA256: HMAC with SHA-256"))

        val roundtripItem = Cdn.parse(prettyAnnotated)
        assertEquals(untaggedCoseMac0, roundtripItem)
    }

    @Test
    fun testOpportunisticCoseKey() {
        val ecKey = buildCborMap {
            put(1, 2)
            put(3, -7)
            put(-1, 1)
            put(-2, Bstr(ByteString(ByteArray(32))))
            put(-3, Bstr(ByteString(ByteArray(32))))
        }

        val prettyAnnotated = Cdn.encode(ecKey, CdnGeneratorOptions.Pretty)
        assertTrue(prettyAnnotated.contains("# COSE_Key"))
        assertTrue(prettyAnnotated.contains("/kty/ 1: 2, # EC2"))
        assertTrue(prettyAnnotated.contains("/alg/ 3: -7, # ES256: ECDSA with SHA-256"))
        assertTrue(prettyAnnotated.contains("/crv/ -1: 1, # P-256"))
        assertTrue(prettyAnnotated.contains("/x/ -2"))
        assertTrue(prettyAnnotated.contains("/y/ -3"))

        val roundtripItem = Cdn.parse(prettyAnnotated)
        assertEquals(ecKey, roundtripItem)
    }

    @Test
    fun testOpportunisticCoseRawBytesDoNotDecodeAsEmbeddedCbor() {
        // 0x81 0x18 0x2a is valid CBOR ([42]); raw cryptographic fields in COSE structures
        // must still format as h'...' rather than << [42] >>.
        val validCborBytes = Cbor.encode(buildCborArray { add(42) })
        val protectedHeader = Cbor.encode(
            buildCborMap {
                put(1L, -7L)
                putCborArray(34L) {
                    add(-16L)
                    add(validCborBytes)
                }
            }
        )
        val payload = Cbor.encode(buildCborMap { put("claim", "value") })
        val taggedSign1 = Tagged(
            Tagged.COSE_SIGN1,
            buildCborArray {
                add(protectedHeader)
                add(buildCborMap { put(5L, validCborBytes) })
                add(payload)
                add(validCborBytes)
            }
        )
        val untaggedMac0 = buildCborArray {
            add(Cbor.encode(buildCborMap { put(1L, 5L) }))
            add(buildCborMap {})
            add(payload)
            add(validCborBytes)
        }
        val ecKey = buildCborMap {
            put(1L, 2L)
            put(-1L, 1L)
            put(-2L, validCborBytes)
            put(-3L, validCborBytes)
            put(-4L, validCborBytes)
        }
        val symKey = buildCborMap {
            put(1L, 4L)
            put(3L, 5L)
            put(-1L, validCborBytes)
        }

        val sign1Pretty = Cdn.encode(taggedSign1, CdnGeneratorOptions.Pretty)
        assertTrue(sign1Pretty.contains("/signature/ h'81182a'"), sign1Pretty)
        assertTrue(sign1Pretty.contains("h'81182a'"), sign1Pretty)
        assertFalse(sign1Pretty.contains("<< [\n    42\n  ] >>"), sign1Pretty)
        assertEquals(taggedSign1, Cdn.parse(sign1Pretty))

        val sign1Unannotated = Cdn.encode(
            taggedSign1,
            CdnGeneratorOptions(useEmbeddedCborOpportunistically = true, annotateCoseOpportunistically = false)
        )
        assertTrue(sign1Unannotated.endsWith(", h'81182a'])"), sign1Unannotated)

        val mac0Pretty = Cdn.encode(untaggedMac0, CdnGeneratorOptions.Pretty)
        assertTrue(mac0Pretty.contains("/tag/ h'81182a'"), mac0Pretty)
        assertEquals(untaggedMac0, Cdn.parse(mac0Pretty))

        val ecKeyPretty = Cdn.encode(ecKey, CdnGeneratorOptions.Pretty)
        assertTrue(ecKeyPretty.contains("/x/ -2: h'81182a'"), ecKeyPretty)
        assertTrue(ecKeyPretty.contains("/y/ -3: h'81182a'"), ecKeyPretty)
        assertTrue(ecKeyPretty.contains("/d/ -4: h'81182a'"), ecKeyPretty)
        assertEquals(ecKey, Cdn.parse(ecKeyPretty))

        val symKeyPretty = Cdn.encode(symKey, CdnGeneratorOptions.Pretty)
        assertTrue(symKeyPretty.contains("/k/ -1: h'81182a'"), symKeyPretty)
        assertEquals(symKey, Cdn.parse(symKeyPretty))
    }

    @Test
    fun testOpportunisticCoseDisabled() {
        val ecKey = buildCborMap {
            put(1, 2)
            put(3, -7)
            put(-1, 1)
        }
        val noCoseOptions = CdnGeneratorOptions(prettyPrint = true, annotateCoseOpportunistically = false)
        val text = Cdn.encode(ecKey, noCoseOptions)
        assertTrue(!text.contains("/ kty /"))
        assertTrue(!text.contains("# EC2"))
    }

    private fun buildNestedTag24Bytes(levels: Int, innerEncoded: ByteString): ByteString {
        val buf = ByteArray(innerEncoded.size + levels * 7)
        var start = buf.size - innerEncoded.size
        innerEncoded.copyInto(buf, start)
        repeat(levels) {
            val payloadLen = buf.size - start
            val headerLen = when {
                payloadLen < 24 -> 1
                payloadLen < 256 -> 2
                payloadLen < 65536 -> 3
                else -> 5
            }
            start -= (2 + headerLen)
            buf[start] = 0xd8.toByte()
            buf[start + 1] = 0x18.toByte()
            val bstrPos = start + 2
            when (headerLen) {
                1 -> buf[bstrPos] = (0x40 or payloadLen).toByte()
                2 -> {
                    buf[bstrPos] = 0x58.toByte()
                    buf[bstrPos + 1] = payloadLen.toByte()
                }
                3 -> {
                    buf[bstrPos] = 0x59.toByte()
                    buf[bstrPos + 1] = (payloadLen ushr 8).toByte()
                    buf[bstrPos + 2] = payloadLen.toByte()
                }
                else -> {
                    buf[bstrPos] = 0x5a.toByte()
                    buf[bstrPos + 1] = (payloadLen ushr 24).toByte()
                    buf[bstrPos + 2] = (payloadLen ushr 16).toByte()
                    buf[bstrPos + 3] = (payloadLen ushr 8).toByte()
                    buf[bstrPos + 4] = payloadLen.toByte()
                }
            }
        }
        return ByteString(buf, start, buf.size)
    }

    @Test
    fun testCdnEmbeddedCborRecursionBounds() {
        // Positive control: shallow nested tag-24 (5 levels) and opportunistic Bstr (5 levels)
        val shallowTag24 = Cbor.decode(buildNestedTag24Bytes(5, Cbor.encode(Tstr("ok"))))
        assertEquals("24(<< ".repeat(5) + "\"ok\"" + " >>)".repeat(5), Cdn.encode(shallowTag24))

        var shallowBstr: DataItem = Uint(7UL)
        repeat(5) {
            shallowBstr = Bstr(Cbor.encode(buildCborArray { add(shallowBstr) }))
        }
        assertEquals("<< [".repeat(5) + "7" + "] >>".repeat(5), Cdn.encode(shallowBstr))

        // Deep nested tag-24 (200 and 5,000 levels) in both Default and Pretty modes
        for (depth in listOf(200, 5_000)) {
            val deepBytes = buildNestedTag24Bytes(depth, Cbor.encode(Tstr("deep")))
            val deepItem = Cbor.decode(deepBytes)
            for (opts in listOf(CdnGeneratorOptions.Default, CdnGeneratorOptions.Pretty)) {
                val cdnFromItem = Cdn.encode(deepItem, opts)
                assertTrue(cdnFromItem.contains("..."), "Missing ellipsis for depth $depth")
                val cdnFromBytes = Cdn.encode(deepBytes, opts)
                assertTrue(cdnFromBytes.contains("..."), "Missing ellipsis for bytes depth $depth")
            }
        }

        // Deep opportunistic embedded Bstr (Bstr(encode(CborArray(Bstr(...)))), 200 levels)
        var deepOpportunistic: DataItem = Uint(1UL)
        repeat(200) {
            deepOpportunistic = Bstr(Cbor.encode(buildCborArray { add(deepOpportunistic) }))
        }
        val opportunisticCdn = Cdn.encode(deepOpportunistic)
        assertTrue(opportunisticCdn.contains("<< ["))
        assertTrue(opportunisticCdn.contains("h'"))

        // Deep RawCbor (direct and nested) via Cdn.encode()
        val deepArrayBytes = ByteString(ByteArray(201) { 0x81.toByte() }.apply { this[200] = 0x00 })
        assertEquals("...", Cdn.encode(RawCbor(deepArrayBytes)))
        val sixtyArrayBytes = ByteString(ByteArray(61) { 0x81.toByte() }.apply { this[60] = 0x00 })
        var nestedRawContainer: DataItem = RawCbor(sixtyArrayBytes)
        repeat(60) {
            nestedRawContainer = CborArray(mutableListOf(nestedRawContainer))
        }
        assertTrue(Cdn.encode(nestedRawContainer).contains("..."))

        // Malformed inner tag-24 inside a valid outer tag-24 falls back cleanly without double-decoding
        val malformedNested = Tagged(
            Tagged.ENCODED_CBOR,
            Bstr(Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(ByteString(0xff.toByte()))))),
        )
        assertEquals("24(<< 24(h'ff') >>)", Cdn.encode(malformedNested))
    }
}
