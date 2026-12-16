package org.multipaz

import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.claim.MdocClaim
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.documenttype.DocumentAttribute
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.MdocDataElement
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.sdjwt.DelegatedSdJwt
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.util.toBase64Url
import org.multipaz.util.zlibDeflate
import org.multipaz.verification.VerificationUtil
import org.multipaz.webtoken.buildJwt
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class RecursionBoundsJvmTest {

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private fun runOnSmallStack(
        stackSizeBytes: Long = 512L * 1024L,
        block: suspend () -> Unit,
    ) {
        var thrown: Throwable? = null
        val thread = Thread(
            null,
            {
                try {
                    runBlocking { block() }
                } catch (t: Throwable) {
                    thrown = t
                }
            },
            "recursion-bounds-probe",
            stackSizeBytes,
        )
        thread.start()
        thread.join()
        thrown?.let { throw it }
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

    private fun buildOpportunisticBstrArrayBytes(levels: Int, innerEncoded: ByteString): ByteString {
        val buf = ByteArray(innerEncoded.size + levels * 6)
        var start = buf.size - innerEncoded.size
        innerEncoded.copyInto(buf, start)
        repeat(levels) {
            val arrayEncodedLen = buf.size - start + 1 // [item] -> 0x81 + inner
            start -= 1
            buf[start] = 0x81.toByte()
            val headerLen = when {
                arrayEncodedLen < 24 -> 1
                arrayEncodedLen < 256 -> 2
                arrayEncodedLen < 65536 -> 3
                else -> 5
            }
            start -= headerLen
            when (headerLen) {
                1 -> buf[start] = (0x40 or arrayEncodedLen).toByte()
                2 -> {
                    buf[start] = 0x58.toByte()
                    buf[start + 1] = arrayEncodedLen.toByte()
                }
                3 -> {
                    buf[start] = 0x59.toByte()
                    buf[start + 1] = (arrayEncodedLen ushr 8).toByte()
                    buf[start + 2] = arrayEncodedLen.toByte()
                }
                else -> {
                    buf[start] = 0x5a.toByte()
                    buf[start + 1] = (arrayEncodedLen ushr 24).toByte()
                    buf[start + 2] = (arrayEncodedLen ushr 16).toByte()
                    buf[start + 3] = (arrayEncodedLen ushr 8).toByte()
                    buf[start + 4] = arrayEncodedLen.toByte()
                }
            }
        }
        return ByteString(buf, start, buf.size)
    }

    private suspend fun signRawEs256Jws(
        privKey: EcPrivateKey,
        headerJson: String,
        bodyJson: String,
    ): String {
        val headerB64 = headerJson.encodeToByteString().toBase64Url()
        val bodyB64 = bodyJson.encodeToByteString().toBase64Url()
        val sig = Crypto.sign(
            key = privKey,
            signatureAlgorithm = Algorithm.ES256,
            message = "$headerB64.$bodyB64".encodeToByteString(),
        )
        return "$headerB64.$bodyB64.${sig.toCoseEncoded().toBase64Url()}"
    }

    private fun nestedObjectJsonString(depth: Int, leaf: String = "\"ok\""): String {
        val sb = StringBuilder()
        repeat(depth) { sb.append("{\"a\":") }
        sb.append(leaf)
        repeat(depth) { sb.append('}') }
        return sb.toString()
    }

    private fun nestedArrayJsonString(depth: Int, leaf: String = "\"ok\""): String {
        val sb = StringBuilder()
        repeat(depth) { sb.append('[') }
        sb.append(leaf)
        repeat(depth) { sb.append(']') }
        return sb.toString()
    }

    private suspend fun buildChainedObjectDisclosures(chainLength: Int): Pair<List<String>, String> {
        val leafSalt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url()
        val leafDisc = """["$leafSalt","leaf","ok"]""".encodeToByteString().toBase64Url()
        val disclosures = mutableListOf(leafDisc)
        var prevDigest = Crypto.digest(Algorithm.SHA256, leafDisc.encodeToByteString()).toBase64Url()
        for (i in 1 until chainLength) {
            val salt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url()
            val disc = """["$salt","k$i",{"_sd":["$prevDigest"]}]"""
                .encodeToByteString()
                .toBase64Url()
            disclosures.add(disc)
            prevDigest = Crypto.digest(Algorithm.SHA256, disc.encodeToByteString()).toBase64Url()
        }
        return Pair(disclosures, prevDigest)
    }

    private suspend fun buildChainedArrayDisclosures(chainLength: Int): Pair<List<String>, String> {
        val leafSalt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url()
        val leafDisc = """["$leafSalt","ok"]""".encodeToByteString().toBase64Url()
        val disclosures = mutableListOf(leafDisc)
        var prevDigest = Crypto.digest(Algorithm.SHA256, leafDisc.encodeToByteString()).toBase64Url()
        for (i in 1 until chainLength) {
            val salt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url()
            val disc = """["$salt",[{"...":"$prevDigest"}]]"""
                .encodeToByteString()
                .toBase64Url()
            disclosures.add(disc)
            prevDigest = Crypto.digest(Algorithm.SHA256, disc.encodeToByteString()).toBase64Url()
        }
        return Pair(disclosures, prevDigest)
    }

    @Test
    fun testCborAndCdnOnSmallStack() = runOnSmallStack {
        val attr = DocumentAttribute(
            type = DocumentAttributeType.ComplexType,
            identifier = "test_attr",
            displayName = "Test Attr",
            description = "Test attribute",
        )

        // Shallow positive control (10 tag-24 levels)
        val shallowBytes = buildNestedTag24Bytes(10, Cbor.encode(Tstr("ok")))
        val shallowItem = Cbor.decode(shallowBytes)
        assertTrue(Cbor.toDiagnostics(shallowItem).contains("\"ok\""))
        assertTrue(Cdn.encode(shallowItem).contains("\"ok\""))
        assertTrue(
            MdocClaim(
                displayName = "Shallow",
                attribute = attr,
                docType = "org.example.doc",
                namespaceName = "org.example.ns",
                dataElementName = "elem",
                value = shallowItem,
            ).render().contains("\"ok\"")
        )
        assertTrue(MdocDataElement(attr, mandatory = false).renderValue(shallowItem).contains("\"ok\""))

        // 5,000-level nested tag-24
        val deepTag24Bytes = buildNestedTag24Bytes(5_000, Cbor.encode(Tstr("deep")))
        val deepTag24Item = Cbor.decode(deepTag24Bytes)
        assertTrue(Cbor.toDiagnostics(deepTag24Item).contains("..."))
        assertTrue(Cbor.toDiagnostics(deepTag24Bytes).contains("..."))
        assertTrue(Cdn.encode(deepTag24Item).contains("..."))
        assertTrue(Cdn.encode(deepTag24Bytes).contains("..."))
        assertTrue(
            MdocClaim(
                displayName = "Deep",
                attribute = attr,
                docType = "org.example.doc",
                namespaceName = "org.example.ns",
                dataElementName = "elem",
                value = deepTag24Item,
            ).render().contains("...")
        )
        assertTrue(MdocDataElement(attr, mandatory = false).renderValue(deepTag24Item).contains("..."))

        // 5,000-level opportunistic Bstr(CborArray(...))
        val deepOpportunistic = Cbor.decode(
            buildOpportunisticBstrArrayBytes(5_000, Cbor.encode(Tstr("leaf")))
        )
        assertTrue(Cdn.encode(deepOpportunistic).contains("<< ["))
    }

    @Test
    fun testSdJwtAndDelegatedAndVerificationOnSmallStack() = runOnSmallStack {
        val now = Clock.System.now()
        val issuerPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val holderPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerAnon = AsymmetricKey.anonymous(issuerPrivKey, Algorithm.ES256)
        val issuerCert = X509Cert.Builder(
            publicKey = issuerPrivKey.publicKey,
            signingKey = issuerAnon,
            serialNumber = ASN1Integer(10L),
            subject = X500Name.fromName("CN=SmallStack Issuer"),
            issuer = X500Name.fromName("CN=SmallStack Issuer"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ).setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE)).build()
        val certifiedIssuer = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(issuerCert)),
            privateKey = issuerPrivKey,
        )
        val x5cJson = X509CertChain(listOf(issuerCert)).toX5c(excludeRoot = false).toString()
        val issuerHeader = """{"alg":"ES256","typ":"dc+sd-jwt","x5c":$x5cJson}"""

        // Shallow positive control (5 JSON levels, 5 chained disclosures)
        val (shallowDiscs, shallowRootDigest) = buildChainedObjectDisclosures(5)
        var shallowNested: JsonObject = buildJsonObject { put("leaf", "ok") }
        repeat(4) {
            val child = shallowNested
            shallowNested = buildJsonObject { put("a", child) }
        }
        val shallowJws = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") { add(shallowRootDigest) }
            put("nested", shallowNested)
            put("cnf", buildJsonObject { put("jwk", holderPrivKey.publicKey.toJwk()) })
        }
        val shallowCompact = "$shallowJws~${shallowDiscs.joinToString("~")}~"
        val shallowSdJwt = SdJwt.fromCompactSerialization(shallowCompact)
        assertTrue(shallowSdJwt.verify(issuerPrivKey.publicKey).containsKey("k4"))
        assertTrue(shallowSdJwt.filter { _, _ -> true }.disclosures.size == 5)
        val shallowValResult = shallowSdJwt.validate(now = now)
        assertFalse(shallowValResult.hasErrors, "Unexpected validation errors: ${shallowValResult.errors}")
        val shallowKb = shallowSdJwt.present(
            signingKey = AsymmetricKey.anonymous(holderPrivKey, Algorithm.ES256),
            nonce = "small-nonce",
            audience = "https://verifier.example",
            creationTime = now,
        )
        VerificationUtil.verifySdJwtPresentation(
            compactSerialization = shallowKb.compactSerialization,
            nonce = "small-nonce",
            documentTypeRepository = null,
            transactionData = emptyList(),
            now = now,
            expectedAudience = "https://verifier.example",
        )

        // 4,000-level JSON objects & arrays in payload, header, disclosure value, KB-JWT,
        // VerificationUtil, DelegatedSdJwt, and ISO-embedded OtherDocument
        val baseSdJwt = SdJwt.create(
            issuerKey = certifiedIssuer,
            kbKey = holderPrivKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", "urn:example:vct")
                put("nbf", (now - 1.days).epochSeconds)
                put("exp", (now + 10.days).epochSeconds)
            },
            creationTime = now,
        )
        val baseSdHash = Crypto.digest(
            Algorithm.SHA256,
            baseSdJwt.compactSerialization.encodeToByteString(),
        ).toBase64Url()

        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            add(ByteString(1, 2, 3))
        }
        val taggedTranscript = Tagged(
            tagNumber = Tagged.ENCODED_CBOR,
            taggedItem = Bstr(Cbor.encode(sessionTranscript)),
        )
        val sessionTranscriptHash = Crypto.digest(
            Algorithm.SHA256,
            Cbor.encode(taggedTranscript),
        ).toBase64Url()

        for (deepExpr in listOf(nestedObjectJsonString(4_000), nestedArrayJsonString(4_000))) {
            val deepPayloadCompact = signRawEs256Jws(
                issuerPrivKey,
                issuerHeader,
                """{"iss":"https://issuer.example","vct":"urn:example:vct","d":$deepExpr}""",
            ) + "~"
            assertFailsWith<IllegalArgumentException> { SdJwt.fromCompactSerialization(deepPayloadCompact) }
            assertFailsWith<IllegalArgumentException> {
                VerificationUtil.verifySdJwtPresentation(
                    compactSerialization = deepPayloadCompact,
                    nonce = "small-nonce",
                    documentTypeRepository = null,
                    transactionData = emptyList(),
                    now = now,
                    expectedAudience = "https://verifier.example",
                    keyBindingRequired = false,
                )
            }

            val deepPayloadDr = buildDeviceResponse(
                sessionTranscript = sessionTranscript,
                status = DeviceResponse.STATUS_OK,
            ) {
                addOtherDocument(
                    OtherDocument(
                        docFormat = "dc+sd-jwt",
                        data = deepPayloadCompact.encodeToByteString().zlibDeflate(),
                    )
                )
            }
            assertFailsWith<IllegalArgumentException> {
                deepPayloadDr.verify(sessionTranscript = sessionTranscript, atTime = now)
            }

            val deepHeaderCompact = signRawEs256Jws(
                issuerPrivKey,
                """{"alg":"ES256","typ":"dc+sd-jwt","x5c":$x5cJson,"d":$deepExpr}""",
                """{"iss":"https://issuer.example","vct":"urn:example:vct"}""",
            ) + "~"
            assertFailsWith<IllegalArgumentException> { SdJwt.fromCompactSerialization(deepHeaderCompact) }

            val deepDisc = """["salt_small_4k","claim",$deepExpr]""".encodeToByteString().toBase64Url()
            val deepDiscDigest = Crypto.digest(Algorithm.SHA256, deepDisc.encodeToByteString()).toBase64Url()
            val deepDiscJws = signRawEs256Jws(
                issuerPrivKey,
                issuerHeader,
                """{"iss":"https://issuer.example","vct":"urn:example:vct","nbf":${(now - 1.days).epochSeconds},"exp":${(now + 10.days).epochSeconds},"_sd_alg":"sha-256","_sd":["$deepDiscDigest"]}""",
            )
            val deepDiscCompact = "$deepDiscJws~$deepDisc~"
            val deepDiscSdJwt = SdJwt.fromCompactSerialization(deepDiscCompact)
            assertFailsWith<IllegalArgumentException> { deepDiscSdJwt.verify(issuerPrivKey.publicKey) }
            assertFailsWith<IllegalArgumentException> { deepDiscSdJwt.filter { _, _ -> true } }
            assertTrue(deepDiscSdJwt.validate(now = now).hasErrors)
            assertFailsWith<IllegalArgumentException> {
                VerificationUtil.verifySdJwtPresentation(
                    compactSerialization = deepDiscCompact,
                    nonce = "small-nonce",
                    documentTypeRepository = null,
                    transactionData = emptyList(),
                    now = now,
                    expectedAudience = "https://verifier.example",
                    keyBindingRequired = false,
                )
            }

            val deepKbHeader = signRawEs256Jws(
                holderPrivKey,
                """{"alg":"ES256","typ":"kb+jwt","d":$deepExpr}""",
                """{"nonce":"n","aud":"a","sd_hash":"$baseSdHash"}""",
            )
            assertFailsWith<IllegalArgumentException> {
                SdJwtKb.fromCompactSerialization(baseSdJwt.compactSerialization + deepKbHeader)
            }

            val deepKbBody = signRawEs256Jws(
                holderPrivKey,
                """{"alg":"ES256","typ":"kb+jwt"}""",
                """{"nonce":"n","aud":"a","sd_hash":"$baseSdHash","d":$deepExpr}""",
            )
            assertFailsWith<IllegalArgumentException> {
                SdJwtKb.fromCompactSerialization(baseSdJwt.compactSerialization + deepKbBody)
            }

            val deepHopJws = signRawEs256Jws(
                holderPrivKey,
                """{"alg":"ES256","typ":"kb+sd-jwt"}""",
                """{"nonce":"n","aud":"a","sd_hash":"$baseSdHash","iat":${now.epochSeconds},"delegate_payload":[$deepExpr]}""",
            )
            assertFailsWith<IllegalArgumentException> {
                DelegatedSdJwt.fromCompactSerialization("${baseSdJwt.compactSerialization}~$deepHopJws~")
            }
        }

        // 500 chained shallow disclosures through SdJwt, VerificationUtil, OtherDocument, and DelegatedSdJwt
        val (obj500Discs, obj500Digest) = buildChainedObjectDisclosures(500)
        val obj500Jws = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") { add(obj500Digest) }
            put("nbf", (now - 1.days).epochSeconds)
            put("exp", (now + 10.days).epochSeconds)
            put("cnf", buildJsonObject { put("jwk", holderPrivKey.publicKey.toJwk()) })
        }
        val obj500Compact = "$obj500Jws~${obj500Discs.joinToString("~")}~"
        val obj500SdJwt = SdJwt.fromCompactSerialization(obj500Compact)
        assertFailsWith<IllegalArgumentException> { obj500SdJwt.verify(issuerPrivKey.publicKey) }
        assertFailsWith<IllegalArgumentException> { obj500SdJwt.filter { _, _ -> true } }
        assertTrue(obj500SdJwt.validate(now = now).hasErrors)

        val (arr500Discs, arr500Digest) = buildChainedArrayDisclosures(500)
        val arr500Jws = buildJwt(
            type = "dc+sd-jwt",
            key = certifiedIssuer,
            creationTime = now,
            expiresIn = 10.days,
        ) {
            put("iss", "https://issuer.example")
            put("vct", "urn:example:vct")
            put("_sd_alg", "sha-256")
            putJsonArray("arr") { add(buildJsonObject { put("...", arr500Digest) }) }
        }
        val arr500Compact = "$arr500Jws~${arr500Discs.joinToString("~")}~"
        val arr500SdJwt = SdJwt.fromCompactSerialization(arr500Compact)
        assertFailsWith<IllegalArgumentException> { arr500SdJwt.verify(issuerPrivKey.publicKey) }
        assertFailsWith<IllegalArgumentException> { arr500SdJwt.filter { _, _ -> true } }
        assertTrue(arr500SdJwt.validate(now = now).hasErrors)

        // ISO-embedded OtherDocument with 500 chained shallow disclosures inside DeviceResponse.verify()
        val kbFor500 = buildJwt(
            type = "kb+jwt",
            key = AsymmetricKey.anonymous(holderPrivKey, Algorithm.ES256),
            creationTime = now,
        ) {
            put("nonce", sessionTranscriptHash)
            put("aud", sessionTranscriptHash)
            put(
                "sd_hash",
                Crypto.digest(Algorithm.SHA256, obj500Compact.encodeToByteString()).toBase64Url(),
            )
        }
        val chainedOtherDocDr = buildDeviceResponse(
            sessionTranscript = sessionTranscript,
            status = DeviceResponse.STATUS_OK,
        ) {
            addOtherDocument(
                OtherDocument(
                    docFormat = "dc+sd-jwt",
                    data = (obj500Compact + kbFor500).encodeToByteString().zlibDeflate(),
                )
            )
        }
        assertFailsWith<IllegalArgumentException> {
            chainedOtherDocDr.verify(sessionTranscript = sessionTranscript, atTime = now)
        }

        // DelegatedSdJwt with 500 chained shallow disclosures in a delegation hop
        val chainedHopJws = buildJwt(
            type = "kb+sd-jwt",
            key = AsymmetricKey.anonymous(holderPrivKey, Algorithm.ES256),
            creationTime = now,
        ) {
            put("nonce", "n")
            put("aud", "a")
            put("sd_hash", baseSdHash)
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") { add(obj500Digest) }
            putJsonArray("delegate_payload") { add(buildJsonObject { put("scope", "read") }) }
        }
        val chainedDelegated = DelegatedSdJwt.fromCompactSerialization(
            "${baseSdJwt.compactSerialization}~$chainedHopJws~${obj500Discs.joinToString("~")}~"
        )
        assertFailsWith<IllegalArgumentException> {
            chainedDelegated.verify(
                issuerKey = issuerPrivKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { true },
            )
        }
    }
}
