package org.multipaz.crypto

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.securearea.KeyLockedException
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.appendInt32
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromBase64UrlBytes
import org.multipaz.util.fromHex
import org.multipaz.util.toBase64Url
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class JsonWebEncryptionTests {
    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    @Test fun roundTrip_P256_A128GCM() = roundtrip(EcCurve.P256, Algorithm.A128GCM, false)
    @Test fun roundTrip_P384_A128GCM() = roundtrip(EcCurve.P384, Algorithm.A128GCM, false)
    @Test fun roundTrip_P521_A128GCM() = roundtrip(EcCurve.P521, Algorithm.A128GCM, false)
    @Test fun roundTrip_B256_A128GCM() = roundtrip(EcCurve.BRAINPOOLP256R1, Algorithm.A128GCM, false)
    @Test fun roundTrip_B320_A128GCM() = roundtrip(EcCurve.BRAINPOOLP320R1, Algorithm.A128GCM, false)
    @Test fun roundTrip_B384_A128GCM() = roundtrip(EcCurve.BRAINPOOLP384R1, Algorithm.A128GCM, false)
    @Test fun roundTrip_B512_A128GCM() = roundtrip(EcCurve.BRAINPOOLP512R1, Algorithm.A128GCM, false)
    @Test fun roundTrip_X25519_A128GCM() = roundtrip(EcCurve.X25519, Algorithm.A128GCM, false)
    @Test fun roundTrip_X448_A128GCM() = roundtrip(EcCurve.X448, Algorithm.A128GCM, false)

    @Test fun roundTrip_P256_A192GCM() = roundtrip(EcCurve.P256, Algorithm.A192GCM, false)
    @Test fun roundTrip_P384_A192GCM() = roundtrip(EcCurve.P384, Algorithm.A192GCM, false)
    @Test fun roundTrip_P521_A192GCM() = roundtrip(EcCurve.P521, Algorithm.A192GCM, false)
    @Test fun roundTrip_B256_A192GCM() = roundtrip(EcCurve.BRAINPOOLP256R1, Algorithm.A192GCM, false)
    @Test fun roundTrip_B320_A192GCM() = roundtrip(EcCurve.BRAINPOOLP320R1, Algorithm.A192GCM, false)
    @Test fun roundTrip_B384_A192GCM() = roundtrip(EcCurve.BRAINPOOLP384R1, Algorithm.A192GCM, false)
    @Test fun roundTrip_B512_A192GCM() = roundtrip(EcCurve.BRAINPOOLP512R1, Algorithm.A192GCM, false)
    @Test fun roundTrip_X25519_A192GCM() = roundtrip(EcCurve.X25519, Algorithm.A192GCM, false)
    @Test fun roundTrip_X448_A192GCM() = roundtrip(EcCurve.X448, Algorithm.A192GCM, false)

    @Test fun roundTrip_P256_A256GCM() = roundtrip(EcCurve.P256, Algorithm.A256GCM, false)
    @Test fun roundTrip_P384_A256GCM() = roundtrip(EcCurve.P384, Algorithm.A256GCM, false)
    @Test fun roundTrip_P521_A256GCM() = roundtrip(EcCurve.P521, Algorithm.A256GCM, false)
    @Test fun roundTrip_B256_A256GCM() = roundtrip(EcCurve.BRAINPOOLP256R1, Algorithm.A256GCM, false)
    @Test fun roundTrip_B320_A256GCM() = roundtrip(EcCurve.BRAINPOOLP320R1, Algorithm.A256GCM, false)
    @Test fun roundTrip_B384_A256GCM() = roundtrip(EcCurve.BRAINPOOLP384R1, Algorithm.A256GCM, false)
    @Test fun roundTrip_B512_A256GCM() = roundtrip(EcCurve.BRAINPOOLP512R1, Algorithm.A256GCM, false)
    @Test fun roundTrip_X25519_A256GCM() = roundtrip(EcCurve.X25519, Algorithm.A256GCM, false)
    @Test fun roundTrip_X448_A256GCM() = roundtrip(EcCurve.X448, Algorithm.A256GCM, false)

    @Test fun roundTripCompression() = roundtrip(EcCurve.P256, Algorithm.A128GCM, true)

    @Test fun roundTripNoPartyInfo() = roundtrip(EcCurve.P256, Algorithm.A128GCM, false, usePartyInfo = false)

    @Test fun roundTrip_P256_A128CBC_HS256() = roundtrip(EcCurve.P256, Algorithm.A128CBC_HS256, false)
    @Test fun roundTrip_P384_A128CBC_HS256() = roundtrip(EcCurve.P384, Algorithm.A128CBC_HS256, false)
    @Test fun roundTrip_P256_A192CBC_HS384() = roundtrip(EcCurve.P256, Algorithm.A192CBC_HS384, false)
    @Test fun roundTrip_P256_A256CBC_HS512() = roundtrip(EcCurve.P256, Algorithm.A256CBC_HS512, false)
    @Test fun roundTrip_P384_A256CBC_HS512() = roundtrip(EcCurve.P384, Algorithm.A256CBC_HS512, false)
    @Test fun roundTripCompression_A128CBC_HS256() = roundtrip(EcCurve.P256, Algorithm.A128CBC_HS256, true)

    fun roundtrip(curve: EcCurve, encAlg: Algorithm, useCompression: Boolean, usePartyInfo: Boolean = true) = runTest {
        // TODO: use assumeTrue() when available in kotlin-test
        if (!Crypto.supportedCurves.contains(curve)) {
            println("Curve $curve not supported on platform")
            return@runTest
        }
        if (!JsonWebEncryption.supportedEncAlgorithms().contains(encAlg)) {
            println("Encryption algorithm $encAlg not supported on platform")
            return@runTest
        }
        val recipientKey = Crypto.createEcPrivateKey(curve)
        val claims = buildJsonObject {
            put("vp_token", buildJsonObject {
                put("credential", buildJsonObject {
                    put("foo", JsonPrimitive("blah"))
                })
            })
        }
        val apu = if (usePartyInfo) ByteString(1, 2, 3) else null
        val apv = if (usePartyInfo) ByteString(4, 5, 6) else null
        val encryptedJwt = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = recipientKey.publicKey,
            encAlg = encAlg,
            apu = apu,
            apv = apv,
            kid = "foobar",
            compressionLevel = if (useCompression) 5 else null
        )
        val decryptedClaims = JsonWebEncryption.decrypt(
            encryptedJwt = encryptedJwt,
            recipientKey = AsymmetricKey.anonymous(
                privateKey = recipientKey,
                algorithm = recipientKey.curve.defaultKeyAgreementAlgorithm
            )
        )
        assertEquals(decryptedClaims, claims)

        // Check protected header
        val splits = encryptedJwt.split('.')
        assertEquals(5, splits.size)
        val ph = Json.decodeFromString(JsonObject.serializer(), splits[0].fromBase64Url().decodeToString())
        assertEquals("ECDH-ES", ph["alg"]!!.jsonPrimitive.content)
        assertEquals(encAlg.joseAlgorithmIdentifier, ph["enc"]!!.jsonPrimitive.content)
        assertEquals("foobar", ph["kid"]!!.jsonPrimitive.content)
        if (useCompression) {
            assertEquals("DEF", ph["zip"]!!.jsonPrimitive.content)
        } else {
            assertNull(ph["zip"])
        }
        assertEquals(apu?.toBase64Url(), ph["apu"]?.jsonPrimitive?.content)
        assertEquals(apv?.toBase64Url(), ph["apv"]?.jsonPrimitive?.content)
    }

    @Test
    fun testConcatKdf() = runTest {
        // This checks our ConcatKdf() implementation works by using test vectors from
        //
        //  https://datatracker.ietf.org/doc/html/rfc7518#appendix-C
        //
        val dBytes = "VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw".fromBase64UrlBytes()
        val bobEphemeralKey = try {
            EcPrivateKeyDoubleCoordinate(
                curve = EcCurve.P256,
                d = dBytes,
                x = "weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ".fromBase64Url(),
                y = "e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck".fromBase64Url()
            )
        } finally {
            dBytes.secureZero()
        }
        val protectedHeader = Json.decodeFromString(JsonObject.serializer(),
            """
                {
                  "alg":"ECDH-ES",
                  "enc":"A128GCM",
                  "apu":"QWxpY2U",
                  "apv":"Qm9i",
                  "epk": {
                    "kty":"EC",
                    "crv":"P-256",
                    "x":"gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0",
                    "y":"SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps"
                  }
                }
            """.trimIndent().trim()
        )

        val senderEphemeralKey = EcPublicKey.fromJwk(protectedHeader["epk"]!!.jsonObject)
        val sharedSecret = Crypto.keyAgreement(bobEphemeralKey, senderEphemeralKey)
        bobEphemeralKey.close()
        val ssEncoded = sharedSecret.encoded
        try {
            assertContentEquals(
                // This is the hex
                //
                //   [158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132,
                //   38, 156, 251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121,
                //   140, 254, 144, 196]
                //
                // from the example.
                //
                //
                "9e56d91d817135d372834283bf84269cfb316ea3da806a48f6daa7798cfe90c4".fromHex().toByteArray(),
                ssEncoded
            )
        } finally {
            ssEncoded.secureZero()
        }

        val algId = Algorithm.A128GCM.joseAlgorithmIdentifier!!.encodeToByteString()
        val apu = "Alice".encodeToByteString()
        val apv = "Bob".encodeToByteString()
        val contentEncryptionKey = JsonWebEncryption.concatKDF(
            sharedSecretZ = sharedSecret,
            keyDataLenBits = 128,
            algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
            partyUInfo =  buildByteString { appendInt32(apu.size); append(apu) },
            partyVInfo =  buildByteString { appendInt32(apv.size); append(apv) },
            suppPubInfo = buildByteString { appendInt32(128) }
        )
        sharedSecret.close()
        val cekEncoded = contentEncryptionKey.encoded
        try {
            assertContentEquals(
                "VqqN6vgjbSBcIijNcacQGg".fromBase64UrlBytes(),
                cekEncoded
            )
        } finally {
            cekEncoded.secureZero()
        }
        contentEncryptionKey.close()

    }

    @Test
    fun testCriticalHeaderRejection() = runTest {
        val recipientKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val recipientAsymmetricKey = AsymmetricKey.anonymous(
            privateKey = recipientKey,
            algorithm = recipientKey.curve.defaultKeyAgreementAlgorithm
        )
        val claims = buildJsonObject { put("msg", "secret") }

        suspend fun encryptWithCustomHeader(extraHeader: JsonObject): String {
            return Crypto.createEcPrivateKey(EcCurve.P256).use { senderEphemeralKey ->
                val protectedHeader = buildJsonObject {
                    put("alg", "ECDH-ES")
                    put("enc", Algorithm.A128GCM.joseAlgorithmIdentifier)
                    put("epk", senderEphemeralKey.publicKey.toJwk())
                    extraHeader.forEach { (k, v) -> put(k, v) }
                }
                val protectedHeaderB64 = Json.encodeToString(protectedHeader).encodeToByteString().toBase64Url()
                val algId = Algorithm.A128GCM.joseAlgorithmIdentifier!!.encodeToByteString()
                val cek = Crypto.keyAgreement(senderEphemeralKey, recipientKey.publicKey).use { sharedSecret ->
                    JsonWebEncryption.concatKDF(
                        sharedSecretZ = sharedSecret,
                        keyDataLenBits = 128,
                        algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
                        partyUInfo = buildByteString { appendInt32(0) },
                        partyVInfo = buildByteString { appendInt32(0) },
                        suppPubInfo = buildByteString { appendInt32(128) }
                    )
                }
                val nonce = ByteString(Crypto.secureRandom.nextBytes(12))
                val cipherTextWithTag = cek.use { key ->
                    Crypto.encrypt(
                        algorithm = Algorithm.A128GCM,
                        key = key,
                        nonce = nonce,
                        messagePlaintext = Json.encodeToString(claims).encodeToByteString(),
                        aad = protectedHeaderB64.encodeToByteString(),
                    )
                }
                val cipherText = cipherTextWithTag.substring(0, cipherTextWithTag.size - 16)
                val authTag = cipherTextWithTag.substring(cipherTextWithTag.size - 16, cipherTextWithTag.size)
                "$protectedHeaderB64..${nonce.toBase64Url()}.${cipherText.toBase64Url()}.${authTag.toBase64Url()}"
            }
        }

        // Control: non-critical unknown header parameter is ignored
        val nonCritJwe = encryptWithCustomHeader(buildJsonObject { put("urn:example:non-critical", true) })
        assertEquals(claims, JsonWebEncryption.decrypt(nonCritJwe, recipientAsymmetricKey))

        // Unsupported critical extension is rejected
        val critJwe = encryptWithCustomHeader(
            buildJsonObject {
                putJsonArray("crit") { add("urn:example:never-understood") }
                put("urn:example:never-understood", true)
            }
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(critJwe, recipientAsymmetricKey)
        }

        // Standard JWE header parameter listed in crit is rejected
        val standardCritJwe = encryptWithCustomHeader(
            buildJsonObject {
                putJsonArray("crit") { add("enc") }
            }
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(standardCritJwe, recipientAsymmetricKey)
        }
    }

    private suspend fun encryptWithCustomHeaderAndBody(
        recipientPublicKey: EcPublicKey,
        extraHeader: JsonObject,
        plaintext: ByteString,
    ): String {
        return Crypto.createEcPrivateKey(EcCurve.P256).use { senderEphemeralKey ->
            val protectedHeader = buildJsonObject {
                put("alg", "ECDH-ES")
                put("enc", Algorithm.A128GCM.joseAlgorithmIdentifier)
                put("epk", senderEphemeralKey.publicKey.toJwk())
                extraHeader.forEach { (k, v) -> put(k, v) }
            }
            val protectedHeaderB64 = Json.encodeToString(protectedHeader).encodeToByteString().toBase64Url()
            val algId = Algorithm.A128GCM.joseAlgorithmIdentifier!!.encodeToByteString()
            val cek = Crypto.keyAgreement(senderEphemeralKey, recipientPublicKey).use { sharedSecret ->
                JsonWebEncryption.concatKDF(
                    sharedSecretZ = sharedSecret,
                    keyDataLenBits = 128,
                    algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
                    partyUInfo = buildByteString { appendInt32(0) },
                    partyVInfo = buildByteString { appendInt32(0) },
                    suppPubInfo = buildByteString { appendInt32(128) }
                )
            }
            val nonce = ByteString(Crypto.secureRandom.nextBytes(12))
            val cipherTextWithTag = cek.use { key ->
                Crypto.encrypt(
                    algorithm = Algorithm.A128GCM,
                    key = key,
                    nonce = nonce,
                    messagePlaintext = plaintext,
                    aad = protectedHeaderB64.encodeToByteString(),
                )
            }
            val cipherText = cipherTextWithTag.substring(0, cipherTextWithTag.size - 16)
            val authTag = cipherTextWithTag.substring(cipherTextWithTag.size - 16, cipherTextWithTag.size)
            "$protectedHeaderB64..${nonce.toBase64Url()}.${cipherText.toBase64Url()}.${authTag.toBase64Url()}"
        }
    }

    @Test
    fun testCompressionMaxDecompressedSize() = runTest {
        val recipientKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val recipientAsymmetricKey = AsymmetricKey.anonymous(
            privateKey = recipientKey,
            algorithm = recipientKey.curve.defaultKeyAgreementAlgorithm
        )
        val claims = buildJsonObject { put("padding", "A".repeat(10_000)) }
        val encodedSize = Json.encodeToString(claims).encodeToByteArray().size

        val compressedJwe = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = recipientKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = null,
            compressionLevel = 9
        )
        assertEquals(
            claims,
            JsonWebEncryption.decrypt(
                encryptedJwt = compressedJwe,
                recipientKey = recipientAsymmetricKey,
                maxDecompressedSize = encodedSize
            )
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = compressedJwe,
                recipientKey = recipientAsymmetricKey,
                maxDecompressedSize = encodedSize - 1
            )
        }
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = compressedJwe,
                recipientKey = recipientAsymmetricKey,
                maxDecompressedSize = 0
            )
        }
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = compressedJwe,
                recipientKey = recipientAsymmetricKey,
                maxDecompressedSize = -1
            )
        }

        // Uncompressed JWEs remain unaffected when maxDecompressedSize == 0
        val uncompressedJwe = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = recipientKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = null,
            compressionLevel = null
        )
        assertEquals(
            claims,
            JsonWebEncryption.decrypt(
                encryptedJwt = uncompressedJwe,
                recipientKey = recipientAsymmetricKey,
                maxDecompressedSize = 0
            )
        )
    }

    @Test
    fun testDefaultMaxDecompressedSizeRejectsOversizedZipDef() = runTest {
        val recipientKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val recipientAsymmetricKey = AsymmetricKey.anonymous(
            privateKey = recipientKey,
            algorithm = recipientKey.curve.defaultKeyAgreementAlgorithm
        )
        val claims = buildJsonObject {
            put("vp_token", "A".repeat(JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE + 1024))
        }
        val oversizedJwe = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = recipientKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = null,
            compressionLevel = 9
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = oversizedJwe,
                recipientKey = recipientAsymmetricKey
            )
        }
        assertEquals(
            claims,
            JsonWebEncryption.decrypt(
                encryptedJwt = oversizedJwe,
                recipientKey = recipientAsymmetricKey,
                maxDecompressedSize = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE + 4096
            )
        )
    }

    @Test
    fun testZipHeaderValidation() = runTest {
        val recipientKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val recipientAsymmetricKey = AsymmetricKey.anonymous(
            privateKey = recipientKey,
            algorithm = recipientKey.curve.defaultKeyAgreementAlgorithm
        )
        val body = Json.encodeToString(buildJsonObject { put("msg", "hello") }).encodeToByteString()

        for (invalidZipHeader in listOf(
            buildJsonObject { put("zip", "GZIP") },
            buildJsonObject { put("zip", 123) },
            buildJsonObject { put("zip", JsonNull) },
            buildJsonObject { put("zip", buildJsonObject {}) },
        )) {
            val jwe = encryptWithCustomHeaderAndBody(recipientKey.publicKey, invalidZipHeader, body)
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(jwe, recipientAsymmetricKey)
            }
        }
    }

    @Test
    fun malformedIvTagEncryptedKeyAndEpkRejection() = runTest {
        val recipientKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val recipientAsymmetricKey = AsymmetricKey.anonymous(
            privateKey = recipientKey,
            algorithm = recipientKey.curve.defaultKeyAgreementAlgorithm
        )
        val claims = buildJsonObject { put("sub", "synthetic") }
        val validJwe = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = recipientKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = null,
        )

        // Positive control
        assertEquals(claims, JsonWebEncryption.decrypt(validJwe, recipientAsymmetricKey))

        val splits = validJwe.split(".")
        fun replacePart(index: Int, value: ByteString): String =
            splits.toMutableList().also { it[index] = value.toBase64Url() }.joinToString(".")

        // Locked key whose keyAgreement() throws KeyLockedException if reached, proving
        // structural and point validation runs before key agreement.
        val sa = SoftwareSecureArea.create(EphemeralStorage())
        val lockedKeyInfo = sa.createKey(
            alias = "locked-ecdh",
            createKeySettings = SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ECDH_P256)
                .setPassphraseRequired(true, "passphrase", null)
                .build()
        )
        val lockedRecipientKey = AsymmetricKey.anonymous(
            secureArea = sa,
            alias = lockedKeyInfo.alias,
            algorithm = Algorithm.ECDH_P256
        )
        assertFailsWith<KeyLockedException> {
            JsonWebEncryption.decrypt(validJwe, lockedRecipientKey)
        }

        // Malformed IV lengths (0, 8, 11, 13, 16)
        for (badIvLen in listOf(0, 8, 11, 13, 16)) {
            val badIvJwe = replacePart(2, ByteString(ByteArray(badIvLen)))
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(badIvJwe, recipientAsymmetricKey)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(badIvJwe, lockedRecipientKey)
            }
        }

        // Malformed authentication tag lengths (0, 8, 15, 17)
        for (badTagLen in listOf(0, 8, 15, 17)) {
            val badTagJwe = replacePart(4, ByteString(ByteArray(badTagLen)))
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(badTagJwe, recipientAsymmetricKey)
            }
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(badTagJwe, lockedRecipientKey)
            }
        }

        // Non-empty encrypted key for alg=ECDH-ES
        val nonEmptyEncryptedKeyJwe = replacePart(1, ByteString(1, 2, 3))
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(nonEmptyEncryptedKeyJwe, recipientAsymmetricKey)
        }
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(nonEmptyEncryptedKeyJwe, lockedRecipientKey)
        }

        // Off-curve epk (0, 0) in protected header
        val offCurveHeader = buildJsonObject {
            put("alg", "ECDH-ES")
            put("enc", "A128GCM")
            put("epk", buildJsonObject {
                put("kty", "EC")
                put("crv", "P-256")
                put("x", ByteString(ByteArray(32)).toBase64Url())
                put("y", ByteString(ByteArray(32)).toBase64Url())
            })
        }.toString().encodeToByteString().toBase64Url()
        val offCurveJwe = "$offCurveHeader.${splits[1]}.${splits[2]}.${splits[3]}.${splits[4]}"
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(offCurveJwe, recipientAsymmetricKey)
        }
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(offCurveJwe, lockedRecipientKey)
        }

        // Non-string apu / apv parameters (JsonNull, numbers, booleans, objects) must be rejected
        for (badValue in listOf(
            JsonNull,
            JsonPrimitive(123),
            JsonPrimitive(true),
            buildJsonObject { put("nested", "v") },
        )) {
            for (param in listOf("apu", "apv")) {
                val badPartyHeader = buildJsonObject {
                    put("alg", "ECDH-ES")
                    put("enc", "A128GCM")
                    put("epk", recipientAsymmetricKey.publicKey.toJwk())
                    put(param, badValue)
                }.toString().encodeToByteString().toBase64Url()
                val badPartyJwe = "$badPartyHeader.${splits[1]}.${splits[2]}.${splits[3]}.${splits[4]}"
                assertFailsWith<IllegalArgumentException> {
                    JsonWebEncryption.decrypt(badPartyJwe, recipientAsymmetricKey)
                }
            }
        }
    }

    @Test
    fun aesCbcHmacTamperAndLengthChecks() = runTest {
        val recipientKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val recipientAsymmetricKey = AsymmetricKey.anonymous(
            privateKey = recipientKey,
            algorithm = recipientKey.curve.defaultKeyAgreementAlgorithm
        )
        val claims = buildJsonObject { put("sub", "alice") }

        for (encAlg in listOf(
            Algorithm.A128CBC_HS256,
            Algorithm.A192CBC_HS384,
            Algorithm.A256CBC_HS512,
        )) {
            if (encAlg !in JsonWebEncryption.supportedEncAlgorithms()) continue
            val jwe = JsonWebEncryption.encrypt(
                claimsSet = claims,
                recipientPublicKey = recipientKey.publicKey,
                encAlg = encAlg,
                apu = "apu-1".encodeToByteString(),
                apv = "apv-1".encodeToByteString(),
            )
            assertEquals(claims, JsonWebEncryption.decrypt(jwe, recipientAsymmetricKey))

            val parts = jwe.split('.').toMutableList()
            fun flipFirstByte(b64: String): String {
                val bytes = b64.fromBase64Url().toByteArray()
                bytes[0] = (bytes[0].toInt() xor 0x01).toByte()
                return ByteString(bytes).toBase64Url()
            }

            // Tampered ciphertext fails MAC check
            val tamperedCt = parts.toMutableList().apply { this[3] = flipFirstByte(this[3]) }.joinToString(".")
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decrypt(tamperedCt, recipientAsymmetricKey)
            }

            // Tampered tag fails MAC check
            val tamperedTag = parts.toMutableList().apply { this[4] = flipFirstByte(this[4]) }.joinToString(".")
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decrypt(tamperedTag, recipientAsymmetricKey)
            }

            // Tampered AAD (header copy with extra benign claim) fails MAC check
            val hdr = Json.decodeFromString<JsonObject>(
                parts[0].fromBase64Url().decodeToString()
            )
            val tamperedHdrB64 = buildJsonObject {
                for ((k, v) in hdr) put(k, v)
                put("extra", "tamper")
            }.toString().encodeToByteString().toBase64Url()
            val tamperedAad = parts.toMutableList().apply { this[0] = tamperedHdrB64 }.joinToString(".")
            assertFailsWith<IllegalStateException> {
                JsonWebEncryption.decrypt(tamperedAad, recipientAsymmetricKey)
            }

            // Wrong IV length (12 bytes instead of 16 bytes for CBC)
            val wrongIv = parts.toMutableList().apply {
                this[2] = ByteString(ByteArray(12)).toBase64Url()
            }.joinToString(".")
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(wrongIv, recipientAsymmetricKey)
            }

            // Wrong tag length
            val wrongTag = parts.toMutableList().apply {
                this[4] = ByteString(ByteArray(8)).toBase64Url()
            }.joinToString(".")
            assertFailsWith<IllegalArgumentException> {
                JsonWebEncryption.decrypt(wrongTag, recipientAsymmetricKey)
            }
        }
    }

    @Test
    fun decryptHeaderPolicyAndCurveGuards() = runTest {
        val p256Key = Crypto.createEcPrivateKey(EcCurve.P256)
        val claims = buildJsonObject { put("ok", true) }
        val apvBytes = "expected-nonce".encodeToByteString()
        val jweWithKidAndApv = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = p256Key.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = apvBytes,
            kid = "enc-key-1",
        )
        val jweWithoutApv = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = p256Key.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = null,
            kid = "enc-key-1",
        )

        // Use a locked key for pre-key-agreement checks to prove header policy rejects before key agreement
        val storage = EphemeralStorage()
        val sa = SoftwareSecureArea.create(storage)
        val lockedKeyInfo = sa.createKey(
            alias = "lockedEnc",
            createKeySettings = SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ECDH_P256)
                .setPassphraseRequired(true, "passphrase", null)
                .build(),
        )
        val lockedSaKey = AsymmetricKey.anonymous(
            secureArea = sa,
            alias = lockedKeyInfo.alias,
            algorithm = Algorithm.ECDH_P256,
        )
        val unlockedRecipientKey = AsymmetricKey.anonymous(
            privateKey = p256Key,
            algorithm = Algorithm.ECDH_P256,
        )

        // Valid policy succeeds
        assertEquals(
            claims,
            JsonWebEncryption.decrypt(
                encryptedJwt = jweWithKidAndApv,
                recipientKey = unlockedRecipientKey,
                allowedEncAlgorithms = setOf(Algorithm.A128GCM, Algorithm.A256GCM),
                expectedKid = "enc-key-1",
                expectedApv = apvBytes,
                requireApv = true,
            )
        )

        val lockedPubKey = lockedKeyInfo.publicKey as EcPublicKey
        val jweLockedWithKidAndApv = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = lockedPubKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = apvBytes,
            kid = "enc-key-1",
        )
        val jweLockedWithoutApv = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = lockedPubKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = null,
            kid = "enc-key-1",
        )
        val jweLockedNoKid = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = lockedPubKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = apvBytes,
        )

        // Positive sanity: decryption without policy failure reaches keyAgreement and throws KeyLockedException
        assertFailsWith<KeyLockedException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = jweLockedWithKidAndApv,
                recipientKey = lockedSaKey,
            )
        }

        // Disallowed enc rejected BEFORE keyAgreement
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = jweLockedWithKidAndApv,
                recipientKey = lockedSaKey,
                allowedEncAlgorithms = setOf(Algorithm.A256GCM),
            )
        }

        // Wrong kid rejected BEFORE keyAgreement
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = jweLockedWithKidAndApv,
                recipientKey = lockedSaKey,
                expectedKid = "other-kid",
            )
        }

        // Missing kid rejected BEFORE keyAgreement
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = jweLockedNoKid,
                recipientKey = lockedSaKey,
                expectedKid = "enc-key-1",
            )
        }

        // Wrong apv rejected BEFORE keyAgreement
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = jweLockedWithKidAndApv,
                recipientKey = lockedSaKey,
                expectedApv = "wrong-nonce".encodeToByteString(),
            )
        }

        // Missing apv rejected when requireApv=true BEFORE keyAgreement, accepted when requireApv=false
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = jweLockedWithoutApv,
                recipientKey = lockedSaKey,
                expectedApv = apvBytes,
                requireApv = true,
            )
        }
        assertEquals(
            claims,
            JsonWebEncryption.decrypt(
                encryptedJwt = jweWithoutApv,
                recipientKey = unlockedRecipientKey,
                expectedApv = apvBytes,
                requireApv = false,
            )
        )

        // Curve mismatch between epk (P-384) and recipientKey (P-256) rejected BEFORE keyAgreement
        val p384Jwe = JsonWebEncryption.encrypt(
            claimsSet = claims,
            recipientPublicKey = Crypto.createEcPrivateKey(EcCurve.P384).publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = null,
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.decrypt(
                encryptedJwt = p384Jwe,
                recipientKey = lockedSaKey,
            )
        }

        // Non-key-agreement curve (Ed25519) rejected cleanly on encrypt
        val ed25519PublicKey: EcPublicKey = if (EcCurve.ED25519 in Crypto.supportedCurves) {
            Crypto.createEcPrivateKey(EcCurve.ED25519).publicKey
        } else {
            EcPublicKeyOkp(EcCurve.ED25519, ByteString(ByteArray(32) { 1 }))
        }
        assertFailsWith<IllegalArgumentException> {
            JsonWebEncryption.encrypt(
                claimsSet = claims,
                recipientPublicKey = ed25519PublicKey,
                encAlg = Algorithm.A128GCM,
                apu = null,
                apv = null,
            )
        }
    }
}