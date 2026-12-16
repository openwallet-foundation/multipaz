package org.multipaz.sdjwt

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.OID
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.buildJwt
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

class SdJwtValidationTest {

    private suspend fun createIssuerKey(
        validFrom: Instant,
        validUntil: Instant,
        keyUsages: Set<X509KeyUsage> = setOf(X509KeyUsage.DIGITAL_SIGNATURE)
    ): AsymmetricKey.X509Certified {
        val ecKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val builder = X509Cert.Builder(
            publicKey = ecKey.publicKey,
            signingKey = AsymmetricKey.anonymous(ecKey, Algorithm.ES256),
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Test Issuer"),
            issuer = X500Name.fromName("CN=Test Issuer"),
            validFrom = validFrom,
            validUntil = validUntil
        )
        if (keyUsages.isNotEmpty()) {
            builder.setKeyUsage(keyUsages)
        }
        val cert = builder.build()
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = ecKey
        )
    }

    @Test
    fun testRfcVectorValidation() = runTest {
        val compact = SdJwtTest.sdJwtRfcSection51SdJwtCompactSerialization
        // Validate with now around iat (1683000000)
        val now = Instant.fromEpochSeconds(1683001000)
        val result = SdJwt.validate(compact, now)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("x5c") })
        assertTrue(result.errors.all { it.message.contains("x5c") }, "Unexpected errors: ${result.errors}")
    }

    @Test
    fun testValidSdJwtWithX5c() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "John")
                put("family_name", "Doe")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/vct")
                put("iat", now.epochSeconds)
                put("nbf", now.epochSeconds)
                put("exp", (now + 10.days).epochSeconds)
            }
        )
        val result = sdJwt.validate(now = now + 1.days)
        assertFalse(result.hasErrors, "Validation failed: ${result.errors.map { it.message }}")
        assertFalse(result.hasWarnings, "Warnings: ${result.warnings.map { it.message }}")
    }

    @Test
    fun testMissingIssClaim() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "John")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "") // empty!
                put("vct", "https://example.com/vct")
                put("iat", now.epochSeconds)
            }
        )
        val result = sdJwt.validate(now = now)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("missing 'iss' claim") })
    }

    @Test
    fun testTimestampOrdering() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 10.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "John")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/vct")
                put("iat", now.epochSeconds)
                put("nbf", (now + 5.days).epochSeconds)
                put("exp", (now + 2.days).epochSeconds) // exp earlier than nbf!
            }
        )
        val result = sdJwt.validate()
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("'exp'") && it.message.contains("must be later than 'nbf'") })
    }

    @Test
    fun testExpiredSdJwt() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 10.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "John")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/vct")
                put("iat", now.epochSeconds)
                put("exp", (now + 1.days).epochSeconds)
            }
        )
        val result = sdJwt.validate(now = now + 2.days) // validated after expiration!
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("expired") })
    }

    @Test
    fun testOrphanedDisclosure() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "John")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/vct")
                put("iat", now.epochSeconds)
            }
        )
        val orphanDisclosure = Disclosure(
            salt = ByteString(Crypto.secureRandom.nextBytes(16)).toBase64Url(),
            claimName = "unreferenced_claim",
            claimValue = JsonPrimitive("value"),
            disclosureString = ""
        )
        val orphanStr = "[\"${orphanDisclosure.salt}\",\"unreferenced_claim\",\"value\"]".encodeToByteString().toBase64Url()
        val tamperedCompact = sdJwt.compactSerialization + orphanStr + "~"
        val result = SdJwt.validate(tamperedCompact, now = now)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("Orphaned disclosure") })
        assertFailsWith<IllegalArgumentException> {
            SdJwt.fromCompactSerialization(tamperedCompact).verify(issuerKey.publicKey)
        }
    }

    @Test
    fun testMissingDisclosure() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "John")
                put("family_name", "Doe")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/vct")
                put("iat", now.epochSeconds)
            }
        )
        val splits = sdJwt.compactSerialization.split("~").toMutableList()
        // Remove one disclosure (keep the JWS at index 0 and one disclosure)
        val tamperedCompact = "${splits[0]}~${splits[1]}~"
        val result = SdJwt.validate(tamperedCompact, now = now)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("missing from SD-JWT disclosures") })
    }

    @Test
    fun testInvalidSignature() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "John")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/vct")
                put("iat", now.epochSeconds)
            }
        )
        val splits = sdJwt.compactSerialization.split("~")
        val jwtSplits = splits[0].split(".").toMutableList()
        jwtSplits[2] = "corruptedSignature"
        val corruptedJws = jwtSplits.joinToString(".")
        val tamperedCompact = "$corruptedJws~${splits.subList(1, splits.size).joinToString("~")}"
        val result = SdJwt.validate(tamperedCompact, now = now)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("signature", ignoreCase = true) }, "Errors: ${result.errors.map { it.message }}")
    }

    @Test
    fun testIssuerCertMissingKeyUsage() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(
            validFrom = now - 1.days,
            validUntil = now + 30.days,
            keyUsages = setOf(X509KeyUsage.KEY_CERT_SIGN) // missing DIGITAL_SIGNATURE!
        )
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "John")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/vct")
                put("iat", now.epochSeconds)
            }
        )
        val result = sdJwt.validate(now = now)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("does not have DIGITAL_SIGNATURE key usage") })
    }

    @Test
    fun testPureRfc9901SdJwt() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("sub", "user_123")
                put("email", "user@example.com")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("iat", now.epochSeconds)
                put("exp", (now + 1.days).epochSeconds)
            },
            type = "sd-jwt"
        )
        // RFC 9901 validation should succeed completely with no warnings (no vct expected, "sd-jwt" typ is valid)
        val result = sdJwt.validate(now = now + 1.hours)
        assertFalse(result.hasErrors, "Errors: ${result.errors.map { it.message }}")
        assertFalse(result.hasWarnings, "Warnings: ${result.warnings.map { it.message }}")

        // But validateVc should fail because typ is "sd-jwt" (not a VC type) and "vct" is missing
        val vcResult = sdJwt.validateVc(now = now + 1.hours)
        assertTrue(vcResult.hasErrors)
        assertTrue(vcResult.errors.any { it.message.contains("missing 'vct' claim") })
        assertTrue(vcResult.errors.any { it.message.contains("typ") })
    }

    @Test
    fun testSdJwtValidateVc() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "Alice")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/pid")
                put("iat", now.epochSeconds)
                put("exp", (now + 1.days).epochSeconds)
            },
            type = "vc+sd-jwt"
        )
        val matchingResult = sdJwt.validateVc(expectedVct = "https://example.com/pid", now = now + 1.hours)
        assertFalse(matchingResult.hasErrors, "Errors: ${matchingResult.errors.map { it.message }}")

        val mismatchResult = sdJwt.validateVc(expectedVct = "https://example.com/other", now = now + 1.hours)
        assertTrue(mismatchResult.hasErrors)
        assertTrue(mismatchResult.errors.any { it.message.contains("does not match expected") })
    }

    @Test
    fun testSdJwtValidateVcDisallowedDisclosuresAndStatus() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)

        // Selectively disclosing 'vct' is allowed in generic RFC 9901, but forbidden in SD-JWT VC
        val vctDisclosureStr =
            """["salt_vct_1234567890abcde","vct","https://example.com/pid"]""".encodeToByteString().toBase64Url()
        val vctDigest = Crypto.digest(Algorithm.SHA256, vctDisclosureStr.encodeToByteString()).toBase64Url()
        val jwsWithDisclosedVct = buildJwt(
            type = "vc+sd-jwt",
            key = issuerKey,
            creationTime = Instant.DISTANT_PAST,
        ) {
            put("iss", "https://issuer.example.com")
            put("iat", now.epochSeconds)
            put("exp", (now + 1.days).epochSeconds)
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") {
                add(vctDigest)
            }
        }
        val sdJwtWithVctDisclosure = SdJwt.fromCompactSerialization("$jwsWithDisclosedVct~$vctDisclosureStr~")
        // RFC 9901 validate() passes (vct is not forbidden in RFC 9901)
        val rfcResult = sdJwtWithVctDisclosure.validate(now = now + 1.hours)
        assertFalse(rfcResult.hasErrors, "RFC errors: ${rfcResult.errors.map { it.message }}")

        // validateVc() fails on selective disclosure of vct
        val vcResult = sdJwtWithVctDisclosure.validateVc(now = now + 1.hours)
        assertTrue(vcResult.hasErrors)
        assertTrue(vcResult.errors.any { it.message.contains("Claim 'vct' cannot be selectively disclosed") })

        // verify() enforces top-level SD-JWT VC claim restrictions
        assertFailsWith<IllegalArgumentException> {
            sdJwtWithVctDisclosure.verify(issuerKey.publicKey)
        }

        // Malformed status claim in nonSdClaims
        val sdJwtWithInvalidStatus = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "Alice")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/pid")
                put("status", "not_a_json_object")
                put("iat", now.epochSeconds)
                put("exp", (now + 1.days).epochSeconds)
            },
            type = "vc+sd-jwt"
        )
        val invalidStatusResult = sdJwtWithInvalidStatus.validateVc(now = now + 1.hours)
        assertTrue(invalidStatusResult.hasErrors)
        assertTrue(invalidStatusResult.errors.any { it.message.contains("'status' claim is not a JSON object") })
    }

    @Test
    fun testSdJwtIssuerCertMalformedExtensionReportsErrorInsteadOfThrowing() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val ecKey = Crypto.createEcPrivateKey(EcCurve.P256)
        // Add a malformed BasicConstraints extension (ASN1Boolean instead of ASN1Sequence)
        val cert = X509Cert.Builder(
            publicKey = ecKey.publicKey,
            signingKey = AsymmetricKey.anonymous(ecKey, Algorithm.ES256),
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Malformed Issuer"),
            issuer = X500Name.fromName("CN=Malformed Issuer"),
            validFrom = now - 1.days,
            validUntil = now + 30.days
        )
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .addExtension(OID.X509_EXTENSION_BASIC_CONSTRAINTS.oid, true, ByteString(0x01, 0x01, 0x00))
            .build()
        val issuerKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = ecKey
        )

        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("given_name", "Alice")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("iat", now.epochSeconds)
                put("exp", (now + 1.days).epochSeconds)
            }
        )

        val result = sdJwt.validate(now = now + 1.hours)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("Failed to parse issuer certificate in 'x5c'") })
    }

    @Test
    fun testUnsupportedCritHeaderReportsError() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val ecKey = Crypto.createEcPrivateKey(EcCurve.P256)
        // Test without x5c to ensure validate() checks 'crit' independently of x5c signature verification
        val jwsWithoutX5c = buildJwt(
            type = "dc+sd-jwt",
            key = AsymmetricKey.anonymous(ecKey, Algorithm.ES256),
            header = {
                putJsonArray("crit") { add("urn:example:never-understood") }
                put("urn:example:never-understood", true)
            },
            creationTime = now,
        ) {
            put("iss", "https://issuer.example.com")
            put("vct", "https://example.com/vct")
            put("exp", (now + 1.days).epochSeconds)
        }
        val resultWithoutX5c = SdJwt.validate("$jwsWithoutX5c~", now = now)
        assertTrue(resultWithoutX5c.hasErrors)
        assertTrue(
            resultWithoutX5c.errors.any { it.message.contains("crit") },
            "Expected 'crit' error, got: ${resultWithoutX5c.errors.map { it.message }}"
        )

        // Test with x5c as well
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)
        val jwsWithX5c = buildJwt(
            type = "dc+sd-jwt",
            key = issuerKey,
            header = {
                putJsonArray("crit") { add("urn:example:never-understood") }
                put("urn:example:never-understood", true)
            },
            creationTime = now,
        ) {
            put("iss", "https://issuer.example.com")
            put("vct", "https://example.com/vct")
            put("exp", (now + 1.days).epochSeconds)
        }
        val resultWithX5c = SdJwt.validate("$jwsWithX5c~", now = now)
        assertTrue(resultWithX5c.hasErrors)
        assertTrue(
            resultWithX5c.errors.any { it.message.contains("crit") },
            "Expected 'crit' error, got: ${resultWithX5c.errors.map { it.message }}"
        )
    }

    @Test
    fun testSdJwtValidateVcDisallowedStatusAndVctIntegrityDisclosures() = runTest {
        val now = Instant.fromEpochSeconds(1700000000)
        val issuerKey = createIssuerKey(validFrom = now - 1.days, validUntil = now + 30.days)

        suspend fun makeRawVc(
            extraBody: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit,
            disclosures: List<String>,
        ): SdJwt {
            val jws = buildJwt(
                type = "vc+sd-jwt",
                key = issuerKey,
                creationTime = Instant.DISTANT_PAST,
            ) {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/pid")
                put("iat", now.epochSeconds)
                put("exp", (now + 1.days).epochSeconds)
                put("_sd_alg", "sha-256")
                extraBody()
            }
            val sb = StringBuilder(jws).append('~')
            disclosures.forEach { sb.append(it).append('~') }
            return SdJwt.fromCompactSerialization(sb.toString())
        }

        // Top-level disclosed 'status'
        val statusDisc = """["salt_status_1234567890ab","status",{"status_list":{"idx":0,"uri":"https://ex.invalid/s"}}]"""
            .encodeToByteString().toBase64Url()
        val statusDigest = Crypto.digest(Algorithm.SHA256, statusDisc.encodeToByteString()).toBase64Url()
        val sdJwtWithDisclosedStatus = makeRawVc(
            extraBody = { putJsonArray("_sd") { add(statusDigest) } },
            disclosures = listOf(statusDisc),
        )
        val statusVcResult = sdJwtWithDisclosedStatus.validateVc(now = now + 1.hours)
        assertTrue(statusVcResult.hasErrors)
        assertTrue(
            statusVcResult.errors.any { it.message.contains("Claim 'status' cannot be selectively disclosed") },
            "Unexpected errors: ${statusVcResult.errors.map { it.message }}"
        )
        assertFailsWith<IllegalArgumentException> {
            sdJwtWithDisclosedStatus.verify(issuerKey.publicKey)
        }

        // Top-level disclosed 'vct#integrity'
        val integrityDisc = """["salt_int_1234567890abcde","vct#integrity","sha256-abc"]""".encodeToByteString().toBase64Url()
        val integrityDigest = Crypto.digest(Algorithm.SHA256, integrityDisc.encodeToByteString()).toBase64Url()
        val sdJwtWithDisclosedIntegrity = makeRawVc(
            extraBody = { putJsonArray("_sd") { add(integrityDigest) } },
            disclosures = listOf(integrityDisc),
        )
        val integrityVcResult = sdJwtWithDisclosedIntegrity.validateVc(now = now + 1.hours)
        assertTrue(integrityVcResult.hasErrors)
        assertTrue(
            integrityVcResult.errors.any {
                it.message.contains("Claim 'vct#integrity' cannot be selectively disclosed")
            },
            "Unexpected errors: ${integrityVcResult.errors.map { it.message }}"
        )
        assertFailsWith<IllegalArgumentException> {
            sdJwtWithDisclosedIntegrity.verify(issuerKey.publicKey)
        }

        // Selective disclosure nested inside top-level 'status'
        val nestedStatusDisc = """["salt_nested_1234567890ab","idx",7]""".encodeToByteString().toBase64Url()
        val nestedStatusDigest = Crypto.digest(Algorithm.SHA256, nestedStatusDisc.encodeToByteString()).toBase64Url()
        val sdJwtWithNestedStatusSd = makeRawVc(
            extraBody = {
                putJsonObject("status") {
                    putJsonObject("status_list") {
                        put("uri", "https://example.com/status")
                        putJsonArray("_sd") { add(nestedStatusDigest) }
                    }
                }
            },
            disclosures = listOf(nestedStatusDisc),
        )
        val nestedStatusResult = sdJwtWithNestedStatusSd.validateVc(now = now + 1.hours)
        assertTrue(nestedStatusResult.hasErrors)
        assertTrue(
            nestedStatusResult.errors.any {
                it.message.contains("Claim 'status' cannot contain selectively disclosable claims")
            },
            "Unexpected errors: ${nestedStatusResult.errors.map { it.message }}"
        )
        assertFailsWith<IllegalArgumentException> {
            sdJwtWithNestedStatusSd.verify(issuerKey.publicKey)
        }

        // Positive control: clear top-level status/vct with nested employment.status selectively disclosed
        val validVc = SdJwt.createFromMetadata(
            issuerKey = issuerKey,
            kbKey = null,
            claims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "https://example.com/pid")
                putJsonObject("status") {
                    putJsonObject("status_list") {
                        put("idx", 3)
                        put("uri", "https://example.com/status")
                    }
                }
                putJsonObject("employment") {
                    putJsonObject("_sd") {
                        putJsonArray("claimNames") { add("status") }
                    }
                    put("status", "active")
                }
                put("iat", now.epochSeconds)
                put("exp", (now + 1.days).epochSeconds)
            }
        )
        val validResult = validVc.validateVc(expectedVct = "https://example.com/pid", now = now + 1.hours)
        assertFalse(validResult.hasErrors, "Unexpected VC errors: ${validResult.errors.map { it.message }}")
        val verified = validVc.verify(issuerKey.publicKey)
        assertEquals("active", verified["employment"]?.let { (it as kotlinx.serialization.json.JsonObject)["status"] }?.let { (it as JsonPrimitive).content })
    }
}
