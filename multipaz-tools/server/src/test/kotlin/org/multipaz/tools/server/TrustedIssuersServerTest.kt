@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.mdoc.vical.Vical
import org.multipaz.mdoc.vical.VicalCertificateInfo
import org.multipaz.trustmanagement.ConfigurableTrustManager
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import java.io.RandomAccessFile
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

class TrustedIssuersServerTest {

    private val now = Instant.fromEpochSeconds(1764547200L)

    private suspend fun createSampleIacaCert(cn: String = "CN=Sample IACA"): X509Cert {
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        return MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(priv),
            subject = X500Name.fromName("C=US,$cn"),
            serial = ASN1Integer(1),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        )
    }

    private suspend fun createSampleSignedVical(cert: X509Cert): ByteArray {
        val vicalPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val vicalCert = X509Cert.Builder(
            publicKey = vicalPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(vicalPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer(99),
            subject = X500Name.fromName("C=US,CN=Test VICAL Signer"),
            issuer = X500Name.fromName("C=US,CN=Test VICAL Signer"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()
        val signedVical = SignedVical(
            vical = Vical(
                version = "1.0",
                vicalProvider = "Multipaz Test Provider",
                date = now,
                nextUpdate = now + 30.days,
                notAfter = null,
                vicalIssueID = 1L,
                certificateInfos = listOf(
                    VicalCertificateInfo(
                        certificate = cert,
                        docTypes = listOf("org.iso.18013.5.1.mDL"),
                    )
                ),
                vicalUrl = null,
                extensions = emptyMap(),
            ),
            vicalProviderCertificateChain = X509CertChain(listOf(vicalCert)),
        )
        return signedVical.generate(
            AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(vicalCert)), vicalPriv)
        )
    }

    @Test
    fun defaultBundledConfigIncludesIssuerMultipazOrgAndServesEndpoint() = testApplication {
        val service = TrustedIssuersService.createDefault(
            envProvider = { null },
            defaultFilePath = "/nonexistent/trusted_issuers.json",
        )
        val entries = service.getEntries()
        assertEquals(6, entries.size)

        val expectedEntries = listOf(
            Triple("issuer.multipaz.org", false, "f7f8607f915d7edfbb55bb88d135a95c055ba30e"),
            Triple("Multipaz Wallet In-App IACA", true, "aa78557f2782804dc687e9805de998de2fa10241"),
            Triple("OWF Multipaz TestApp Issuer", true, "ab651be056c29053f1dd7f6ce487be68de60c9f5"),
            Triple("OWF Multipaz TestApp Issuer (PQ)", true, "d5d4d51ff36aaa00a67a37b712f458b3d6e2f9e7"),
            Triple("OWF Multipaz TestApp Issuer (PQ/T)", true, "3af41c45b30d4b074b629f7489d81ff0a8ede63f"),
            Triple("Multipaz Tools IACA", true, "de6d33d42a80339c5159983120b5ba0c66a72797"),
        )
        val trustEntries = entries.mapIndexed { idx, entry ->
            val (expectedName, expectedTestOnly, expectedSki) = expectedEntries[idx]
            assertEquals(expectedName, entry.displayName)
            assertEquals(expectedTestOnly, entry.testOnly)
            assertNotNull(entry.certificate)
            val parsedCert = X509Cert.fromPem(entry.certificate!!)
            assertEquals(expectedSki, parsedCert.subjectKeyIdentifier?.toHex())
            when (expectedName) {
                "OWF Multipaz TestApp Issuer (PQ)" -> {
                    val pub = parsedCert.publicKey as? MlDsaPublicKey
                    assertNotNull(pub)
                    assertEquals(Algorithm.ML_DSA_65, pub.algorithm)
                }
                "OWF Multipaz TestApp Issuer (PQ/T)" -> {
                    val pub = parsedCert.publicKey as? HybridPublicKey
                    assertNotNull(pub)
                    assertEquals(Algorithm.ML_DSA_65_ES384, pub.algorithm)
                }
                "Multipaz Tools IACA" -> {
                    val pub = parsedCert.publicKey as? EcPublicKey
                    assertNotNull(pub)
                    assertEquals(EcCurve.P384, pub.curve)
                }
            }
            TrustEntryX509Cert(
                identifier = "builtin-$idx",
                metadata = TrustMetadata(
                    displayName = entry.displayName,
                    displayIconUrl = entry.displayIconUrl,
                    privacyPolicyUrl = entry.privacyPolicyUrl,
                    testOnly = entry.testOnly,
                ),
                certificate = parsedCert,
            )
        }

        application {
            configureTrustedIssuersRouting(trustedIssuersService = service)
        }
        val resp = client.get("/api/verifier/trusted-issuers")
        assertEquals(HttpStatusCode.OK, resp.status)
        assertEquals("no-cache", resp.headers[HttpHeaders.CacheControl])
        val body = Json.decodeFromString(TrustedIssuersResponse.serializer(), resp.bodyAsText())
        assertEquals(6, body.trustedIssuers.size)
        expectedEntries.forEachIndexed { idx, (expectedName, expectedTestOnly, _) ->
            assertEquals(expectedName, body.trustedIssuers[idx].displayName)
            assertEquals(expectedTestOnly, body.trustedIssuers[idx].testOnly)
        }

        val trustManager = ConfigurableTrustManager(
            identifier = "bundledTestTrustManager",
            entries = trustEntries,
        )
        val testAppDsCert = X509Cert.fromPem(
            """
            -----BEGIN CERTIFICATE-----
            MIICizCCAhGgAwIBAgIQTY3WwzFKe/FdezpbgUa+lTAKBggqhkjOPQQDAzAuMR8wHQYDVQQDDBZP
            V0YgTXVsdGlwYXogVEVTVCBJQUNBMQswCQYDVQQGDAJVUzAeFw0yNjExMDMyMDExMDRaFw0yODAy
            MDEyMDExMDRaMCwxHTAbBgNVBAMMFE9XRiBNdWx0aXBheiBURVNUIERTMQswCQYDVQQGDAJVUzBZ
            MBMGByqGSM49AgEGCCqGSM49AwEHA0IABNxkATr49NYdqqQUzsJe59CqGerkutpAzKaW5JGN9mrS
            fm25JOgI6WLwqzBitseuq7lgnMgs0ELbt8LZG/WWv7+jggERMIIBDTAfBgNVHSMEGDAWgBSrZRvg
            VsKQU/Hdf2zkh75o3mDJ9TAOBgNVHQ8BAf8EBAMCB4AwFQYDVR0lAQH/BAswCQYHKIGMXQUBAjBM
            BgNVHRIERTBDhkFodHRwczovL2dpdGh1Yi5jb20vb3BlbndhbGxldC1mb3VuZGF0aW9uLWxhYnMv
            aWRlbnRpdHktY3JlZGVudGlhbDBWBgNVHR8ETzBNMEugSaBHhkVodHRwczovL2dpdGh1Yi5jb20v
            b3BlbndhbGxldC1mb3VuZGF0aW9uLWxhYnMvaWRlbnRpdHktY3JlZGVudGlhbC9jcmwwHQYDVR0O
            BBYEFB2ZRyAG9dvuGgccUiDSitvG8Vj7MAoGCCqGSM49BAMDA2gAMGUCMQCgeUniU3LQYHVoN1oz
            xQcMw6qtrRdMpf4n8LRk+XhjE+NQoBbZANnOeTFGB1JTpD4CMDiGzGeO3yrmPi5jxLUfKgPqaufW
            iGcck4jk7sVL6CT0FXCk+uXZPL4ywQoD4rk0ig==
            -----END CERTIFICATE-----
            """.trimIndent(),
        )
        val trustResult = trustManager.verify(
            chain = listOf(testAppDsCert),
            atTime = Instant.parse("2027-01-01T00:00:00Z"),
        )
        assertTrue(trustResult.isTrusted, "Expected TestApp DS cert to verify via bundled IACA")
        assertNull(trustResult.error)
        assertEquals(1, trustResult.trustPoints.size)
        val matchedTrustPoint = trustResult.trustPoints.single()
        assertEquals("OWF Multipaz TestApp Issuer", matchedTrustPoint.metadata.displayName)
        assertTrue(matchedTrustPoint.metadata.testOnly)
        assertFalse(body.trustedIssuers[0].testOnly)

        // Negative checks: untrusted PQ and PQ/T DS certs signed by unknown IACAs must be rejected
        for (alg in listOf(Algorithm.ML_DSA_65, Algorithm.ML_DSA_65_ES384)) {
            val rogueIacaKey = AsymmetricKey.ephemeral(alg)
            val rogueIacaCert = MdocUtil.generateIacaCertificate(
                iacaKey = rogueIacaKey,
                subject = X500Name.fromName("C=US,CN=Rogue IACA $alg"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = now - 1.days,
                validUntil = now + 365.days,
            )
            val rogueIacaCertified = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(listOf(rogueIacaCert)),
                privateKey = (rogueIacaKey as AsymmetricKey.AnonymousExplicit).privateKey,
                algorithm = alg,
            )
            val rogueDsKey = AsymmetricKey.ephemeral(alg)
            val rogueDsCert = MdocUtil.generateDsCertificate(
                iacaKey = rogueIacaCertified,
                dsKey = rogueDsKey.publicKey,
                subject = X500Name.fromName("C=US,CN=Rogue DS $alg"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = now - 1.days,
                validUntil = now + 300.days,
            )
            val untrustedResult = trustManager.verify(
                chain = listOf(rogueDsCert, rogueIacaCert),
                atTime = now,
            )
            assertFalse(untrustedResult.isTrusted, "Expected untrusted $alg DS cert to be rejected")
            (rogueDsKey as AsymmetricKey.AnonymousExplicit).privateKey.close()
            (rogueIacaKey as AsymmetricKey.AnonymousExplicit).privateKey.close()
        }
    }

    @Test
    fun supportsStandaloneWalletPublicDataBareArrayAndVicalEncodings() = runTest {
        val iacaCert = createSampleIacaCert()
        val vicalBytes = ByteString(createSampleSignedVical(iacaCert))

        val standalone = buildJsonObject {
            putJsonArray("trusted_issuers") {
                addJsonObject {
                    put("display_name", "Prod IACA")
                    put("display_icon_url", "https://example.org/icon.png")
                    put("privacy_policy_url", "https://example.org/privacy")
                    put("test_only", false)
                    put("certificate", iacaCert.toPem())
                }
                addJsonObject {
                    put("display_name", "VICAL Hex")
                    put("test_only", true)
                    put("vical", vicalBytes.toHex())
                }
            }
        }.toString()
        val standaloneEntries = TrustedIssuersService.parseTrustedIssuersJson(standalone)
        assertEquals(2, standaloneEntries.size)
        assertEquals("Prod IACA", standaloneEntries[0].displayName)
        assertEquals("https://example.org/icon.png", standaloneEntries[0].displayIconUrl)
        assertEquals("https://example.org/privacy", standaloneEntries[0].privacyPolicyUrl)
        assertEquals(false, standaloneEntries[0].testOnly)
        assertNull(standaloneEntries[0].vical)
        assertEquals("VICAL Hex", standaloneEntries[1].displayName)
        assertEquals(true, standaloneEntries[1].testOnly)
        assertEquals(vicalBytes.toBase64Url(), standaloneEntries[1].vical)
        assertNull(standaloneEntries[1].certificate)

        // multipaz-wallet default_configuration.json structure
        val walletConfigShape = buildJsonObject {
            put("server_port", 8010)
            putJsonObject("public_data") {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Wallet Styled IACA")
                        put("vical", vicalBytes.toBase64())
                    }
                }
            }
        }.toString()
        val walletEntries = TrustedIssuersService.parseTrustedIssuersJson(walletConfigShape)
        assertEquals(1, walletEntries.size)
        assertEquals("Wallet Styled IACA", walletEntries.single().displayName)
        assertEquals(vicalBytes.toBase64Url(), walletEntries.single().vical)

        // Top-level array and empty array
        val bareArray = buildJsonArray {
            addJsonObject {
                put("display_name", "Bare Array Cert")
                put("certificate", iacaCert.toPem())
            }
        }.toString()
        assertEquals(1, TrustedIssuersService.parseTrustedIssuersJson(bareArray).size)
        assertTrue(TrustedIssuersService.parseTrustedIssuersJson("""{"trusted_issuers":[]}""").isEmpty())
    }

    @Test
    fun loadsFromEnvFileAndFailsFastOnMissingOrMalformed() = runTest {
        val cert = createSampleIacaCert("CN=Env Override IACA")
        val tmpFile = Files.createTempFile("trusted-issuers-test", ".json")
        val oversizedFile = Files.createTempFile("trusted-issuers-oversized", ".json")
        try {
            val payload = buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Env Custom CA")
                        put("certificate", cert.toPem())
                    }
                }
            }.toString()
            Files.writeString(tmpFile, payload)

            val service = TrustedIssuersService.createDefault(
                envProvider = { key ->
                    if (key == TrustedIssuersService.ENV_VAR_NAME) tmpFile.toAbsolutePath().toString() else null
                },
            )
            assertEquals("Env Custom CA", service.getEntries().single().displayName)

            assertFailsWith<IllegalStateException> {
                TrustedIssuersService.createDefault(
                    envProvider = { key ->
                        if (key == TrustedIssuersService.ENV_VAR_NAME) "/nonexistent/missing.json" else null
                    },
                )
            }

            Files.writeString(tmpFile, "{not-valid-json")
            assertFailsWith<IllegalArgumentException> {
                TrustedIssuersService.createDefault(
                    envProvider = { key ->
                        if (key == TrustedIssuersService.ENV_VAR_NAME) tmpFile.toAbsolutePath().toString() else null
                    },
                )
            }

            RandomAccessFile(oversizedFile.toFile(), "rw").use {
                it.setLength(TrustedIssuersService.MAX_JSON_CHARS.toLong() + 1L)
            }
            assertFailsWith<IllegalArgumentException> {
                TrustedIssuersService.createDefault(
                    envProvider = { key ->
                        if (key == TrustedIssuersService.ENV_VAR_NAME) {
                            oversizedFile.toAbsolutePath().toString()
                        } else {
                            null
                        }
                    },
                )
            }
        } finally {
            Files.deleteIfExists(tmpFile)
            Files.deleteIfExists(oversizedFile)
        }
    }

    @Test
    fun rejectsMalformedEntriesUnsafeUrlsAndMissingSkiOrKey() = runTest {
        val validCert = createSampleIacaCert()
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val certWithoutSki = X509Cert.Builder(
            publicKey = priv.publicKey,
            signingKey = AsymmetricKey.anonymous(priv, Algorithm.ESP256),
            serialNumber = ASN1Integer(7),
            subject = X500Name.fromName("C=US,CN=No SKI"),
            issuer = X500Name.fromName("C=US,CN=No SKI"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).build()
        val nonCaWithSki = X509Cert.Builder(
            publicKey = priv.publicKey,
            signingKey = AsymmetricKey.anonymous(priv, Algorithm.ESP256),
            serialNumber = ASN1Integer(8),
            subject = X500Name.fromName("C=US,CN=Leaf With SKI"),
            issuer = X500Name.fromName("C=US,CN=Leaf With SKI"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()
        val caWithoutKeyCertSign = X509Cert.Builder(
            publicKey = priv.publicKey,
            signingKey = AsymmetricKey.anonymous(priv, Algorithm.ESP256),
            serialNumber = ASN1Integer(9),
            subject = X500Name.fromName("C=US,CN=CA Missing KeyCertSign"),
            issuer = X500Name.fromName("C=US,CN=CA Missing KeyCertSign"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        )
            .setBasicConstraints(ca = true, pathLenConstraint = null)
            .includeSubjectKeyIdentifier()
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .build()

        val validVical = createSampleSignedVical(validCert)
        val tamperedVical = ByteString(validVical.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0xFF).toByte() })

        val invalidPayloads = listOf(
            // Missing display_name
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject { put("certificate", validCert.toPem()) }
                }
            }.toString(),
            // Both certificate and vical
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Both")
                        put("certificate", validCert.toPem())
                        put("vical", ByteString(validVical).toBase64Url())
                    }
                }
            }.toString(),
            // Neither certificate nor vical
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject { put("display_name", "Neither") }
                }
            }.toString(),
            // Private key material
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "PrivateKey")
                        put("certificate", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")
                    }
                }
            }.toString(),
            // Cert missing SKI
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "No SKI")
                        put("certificate", certWithoutSki.toPem())
                    }
                }
            }.toString(),
            // Tampered VICAL signature
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Tampered VICAL")
                        put("vical", tamperedVical.toBase64Url())
                    }
                }
            }.toString(),
            // Unsafe icon URL schemes
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Bad Icon")
                        put("display_icon_url", "javascript:alert(1)")
                        put("certificate", validCert.toPem())
                    }
                }
            }.toString(),
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Http Icon")
                        put("display_icon_url", "http://example.org/icon.png")
                        put("certificate", validCert.toPem())
                    }
                }
            }.toString(),
            // Data URL in privacy_policy_url
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Data Privacy")
                        put("privacy_policy_url", "data:text/html,<script>alert(1)</script>")
                        put("certificate", validCert.toPem())
                    }
                }
            }.toString(),
            // Userinfo in https URL
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "UserInfo Icon")
                        put("display_icon_url", "https://user:pass@example.org/icon.png")
                        put("certificate", validCert.toPem())
                    }
                }
            }.toString(),
            // Backslash in https URL
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Backslash Privacy")
                        put("privacy_policy_url", "https://example.org\\evil.org/policy")
                        put("certificate", validCert.toPem())
                    }
                }
            }.toString(),
            // Non-CA certificate with SKI
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Leaf Cert")
                        put("certificate", nonCaWithSki.toPem())
                    }
                }
            }.toString(),
            // CA certificate without KEY_CERT_SIGN
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Missing KeyCertSign")
                        put("certificate", caWithoutKeyCertSign.toPem())
                    }
                }
            }.toString(),
            // Non-boolean test_only values
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "String test_only yes")
                        put("test_only", "yes")
                        put("certificate", validCert.toPem())
                    }
                }
            }.toString(),
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "String test_only true")
                        put("test_only", "true")
                        put("certificate", validCert.toPem())
                    }
                }
            }.toString(),
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Numeric test_only")
                        put("test_only", 1)
                        put("certificate", validCert.toPem())
                    }
                }
            }.toString(),
            // Tampered CA self-signature
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    val tamperedDer = validCert.encoded.toByteArray().also {
                        it[it.size - 1] = (it[it.size - 1].toInt() xor 0xFF).toByte()
                    }
                    addJsonObject {
                        put("display_name", "Tampered CA Sig")
                        put("certificate", X509Cert(ByteString(tamperedDer)).toPem())
                    }
                }
            }.toString(),
            // Valid Base64 of non-DER bytes inside PEM markers
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Non-DER PEM Bytes")
                        put("certificate", "-----BEGIN CERTIFICATE-----\nAQIDBAUG\n-----END CERTIFICATE-----")
                    }
                }
            }.toString(),
            // Multiple concatenated PEM certificates
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Multi PEM")
                        put("certificate", "${validCert.toPem().trim()}\n${validCert.toPem().trim()}")
                    }
                }
            }.toString(),
            // Unexpected trailing text after END CERTIFICATE
            buildJsonObject {
                putJsonArray("trusted_issuers") {
                    addJsonObject {
                        put("display_name", "Trailing Garbage PEM")
                        put("certificate", "${validCert.toPem().trim()}\nTRAILING_GARBAGE")
                    }
                }
            }.toString(),
        )

        for (badJson in invalidPayloads) {
            assertFailsWith<IllegalArgumentException>("Expected failure for: $badJson") {
                TrustedIssuersService.parseTrustedIssuersJson(badJson)
            }
        }
    }
}
