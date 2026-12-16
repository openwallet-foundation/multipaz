@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
    kotlin.io.encoding.ExperimentalEncodingApi::class,
)

package org.multipaz.tools.frontend

import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.cbor.Cbor
import org.multipaz.cose.Cose
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.HybridKemPrivateKey
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.HybridPrivateKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mpzpass.MpzPass
import org.multipaz.tools.frontend.verifier.generateSelfSignedReaderKey
import org.w3c.dom.HTMLOptionElement
import react.create
import react.dom.client.createRoot
import kotlin.js.Promise

class PqtToolsSupportTest {

    private val expectedPqtSigningAlgorithms = listOf(
        Algorithm.ML_DSA_44_ES256,
        Algorithm.ML_DSA_44_ED25519,
        Algorithm.ML_DSA_65_ES256,
        Algorithm.ML_DSA_65_ES384,
        Algorithm.ML_DSA_87_ES384,
    )

    private suspend fun awaitBrowserTick(ms: Int = 50) {
        Promise<Unit> { resolve, _ ->
            window.setTimeout({ resolve(Unit) }, ms)
        }.await()
    }

    private fun buildPkcs8V1Pem(privateKey: PrivateKey): String {
        val v0Pem = privateKey.toPem()
        val v0Der = Base64.Mime.decode(
            v0Pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .trim()
        )
        val v0Seq = ASN1.decode(ByteString(v0Der)) as ASN1Sequence
        val pubBitStringPayload = buildByteString {
            append(0)
            append((privateKey.publicKey as HybridPublicKey).encoded)
        }
        val v1Seq = ASN1Sequence(
            listOf(
                ASN1Integer(1L),
                v0Seq.elements[1],
                v0Seq.elements[2],
                ASN1TaggedObject(
                    ASN1TagClass.CONTEXT_SPECIFIC,
                    ASN1Encoding.PRIMITIVE,
                    1,
                    pubBitStringPayload,
                ),
            )
        )
        val b64 = Base64.Mime.encode(ASN1.encode(v1Seq).toByteArray())
        return "-----BEGIN PRIVATE KEY-----\n$b64\n-----END PRIVATE KEY-----"
    }

    @Test
    fun signingAlgorithmOptionsIncludeAllPqtAndRejectNonSigningKeys() = runTest {
        val supportedHybrid = Crypto.supportedHybridSigningAlgorithms
        assertTrue(
            expectedPqtSigningAlgorithms.all { it in supportedHybrid },
            "Expected all 5 PQ/T signing algorithms to be supported in JS runtime, got: $supportedHybrid",
        )

        val options = availableSigningAlgorithmOptions().map { it.algorithm }.toSet()
        for (alg in expectedPqtSigningAlgorithms) {
            assertTrue(alg in options, "Expected $alg in availableSigningAlgorithmOptions()")
        }

        // Non-signing algorithms must fail closed.
        assertFailsWith<IllegalArgumentException> {
            createSigningPrivateKey(Algorithm.MLKEM768_P256)
        }
        assertFailsWith<IllegalArgumentException> {
            createSigningPrivateKey(Algorithm.ML_KEM_768)
        }
        assertFailsWith<IllegalArgumentException> {
            createSigningPrivateKey(Algorithm.A128GCM)
        }
    }

    @Test
    fun pqtKeyParsingFormattingAndNegativeMismatches() = runTest {
        val otherKey = createSigningPrivateKey(Algorithm.ML_DSA_65_ES384)
        try {
            for (alg in expectedPqtSigningAlgorithms) {
                val key = createSigningPrivateKey(alg)
                try {
                    assertEquals(HybridPrivateKey::class, key::class)
                    assertEquals(HybridPublicKey::class, key.publicKey::class)

                    val privReps = formatPrivateKeyForDisplay(key)
                    val pubReps = formatPublicKeyForDisplay(key.publicKey)
                    val privJwk = assertNotNull(privReps.jwkPretty)
                    val privPem = assertNotNull(privReps.pem)
                    assertNotNull(privReps.coseHex)
                    assertNotNull(privReps.cdn)
                    assertNull(privReps.pemUnavailableReason)
                    assertNull(privReps.jwkUnavailableReason)
                    assertNull(privReps.coseUnavailableReason)

                    val pubPem = assertNotNull(pubReps.pem)
                    assertNotNull(pubReps.jwkPretty)
                    assertNotNull(pubReps.coseHex)
                    assertNotNull(pubReps.cdn)

                    // JWK with & without expectedPublicKey
                    parsePrivateKeyWithPublicKey(privJwk).use { parsed ->
                        assertEquals(key.publicKey, parsed.publicKey)
                    }
                    parsePrivateKeyWithPublicKey(privJwk, key.publicKey).use { parsed ->
                        assertEquals(key.publicKey, parsed.publicKey)
                    }

                    // PKCS#8 v0 PEM + expectedPublicKey
                    parsePrivateKeyWithPublicKey(privPem, key.publicKey).use { parsed ->
                        assertEquals(key.publicKey, parsed.publicKey)
                    }

                    // Dual PEM (PRIVATE KEY + PUBLIC KEY) without explicit expectedPublicKey
                    val dualPem = "$privPem\n$pubPem"
                    parsePrivateKeyWithPublicKey(dualPem).use { parsed ->
                        assertEquals(key.publicKey, parsed.publicKey)
                    }

                    // PKCS#8 v1 OneAsymmetricKey PEM without external expectedPublicKey
                    val v1Pem = buildPkcs8V1Pem(key)
                    parsePrivateKeyWithPublicKey(v1Pem).use { parsed ->
                        assertEquals(key.publicKey, parsed.publicKey)
                    }

                    // Standalone PKCS#8 v0 PQ/T PEM without publicKey must fail cleanly
                    assertFailsWith<IllegalArgumentException> {
                        parsePrivateKeyWithPublicKey(privPem)
                    }

                    // Mismatched expectedPublicKey must fail closed across JWK, v0 PEM, and v1 PEM
                    assertFailsWith<IllegalArgumentException> {
                        parsePrivateKeyWithPublicKey(privJwk, otherKey.publicKey)
                    }
                    assertFailsWith<IllegalArgumentException> {
                        parsePrivateKeyWithPublicKey(privPem, otherKey.publicKey)
                    }
                    assertFailsWith<IllegalArgumentException> {
                        parsePrivateKeyWithPublicKey(v1Pem, otherKey.publicKey)
                    }
                } finally {
                    key.close()
                }
            }

            // EC PEM with accompanying PUBLIC KEY block or expectedPublicKey works; bare PEM without [1] fails cleanly
            val ecKey = Crypto.createEcPrivateKey(EcCurve.P256)
            try {
                parsePrivateKeyWithPublicKey(ecKey.toPem(), ecKey.publicKey).use { parsed ->
                    assertEquals(ecKey.publicKey, parsed.publicKey)
                }
                parsePrivateKeyWithPublicKey("${ecKey.toPem()}\n${ecKey.publicKey.toPem()}").use { parsed ->
                    assertEquals(ecKey.publicKey, parsed.publicKey)
                }
                assertFailsWith<IllegalArgumentException> {
                    parsePrivateKeyWithPublicKey(ecKey.toPem())
                }
            } finally {
                ecKey.close()
            }
        } finally {
            otherKey.close()
        }
    }

    @Test
    fun hybridKemFormattingDegradesGracefullyWithoutThrowing() = runTest {
        val supportedKem = Crypto.supportedHybridKemAlgorithms
        if (supportedKem.isEmpty()) {
            return@runTest
        }
        val kemKey = Crypto.createHybridKemPrivateKey(supportedKem.first())
        try {
            assertEquals(HybridKemPrivateKey::class, kemKey::class)
            assertEquals(HybridKemPublicKey::class, kemKey.publicKey::class)

            val pubReps = formatPublicKeyForDisplay(kemKey.publicKey)
            assertNull(pubReps.pem)
            assertFalse(pubReps.pemUnavailableReason.isNullOrBlank())
            assertNotNull(pubReps.jwkPretty)
            assertNotNull(pubReps.coseHex)
            assertNotNull(pubReps.cdn)

            val privReps = formatPrivateKeyForDisplay(kemKey)
            assertNull(privReps.pem)
            assertFalse(privReps.pemUnavailableReason.isNullOrBlank())
            if (!kemKey.hasSeed) {
                assertNull(privReps.jwkPretty)
                assertFalse(privReps.jwkUnavailableReason.isNullOrBlank())
                assertNull(privReps.coseHex)
                assertFalse(privReps.coseUnavailableReason.isNullOrBlank())
            }
        } finally {
            kemKey.close()
        }
    }

    @Test
    fun pqtCertificateGenerationAndPkcs12RoundTrip() = runTest {
        val now = Clock.System.now()
        val priv = createSigningPrivateKey(Algorithm.ML_DSA_65_ES256)
        try {
            val cert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.AnonymousExplicit(priv),
                subject = X500Name.fromName("CN=PQ/T Cert Test,O=Multipaz,C=US"),
                serial = ASN1Integer(42L),
                validFrom = now - 5.seconds,
                validUntil = now + 365.days,
                issuerAltNameUrl = "http://iaca.example.com",
                crlUrl = "http://iaca.example.com/crl",
            )
            cert.verify(cert.publicKey)

            val p12Bytes = Pkcs12(priv, X509CertChain(listOf(cert))).toDer(passphrase = "test-pw")
            val decoded = Pkcs12.fromDer(p12Bytes, passphrase = "test-pw")
            try {
                val jwkText = Json { prettyPrint = true }.encodeToString(
                    JsonObject.serializer(),
                    decoded.privateKey.toJwk(),
                )
                val leafPub = decoded.certChain.certificates.first().publicKey
                parsePrivateKeyWithPublicKey(jwkText, leafPub).use { reparsed ->
                    assertEquals(priv.publicKey, reparsed.publicKey)
                }
            } finally {
                decoded.privateKey.close()
            }
        } finally {
            priv.close()
        }
    }

    @Test
    fun readerKeyGenerationSupportsAllPqtAlgorithms() = runTest {
        for (alg in expectedPqtSigningAlgorithms) {
            val generated = generateSelfSignedReaderKey(
                id = "test-${alg.name}",
                label = "Test ${alg.name}",
                algorithm = alg,
            )
            try {
                val leaf = generated.certChain.certificates.first()
                assertTrue(leaf.publicKey is HybridPublicKey)
                assertEquals(alg, (leaf.publicKey as HybridPublicKey).algorithm)
                leaf.verify(leaf.publicKey)
            } finally {
                generated.privateKey.close()
            }
        }
    }

    @Test
    fun mpzPassCreationSupportsPqtAutoCustomAndRejectsMismatches() = runTest {
        val pqtPassBytes = createMpzPassBytes(
            MpzPassCreationConfig(
                passName = "PQ/T Test Pass",
                passTypeName = "Test mDL",
                uniqueId = "pqt-test-1",
                version = 0L,
                updateUrl = null,
                userAuthenticationRequired = false,
                readerIdentifiersHex = emptyList(),
                shareable = true,
                credentialCount = 1,
                certMode = "auto",
                autoIssuerAlgorithm = Algorithm.ML_DSA_65_ES256,
                passSignatureMode = "auto",
                autoPassSigAlgorithm = Algorithm.ML_DSA_65_ES256,
                docType = DrivingLicense.MDL_DOCTYPE,
                mdocKeyBound = true,
                deviceKeyAlgorithm = Algorithm.ML_DSA_44_ED25519,
                namespaces = listOf(
                    EditableNamespace(
                        name = DrivingLicense.MDL_NAMESPACE,
                        elements = mutableListOf(
                            EditableDataElement(
                                identifier = "given_name",
                                type = "string",
                                value = "Erika",
                            )
                        ),
                    )
                ),
                cardArtBytes = null,
            )
        )

        val parsed = MpzPass.fromDataItem(Cbor.decode(ByteString(pqtPassBytes)))
        assertNotNull(parsed.issuerCertificateChain)
        val passIssuerPub = parsed.issuerCertificateChain!!.certificates.first().publicKey as? HybridPublicKey
        assertNotNull(passIssuerPub)
        assertEquals(Algorithm.ML_DSA_65_ES256, passIssuerPub.algorithm)

        assertEquals(1, parsed.isoMdoc.size)
        val mdoc = parsed.isoMdoc.single()
        try {
            val devicePub = mdoc.deviceKeyPrivate?.publicKey as? HybridPublicKey
            assertNotNull(devicePub)
            assertEquals(Algorithm.ML_DSA_44_ED25519, devicePub.algorithm)

            val algHeader = mdoc.issuerAuth.protectedHeaders[Cose.COSE_LABEL_ALG.toCoseLabel]?.asNumber?.toInt()
            assertEquals(Algorithm.ML_DSA_65_ES256.coseAlgorithmIdentifier, algHeader)

            val dsChain = mdoc.issuerAuth.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]?.asX509CertChain
            assertNotNull(dsChain)
            val dsCert = dsChain.certificates.first()
            Cose.coseSign1Check(dsCert.publicKey, null, mdoc.issuerAuth, Algorithm.ML_DSA_65_ES256)
        } finally {
            mdoc.deviceKeyPrivate?.close()
        }

        // Custom PQ/T DS cert + JWK key path and negative key/cert mismatch checks
        val now = Clock.System.now()
        val iacaKey = createSigningPrivateKey(Algorithm.ML_DSA_65_ES256)
        val dsKey = createSigningPrivateKey(Algorithm.ML_DSA_65_ES256)
        val wrongKey = createSigningPrivateKey(Algorithm.ML_DSA_65_ES256)
        try {
            val iacaCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.AnonymousExplicit(iacaKey),
                subject = X500Name.fromName("CN=Custom PQ/T IACA,C=ZZ"),
                serial = ASN1Integer(10L),
                validFrom = now - 5.seconds,
                validUntil = now + 365.days,
            )
            val dsCert = MdocUtil.generateDsCertificate(
                iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaKey),
                dsKey = dsKey.publicKey,
                subject = X500Name.fromName("CN=Custom PQ/T DS,C=ZZ"),
                serial = ASN1Integer(11L),
                validFrom = now - 5.seconds,
                validUntil = now + 365.days,
            )
            val dsJwk = formatPrivateKeyForDisplay(dsKey).jwkPretty!!
            val wrongJwk = formatPrivateKeyForDisplay(wrongKey).jwkPretty!!

            val customPassBytes = createMpzPassBytes(
                MpzPassCreationConfig(
                    passName = "Custom PQ/T Pass",
                    passTypeName = "Test mDL",
                    uniqueId = "pqt-custom-1",
                    version = 0L,
                    updateUrl = null,
                    userAuthenticationRequired = false,
                    readerIdentifiersHex = emptyList(),
                    shareable = true,
                    credentialCount = 1,
                    certMode = "custom",
                    customIacaCertPem = iacaCert.toPem(),
                    customDsCertPem = dsCert.toPem(),
                    customDsPrivateKeyInput = dsJwk,
                    passSignatureMode = "custom",
                    customPassCertPem = dsCert.toPem(),
                    customPassPrivateKeyInput = dsJwk,
                    docType = DrivingLicense.MDL_DOCTYPE,
                    mdocKeyBound = true,
                    deviceKeyAlgorithm = Algorithm.ML_DSA_65_ES256,
                    namespaces = emptyList(),
                    cardArtBytes = null,
                )
            )
            val customParsed = MpzPass.fromDataItem(Cbor.decode(ByteString(customPassBytes)))
            customParsed.isoMdoc.forEach { it.deviceKeyPrivate?.close() }

            // Negative: mismatched DS private key vs DS cert
            assertFailsWith<IllegalArgumentException> {
                createMpzPassBytes(
                    MpzPassCreationConfig(
                        passName = "Bad DS Pass",
                        passTypeName = "Test mDL",
                        uniqueId = "bad-ds",
                        version = 0L,
                        updateUrl = null,
                        userAuthenticationRequired = false,
                        readerIdentifiersHex = emptyList(),
                        shareable = true,
                        credentialCount = 1,
                        certMode = "custom",
                        customIacaCertPem = iacaCert.toPem(),
                        customDsCertPem = dsCert.toPem(),
                        customDsPrivateKeyInput = wrongJwk,
                        passSignatureMode = "none",
                        docType = DrivingLicense.MDL_DOCTYPE,
                        mdocKeyBound = false,
                        namespaces = emptyList(),
                        cardArtBytes = null,
                    )
                )
            }

            // Negative: mismatched Pass issuer private key vs Pass cert
            assertFailsWith<IllegalArgumentException> {
                createMpzPassBytes(
                    MpzPassCreationConfig(
                        passName = "Bad Pass Sig",
                        passTypeName = "Test mDL",
                        uniqueId = "bad-pass",
                        version = 0L,
                        updateUrl = null,
                        userAuthenticationRequired = false,
                        readerIdentifiersHex = emptyList(),
                        shareable = true,
                        credentialCount = 1,
                        certMode = "auto",
                        autoIssuerAlgorithm = Algorithm.ML_DSA_65_ES256,
                        passSignatureMode = "custom",
                        customPassCertPem = dsCert.toPem(),
                        customPassPrivateKeyInput = wrongJwk,
                        docType = DrivingLicense.MDL_DOCTYPE,
                        mdocKeyBound = false,
                        namespaces = emptyList(),
                        cardArtBytes = null,
                    )
                )
            }
        } finally {
            iacaKey.close()
            dsKey.close()
            wrongKey.close()
        }
    }

    @Test
    fun keyGenAndCertGenComponentsExposeHybridOptionsInDom() = runTest {
        val keyGenContainer = document.createElement("div")
        val certGenContainer = document.createElement("div")
        document.body!!.appendChild(keyGenContainer)
        document.body!!.appendChild(certGenContainer)
        val keyGenRoot = createRoot(keyGenContainer.unsafeCast<web.dom.Element>())
        val certGenRoot = createRoot(certGenContainer.unsafeCast<web.dom.Element>())
        try {
            keyGenRoot.render(KeyGeneratorComponent.create {})
            certGenRoot.render(CertGeneratorComponent.create {})
            awaitBrowserTick(60)

            val keyGenOptionValues = (0 until keyGenContainer.querySelectorAll("option").length)
                .map { idx ->
                    keyGenContainer.querySelectorAll("option").item(idx)!!.unsafeCast<HTMLOptionElement>().value
                }
            assertTrue(
                KeyFamily.HYBRID_SIGNING.name in keyGenOptionValues,
                "Expected HYBRID_SIGNING option in KeyGeneratorComponent DOM, got: $keyGenOptionValues",
            )
            if (availableHybridKemOptions().isNotEmpty()) {
                assertTrue(
                    KeyFamily.HYBRID_KEM.name in keyGenOptionValues,
                    "Expected HYBRID_KEM option in KeyGeneratorComponent DOM, got: $keyGenOptionValues",
                )
            }

            val certGenOptionValues = (0 until certGenContainer.querySelectorAll("option").length)
                .map { idx ->
                    certGenContainer.querySelectorAll("option").item(idx)!!.unsafeCast<HTMLOptionElement>().value
                }
            assertTrue(
                KeyFamily.HYBRID_SIGNING.name in certGenOptionValues,
                "Expected HYBRID_SIGNING option in CertGeneratorComponent DOM, got: $certGenOptionValues",
            )
            assertFalse(
                KeyFamily.HYBRID_KEM.name in certGenOptionValues,
                "Did not expect HYBRID_KEM option in CertGeneratorComponent DOM",
            )
        } finally {
            keyGenRoot.unmount()
            certGenRoot.unmount()
            keyGenContainer.remove()
            certGenContainer.remove()
        }
    }
}
