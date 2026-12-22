@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.wallet

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.contentType
import io.ktor.http.formUrlEncode
import io.ktor.http.parseUrlEncodedParameters
import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.await
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.claim.MdocClaim
import org.multipaz.cose.Cose
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentUseCaseSolution
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.mdocPresentmentGenerateResponse
import org.multipaz.presentment.mdocPresentmentObtainConsent
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.prompt.TransactionDataRendererNotAvailableException
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.frontend.AboutArchitectureComponent
import org.multipaz.tools.frontend.createSigningPrivateKey
import org.multipaz.tools.frontend.verifyPrivateKeyMatchesPublicKey
import org.multipaz.trustmanagement.ConfigurableTrustManager
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import org.multipaz.webtoken.buildJwt
import org.w3c.dom.HTMLButtonElement
import react.create
import react.dom.client.createRoot
import kotlin.js.Promise
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlin.uuid.Uuid

class WebWalletTest {

    private suspend fun awaitBrowserTick(ms: Int = 60) {
        Promise<Unit> { resolve, _ ->
            window.setTimeout({ resolve(Unit) }, ms)
        }.await()
    }

    @Test
    fun builtInToolsIacaIsValidP384AndMatchesKeyPair() = runTest {
        val cert = BuiltInToolsIaca.cert
        val pub = cert.publicKey as? EcPublicKey
        assertNotNull(pub)
        assertEquals(EcCurve.P384, pub.curve)
        assertEquals(BuiltInToolsIaca.SKI_HEX, cert.subjectKeyIdentifier?.toHex())
        assertEquals(BuiltInToolsIaca.SUBJECT_NAME, cert.subject.name)
        assertEquals(Instant.parse("2025-01-01T00:00:00Z"), cert.validityNotBefore)
        assertEquals(Instant.parse("2036-01-01T00:00:00Z"), cert.validityNotAfter)

        verifyPrivateKeyMatchesPublicKey(
            privateKey = BuiltInToolsIaca.privateKey,
            expectedPublicKey = cert.publicKey,
            requireSigning = true,
        )
    }

    @Test
    fun issueStarterAndCustomCredentialsAndVerifySignatures() = runTest {
        val storage = EphemeralStorage()
        val now = Clock.System.now()
        val runtime = WebWalletRuntime.create(
            storage = storage,
            seedStarterDocuments = true,
            loadBuiltInReaderRoots = false,
        )
        try {
            val docIds = runtime.documentStore.listDocumentIds()
            assertEquals(2, docIds.size)

            val builtInTrust = ConfigurableTrustManager(
                identifier = "builtInIacaTrust",
                entries = listOf(
                    TrustEntryX509Cert(
                        identifier = "tools-iaca",
                        metadata = TrustMetadata(displayName = BuiltInToolsIaca.DISPLAY_NAME, testOnly = true),
                        certificate = BuiltInToolsIaca.cert,
                    )
                ),
            )

            var verifiedMdocCount = 0
            var verifiedSdJwtCount = 0
            for (id in docIds) {
                val doc = runtime.documentStore.lookupDocument(id)!!
                val creds = doc.getCredentials()
                assertTrue(creds.isNotEmpty())
                for (cred in creds) {
                    if (cred is KeyBoundMdocCredential) {
                        val certChain = cred.issuerCertChain
                        val trustRes = builtInTrust.verify(certChain.certificates, atTime = now)
                        assertTrue(trustRes.isTrusted, "Expected mdoc DS cert to chain to BuiltInToolsIaca")
                        val claims = cred.getClaims(runtime.documentTypeRepository)
                        assertTrue(claims.isNotEmpty())
                        verifiedMdocCount++
                    } else if (cred is KeyBoundSdJwtVcCredential) {
                        val sdJwt = SdJwt.fromCompactSerialization(cred.issuerProvidedData.decodeToString())
                        val dsCert = sdJwt.x5c!!.certificates.first()
                        val trustRes = builtInTrust.verify(sdJwt.x5c!!.certificates, atTime = now)
                        assertTrue(trustRes.isTrusted, "Expected SD-JWT DS cert to chain to BuiltInToolsIaca")
                        val payload = sdJwt.verify(dsCert.publicKey)
                        assertEquals(EUPersonalID.EUPID_VCT, payload["vct"]!!.jsonPrimitive.content)
                        assertEquals(
                            WebWalletCredentialIssuer.DEFAULT_SD_JWT_ISSUER,
                            payload["iss"]!!.jsonPrimitive.content,
                        )
                        val kbCredClaims = cred.getClaims(runtime.documentTypeRepository)
                        assertTrue(kbCredClaims.any { extractPortraitDataUri(it) != null })
                        verifiedSdJwtCount++
                    }
                }
            }
            assertEquals(2, verifiedMdocCount)
            assertEquals(1, verifiedSdJwtCount)

            // Custom P-256 IACA import + negative mismatched keypair rejection
            val customPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            val otherPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            try {
                val customCert = MdocUtil.generateIacaCertificate(
                    iacaKey = AsymmetricKey.anonymous(customPriv, Algorithm.ESP256),
                    subject = X500Name.fromName("C=US,CN=Custom Test IACA"),
                    serial = ASN1Integer.fromRandom(128),
                    validFrom = now - 1.days,
                    validUntil = now + 365.days,
                )

                assertFailsWith<IllegalArgumentException> {
                    runtime.importCustomIacaPem(
                        certChainInput = customCert.toPem(),
                        privateKeyPem = otherPriv.toPem(),
                    )
                }

                val summary = runtime.importCustomIacaPem(
                    certChainInput = customCert.toPem(),
                    privateKeyPem = customPriv.toPem(),
                    displayName = "My Custom IACA",
                )
                assertEquals(WalletIacaMode.CUSTOM_IMPORTED, summary.mode)
                assertEquals("My Custom IACA", summary.displayName)

                val customDoc = runtime.issueDocument(
                    documentType = DrivingLicense.getDocumentType(),
                    issueMdoc = true,
                    issueSdJwt = false,
                    now = now,
                )
                val customCred = customDoc.getCredentials().single() as KeyBoundMdocCredential
                val customTrust = ConfigurableTrustManager(
                    identifier = "customTrust",
                    entries = listOf(
                        TrustEntryX509Cert(
                            identifier = "custom",
                            metadata = TrustMetadata(displayName = "My Custom IACA", testOnly = true),
                            certificate = customCert,
                        )
                    ),
                )
                assertTrue(customTrust.verify(customCred.issuerCertChain.certificates, atTime = now).isTrusted)

                // PKCS#12 import positive check
                val p12Bytes = Pkcs12(customPriv, X509CertChain(listOf(customCert))).toDer(passphrase = "secret123")
                val decodedP12 = Pkcs12.fromDer(p12Bytes, passphrase = "secret123")
                try {
                    val p12Summary = runtime.importCustomIacaPkcs12(decodedP12, displayName = "P12 IACA")
                    assertEquals(WalletIacaMode.CUSTOM_IMPORTED, p12Summary.mode)
                    assertEquals("P12 IACA", p12Summary.displayName)
                } finally {
                    decodedP12.privateKey.close()
                }
            } finally {
                customPriv.close()
                otherPriv.close()
            }
        } finally {
            runtime.wipeWallet()
            runtime.close()
        }
    }

    @Test
    fun inMemoryMdocPresentmentVerifiesResponseAndConsentCancelThrows() = runTest {
        val now = Clock.System.now()
        val runtime = WebWalletRuntime.create(
            storage = EphemeralStorage(),
            seedStarterDocuments = true,
            loadBuiltInReaderRoots = false,
        )
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerRootPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        try {
            val readerRootCert = MdocUtil.generateReaderRootCertificate(
                readerRootKey = AsymmetricKey.anonymous(readerRootPriv, Algorithm.ESP256),
                subject = X500Name.fromName("C=US,CN=Test Reader Root"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - 1.days,
                validUntil = now + 365.days,
                crlUrl = "https://tools.multipaz.org/crl",
            )
            runtime.addCustomReaderRoot(readerRootCert.toPem(), "Test Reader Root")

            val readerCert = MdocUtil.generateReaderCertificate(
                readerRootKey = AsymmetricKey.X509CertifiedExplicit(
                    certChain = X509CertChain(listOf(readerRootCert)),
                    privateKey = readerRootPriv,
                ),
                readerKey = readerPriv.publicKey,
                subject = X500Name.fromName("C=US,CN=Test Reader Leaf"),
                dnsName = "reader.example",
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - 1.days,
                validUntil = now + 30.days,
            )

            val sessionTranscript = buildCborArray {
                add(Tagged(Tagged.ENCODED_CBOR, Bstr(ByteString(0x01, 0x02))))
                add(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(eReaderKey.publicKey.toCoseKey().toDataItem()))))
                add(Simple.NULL)
            }

            val readerKey = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(listOf(readerCert, readerRootCert)),
                privateKey = readerPriv,
            )
            val deviceRequest = buildDeviceRequest(sessionTranscript = sessionTranscript) {
                addDocRequest(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    nameSpaces = mapOf(
                        DrivingLicense.MDL_NAMESPACE to mapOf(
                            "given_name" to false,
                            "family_name" to true,
                        )
                    ),
                    readerKey = readerKey,
                )
            }
            deviceRequest.verifyReaderAuthentication(sessionTranscript)

            var observedTrustedName: String? = null
            var observedRetainedNames: List<String> = emptyList()
            var observedNonRetainedNames: List<String> = emptyList()
            val approveSource = runtime.createPresentmentSource { _, trustedIdentity, data, preselected, _ ->
                observedTrustedName = trustedIdentity?.trustMetadata?.displayName
                val defaults = data.defaultSelections(preselected)
                val match = data.useCases[0].solutions[defaults[0][0]].matches[0]
                observedRetainedNames = match.retainedDisclosedClaims
                    .filterIsInstance<MdocClaim>()
                    .map { it.dataElementName }
                observedNonRetainedNames = match.nonRetainedDisclosedClaims
                    .filterIsInstance<MdocClaim>()
                    .map { it.dataElementName }
                data.toPresentmentSelection(defaults)
            }

            val selection = mdocPresentmentObtainConsent(
                deviceRequest = deviceRequest,
                source = approveSource,
                keyAgreementPossible = listOf(EcCurve.P256),
            )
            val response = mdocPresentmentGenerateResponse(
                selection = selection,
                deviceRequest = deviceRequest,
                eReaderKey = eReaderKey.publicKey,
                sessionTranscript = sessionTranscript,
                source = approveSource,
            )

            assertEquals("Test Reader Root", observedTrustedName)
            assertEquals(listOf("family_name"), observedRetainedNames)
            assertEquals(listOf("given_name"), observedNonRetainedNames)

            val parsedResponse = DeviceResponse.fromDataItem(response.deviceResponse.toDataItem())
            parsedResponse.verify(
                sessionTranscript = sessionTranscript,
                eReaderKey = AsymmetricKey.anonymous(eReaderKey),
                deviceRequest = deviceRequest,
                documentTypeRepository = runtime.documentTypeRepository,
                atTime = now,
            )

            val mdocDoc = parsedResponse.documents.single()
            assertEquals(DrivingLicense.MDL_DOCTYPE, mdocDoc.docType)
            val iacaTrust = ConfigurableTrustManager(
                identifier = "check",
                entries = listOf(
                    TrustEntryX509Cert("iaca", TrustMetadata(testOnly = true), BuiltInToolsIaca.cert)
                ),
            )
            assertTrue(iacaTrust.verify(mdocDoc.issuerCertChain.certificates, atTime = now).isTrusted)

            // Negative case: canceling consent must throw PresentmentCanceledException
            val cancelSource = runtime.createPresentmentSource { _, _, _, _, _ -> null }
            assertFailsWith<PresentmentCanceledException> {
                mdocPresentmentObtainConsent(
                    deviceRequest = deviceRequest,
                    source = cancelSource,
                    keyAgreementPossible = listOf(EcCurve.P256),
                )
            }
        } finally {
            eReaderKey.close()
            readerRootPriv.close()
            readerPriv.close()
            runtime.close()
        }
    }

    @Test
    fun openId4VpUriSchemePresentmentWithTextAcceptancePositiveAndNegative() = runTest {
        val now = Clock.System.now()
        val runtime = WebWalletRuntime.create(
            storage = EphemeralStorage(),
            seedStarterDocuments = true,
            loadBuiltInReaderRoots = false,
        )
        val readerRootPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val rpPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        try {
            val readerRootCert = MdocUtil.generateReaderRootCertificate(
                readerRootKey = AsymmetricKey.anonymous(readerRootPriv, Algorithm.ESP256),
                subject = X500Name.fromName("C=US,CN=OID4VP Root"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - 1.days,
                validUntil = now + 365.days,
                crlUrl = "https://verifier.example/crl",
            )
            val rpCert = MdocUtil.generateReaderCertificate(
                readerRootKey = AsymmetricKey.X509CertifiedExplicit(
                    certChain = X509CertChain(listOf(readerRootCert)),
                    privateKey = readerRootPriv,
                ),
                readerKey = rpPriv.publicKey,
                subject = X500Name.fromName("C=US,CN=verifier.example"),
                dnsName = "verifier.example",
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - 1.days,
                validUntil = now + 30.days,
            )
            val rpKey = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(listOf(rpCert, readerRootCert)),
                privateKey = rpPriv,
            )

            suspend fun buildSignedRequestJwt(
                transactionDataEntries: List<String>,
            ): String = buildJwt(key = rpKey, type = "oauth-authz-req+jwt") {
                put("response_type", "vp_token")
                put("response_mode", "direct_post")
                put("response_uri", "https://verifier.example/oid4vp/response")
                put("client_id", "x509_san_dns:verifier.example")
                put("nonce", "wallet-test-nonce-123")
                putJsonObject("dcql_query") {
                    putJsonArray("credentials") {
                        addJsonObject {
                            put("id", "pid_sdjwt")
                            put("format", "dc+sd-jwt")
                            putJsonObject("meta") {
                                putJsonArray("vct_values") { add(EUPersonalID.EUPID_VCT) }
                            }
                            putJsonArray("claims") {
                                addJsonObject {
                                    putJsonArray("path") { add("given_name") }
                                }
                            }
                        }
                    }
                }
                if (transactionDataEntries.isNotEmpty()) {
                    putJsonArray("transaction_data") {
                        transactionDataEntries.forEach { add(it) }
                    }
                }
                putJsonObject("client_metadata") {
                    putJsonObject("vp_formats_supported") {
                        putJsonObject("dc+sd-jwt") {
                            putJsonArray("sd-jwt_alg_values") {
                                add(Algorithm.ESP384.joseAlgorithmIdentifier)
                                add(Algorithm.ESP256.joseAlgorithmIdentifier)
                            }
                            putJsonArray("kb-jwt_alg_values") {
                                add(Algorithm.ESP256.joseAlgorithmIdentifier)
                            }
                        }
                    }
                }
            }

            val txAcceptedJson = buildJsonObject {
                put("type", TextAcceptanceTransaction.identifier)
                putJsonArray("credential_ids") { add("pid_sdjwt") }
                putJsonArray("transaction_data_hashes_alg") { add("sha-256") }
                put("summary", "Confirm identity verification")
                put("text", "I authorize sharing my EuPersonalID with verifier.example.")
            }
            val signedJwt = buildSignedRequestJwt(
                listOf(Json.encodeToString(txAcceptedJson).encodeToByteString().toBase64Url())
            )

            var capturedPostParams: String? = null
            val mockEngine = WalletHttpClientEngineFactory(
                resolveCurrentOrigin = { "https://verifier.example" },
                allowExternalRelay = { false },
                directFetcher = { req ->
                    when {
                        req.method == "GET" && req.url == "https://verifier.example/oid4vp/req" ->
                            WalletRelayFetchResponse(
                                status = 200,
                                contentType = "application/oauth-authz-req+jwt",
                                bodyBase64 = signedJwt.encodeToByteString().toBase64(),
                            )
                        req.method == "POST" && req.url == "https://verifier.example/oid4vp/response" -> {
                            capturedPostParams = req.bodyBase64?.fromBase64()?.decodeToString()
                            WalletRelayFetchResponse(
                                status = 200,
                                contentType = "application/json",
                                bodyBase64 = """{"redirect_uri":"https://verifier.example/done"}"""
                                    .encodeToByteString()
                                    .toBase64(),
                            )
                        }
                        else -> WalletRelayFetchResponse(status = 404)
                    }
                },
            )

            // 1. Positive case with accepted TextAcceptanceTransaction
            val acceptedSource = runtime.createPresentmentSource { _, _, data, preselected, _ ->
                val defaults = data.defaultSelections(preselected)
                val match = data.useCases[0].solutions[defaults[0][0]].matches[0]
                data.toPresentmentSelection(
                    selections = defaults,
                    transactionUserInput = mapOf(
                        match to mapOf(
                            TextAcceptanceTransaction.identifier to TextAcceptanceTransaction.UserInput(accepted = true),
                        )
                    ),
                )
            }
            val redirectUri = uriSchemePresentment(
                source = acceptedSource,
                uri = "openid4vp://?client_id=x509_san_dns:verifier.example&request_uri=https://verifier.example/oid4vp/req",
                appId = null,
                origin = null,
                httpClientEngineFactory = mockEngine,
            )
            assertEquals("https://verifier.example/done", redirectUri)
            val parsedParams = capturedPostParams!!.parseUrlEncodedParameters()
            val vpTokenObj = Json.parseToJsonElement(parsedParams["vp_token"]!!).jsonObject
            val compactSdJwtKb = vpTokenObj["pid_sdjwt"]!!.jsonArray[0].jsonPrimitive.content
            val sdJwtKb = SdJwtKb.fromCompactSerialization(compactSdJwtKb)
            val dsCert = sdJwtKb.sdJwt.x5c!!.certificates.first()
            val expectedTransactions = AuthorizationRequest.fromJwt(signedJwt)
                .parseTransactionData(runtime.documentTypeRepository)["pid_sdjwt"].orEmpty()
            val verifiedClaims = sdJwtKb.verify(
                issuerKey = dsCert.publicKey,
                checkNonce = { it == "wallet-test-nonce-123" },
                checkAudience = { it == "x509_san_dns:verifier.example" },
                checkCreationTime = { true },
                transactionData = expectedTransactions,
            )
            assertEquals(EUPersonalID.EUPID_VCT, verifiedClaims["vct"]!!.jsonPrimitive.content)

            // 2. Negative case: TextAcceptanceTransaction without accepted UserInput must fail closed
            val unacceptedSource = runtime.createPresentmentSource { _, _, data, preselected, _ ->
                data.toPresentmentSelection(data.defaultSelections(preselected))
            }
            assertFailsWith<IllegalStateException> {
                uriSchemePresentment(
                    source = unacceptedSource,
                    uri = "openid4vp://?client_id=x509_san_dns:verifier.example&request_uri=https://verifier.example/oid4vp/req",
                    appId = null,
                    origin = null,
                    httpClientEngineFactory = mockEngine,
                    sendErrorResponse = false,
                )
            }

            // 3. Negative case: unregistered unknown transaction type must fail closed before consent
            var unknownPromptCalled = false
            val unknownCheckSource = runtime.createPresentmentSource { _, _, data, preselected, _ ->
                unknownPromptCalled = true
                data.toPresentmentSelection(data.defaultSelections(preselected))
            }
            val unknownTxJson = buildJsonObject {
                put("type", "urn:example:unknown_tx_type")
                putJsonArray("credential_ids") { add("pid_sdjwt") }
                put("foo", "bar")
            }
            val unknownTxJwt = buildSignedRequestJwt(
                listOf(Json.encodeToString(unknownTxJson).encodeToByteString().toBase64Url())
            )
            val unknownEngine = WalletHttpClientEngineFactory(
                resolveCurrentOrigin = { "https://verifier.example" },
                allowExternalRelay = { false },
                directFetcher = { req ->
                    if (req.method == "GET") {
                        WalletRelayFetchResponse(
                            status = 200,
                            contentType = "application/oauth-authz-req+jwt",
                            bodyBase64 = unknownTxJwt.encodeToByteString().toBase64(),
                        )
                    } else {
                        WalletRelayFetchResponse(status = 200)
                    }
                },
            )
            assertFailsWith<IllegalStateException> {
                uriSchemePresentment(
                    source = unknownCheckSource,
                    uri = "openid4vp://?client_id=x509_san_dns:verifier.example&request_uri=https://verifier.example/oid4vp/req",
                    appId = null,
                    origin = null,
                    httpClientEngineFactory = unknownEngine,
                    sendErrorResponse = false,
                )
            }
            assertFalse(unknownPromptCalled)

            // 4. Negative case: known transaction type with no renderer in repository throws TransactionDataRendererNotAvailableException
            val unrenderedSource = SimplePresentmentSource(
                documentStore = runtime.documentStore,
                documentTypeRepository = runtime.documentTypeRepository,
                zkSystemRepository = runtime.zkSystemRepository,
                transactionDataRendererRepository = TransactionDataRendererRepository(),
                showConsentPromptFn = { _, _, data, preselected, _ ->
                    data.toPresentmentSelection(data.defaultSelections(preselected))
                },
                domainsMdocSignature = listOf(WebWalletCredentialIssuer.DOMAIN_MDOC),
                domainsKeyBoundSdJwt = listOf(WebWalletCredentialIssuer.DOMAIN_SDJWT),
            )
            assertFailsWith<TransactionDataRendererNotAvailableException> {
                uriSchemePresentment(
                    source = unrenderedSource,
                    uri = "openid4vp://?client_id=x509_san_dns:verifier.example&request_uri=https://verifier.example/oid4vp/req",
                    appId = null,
                    origin = null,
                    httpClientEngineFactory = mockEngine,
                    sendErrorResponse = false,
                )
            }
            val walletRenderers = createWalletTransactionDataRendererRepository()
            assertNotNull(walletRenderers.getRenderer(TextAcceptanceTransaction.identifier))
            assertEquals(null, walletRenderers.getRenderer("urn:example:unknown_tx_type"))
        } finally {
            readerRootPriv.close()
            rpPriv.close()
            runtime.close()
        }
    }

    @Test
    fun walletHttpClientEngineSameOriginFailClosedAndRelayBehavior() = runTest {
        val traces = mutableListOf<WalletHttpTraceEntry>()
        var relayEnabled = false
        var directCalls = 0
        var relayCalls = 0

        val client = HttpClient(
            WalletHttpClientEngineFactory(
                resolveCurrentOrigin = { "https://tools.multipaz.org" },
                allowExternalRelay = { relayEnabled },
                onTrace = { traces += it },
                directFetcher = {
                    directCalls++
                    WalletRelayFetchResponse(200, "text/plain", "ok".encodeToByteString().toBase64())
                },
                relayFetcher = {
                    relayCalls++
                    WalletRelayFetchResponse(200, "application/json", """{"ok":true}""".encodeToByteString().toBase64())
                },
            )
        )

        // 1. Same-origin succeeds directly even while relayEnabled == false
        val sameOriginResp = client.get("https://tools.multipaz.org/api/openid4vp/s/abc/request")
        assertEquals(200, sameOriginResp.status.value)
        assertEquals(1, directCalls)
        assertEquals(0, relayCalls)
        assertFalse(traces.last().relayed)

        // 2. Cross-origin HTTPS throws WalletExternalRelayDisabledException when relayEnabled == false
        assertFailsWith<WalletExternalRelayDisabledException> {
            client.get("https://external-verifier.example/request")
        }
        assertEquals(0, relayCalls)

        // 3. Cross-origin plain HTTP is always rejected even when relayEnabled == true
        relayEnabled = true
        assertFailsWith<IllegalArgumentException> {
            client.get("http://external-verifier.example/request")
        }
        assertEquals(0, relayCalls)

        // 4. Cross-origin HTTPS routes through relay when enabled + flags unencrypted direct_post
        val postResp = client.post("https://external-verifier.example/response") {
            contentType(ContentType.Application.FormUrlEncoded)
            header(HttpHeaders.Accept, "application/json")
            setBody(listOf("vp_token" to "eyJ...", "state" to "s1").formUrlEncode().encodeToByteArray())
        }
        assertEquals(200, postResp.status.value)
        assertEquals(1, relayCalls)
        assertTrue(traces.last().relayed)
        assertTrue(traces.last().unencryptedDirectPost)

        // 5. Encrypted JWE response parameter does NOT flag unencryptedDirectPost
        client.post("https://external-verifier.example/response") {
            contentType(ContentType.Application.FormUrlEncoded)
            setBody(listOf("response" to "header.key.iv.cipher.tag").formUrlEncode().encodeToByteArray())
        }
        assertFalse(traces.last().unencryptedDirectPost)
    }

    @Test
    fun webWalletBridgeNormalizationValidationAndHandoff() = runTest {
        WebWalletBridge.setWebWalletEnabled(false)
        assertFalse(WebWalletBridge.isWebWalletEnabled())

        assertEquals("mdoc://?client_id=test", WebWalletBridge.normalizeIncomingWalletUri("  web+mdoc://?client_id=test "))
        assertEquals("openid4vp://?request_uri=https://a.example", WebWalletBridge.normalizeIncomingWalletUri("web+openid4vp://?request_uri=https://a.example"))
        assertEquals("openidvp://?request_uri=https://a.example", WebWalletBridge.normalizeIncomingWalletUri("web+openidvp://?request_uri=https://a.example"))
        assertEquals("mdocreader:AQID", WebWalletBridge.normalizeIncomingWalletUri("web+mdocreader:AQID"))

        assertEquals(WalletUriKind.MDOC_ANNEX_A, WebWalletBridge.classifyWalletUri("mdoc://?a=1"))
        assertEquals(WalletUriKind.OPENID4VP, WebWalletBridge.classifyWalletUri("openid4vp://?a=1"))
        assertEquals(WalletUriKind.OPENID4VP, WebWalletBridge.classifyWalletUri("haip-vp://?a=1"))
        assertEquals(WalletUriKind.MDOC_READER_QR, WebWalletBridge.classifyWalletUri("mdocreader:AQID"))

        // Reject dangerous / malformed URIs
        assertFailsWith<IllegalArgumentException> { WebWalletBridge.normalizeIncomingWalletUri("") }
        assertFailsWith<IllegalArgumentException> { WebWalletBridge.normalizeIncomingWalletUri("javascript:alert(1)") }
        assertFailsWith<IllegalArgumentException> { WebWalletBridge.normalizeIncomingWalletUri("data:text/html,hi") }
        assertFailsWith<IllegalArgumentException> { WebWalletBridge.normalizeIncomingWalletUri("https://tools.multipaz.org/") }
        assertFailsWith<IllegalArgumentException> { WebWalletBridge.normalizeIncomingWalletUri("mdoc:DeviceEngagementOnly") }
        assertFailsWith<IllegalArgumentException> { WebWalletBridge.normalizeIncomingWalletUri("mdocreader://bad") }
        assertFailsWith<IllegalArgumentException> { WebWalletBridge.normalizeIncomingWalletUri("openid4vp://bad\nline") }
        assertFailsWith<IllegalArgumentException> {
            WebWalletBridge.normalizeIncomingWalletUri("openid4vp://?x=" + "a".repeat(WebWalletBridge.MAX_WALLET_URI_LENGTH))
        }

        // extractHandlerUriFromSearch
        val extracted = WebWalletBridge.extractHandlerUriFromSearch("?handlerUri=web%2Bopenid4vp%3A%2F%2F%3Fx%3D1")
        assertEquals("openid4vp://?x=1", extracted)

        // Handoff storage roundtrip + TTL expiry
        assertTrue(WebWalletBridge.handoffUriToWebWallet("openid4vp://?request_uri=https://tools.multipaz.org/req", nowMs = 1_000L))
        assertEquals("openid4vp://?request_uri=https://tools.multipaz.org/req", WebWalletBridge.consumePendingHandoffUri(nowMs = 2_000L))
        assertEquals(null, WebWalletBridge.consumePendingHandoffUri(nowMs = 2_000L))

        assertTrue(WebWalletBridge.handoffUriToWebWallet("mdoc://?x=1", nowMs = 1_000L))
        assertEquals(
            null,
            WebWalletBridge.consumePendingHandoffUri(
                nowMs = 1_000L + WebWalletBridge.HANDOFF_TTL.inWholeMilliseconds + 1L,
            ),
        )
    }

    @Test
    fun disabledWebWalletRendersOptInGateAndArchitecturePageListsAllEndpoints() = runTest {
        WebWalletBridge.setWebWalletEnabled(false)
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<web.dom.Element>())
        try {
            root.render(WebWalletComponent.create())
            awaitBrowserTick(100)
            val walletText = container.textContent.orEmpty()
            assertTrue("Enable Web Wallet" in walletText)
            assertTrue("Disabled by Default" in walletText)
            assertFalse("Reset Starter Docs" in walletText)
            assertFalse("Stored Test Credentials" in walletText)
            val idbDyn = window.asDynamic().indexedDB
            if (idbDyn != null && idbDyn.databases != null) {
                val dbs = idbDyn.databases().unsafeCast<Promise<Array<dynamic>>>().await()
                val dbNames = dbs.mapNotNull { it.name as? String }
                assertFalse(WALLET_DB_NAME in dbNames, "Disabled Web Wallet must not create IndexedDB '$WALLET_DB_NAME'")
            }

            root.render(AboutArchitectureComponent.create { onNavigateTab = {} })
            awaitBrowserTick(100)
            val aboutText = container.textContent.orEmpty()
            assertTrue("/api/verifier/revocation-fetch" in aboutText)
            assertTrue("/issuer/identifier-list/{listId}" in aboutText)
            assertTrue("/issuer/identifier-list/aggregation/{root}" in aboutText)
            assertTrue("issuer_identifier_lists" in aboutText)
            assertTrue("/api/wallet/http-relay" in aboutText)
            assertTrue("/healthz" in aboutText)
            assertTrue("MultipazWebWallet" in aboutText)
            assertTrue("Open Web Wallet" in aboutText)
        } finally {
            root.unmount()
            container.remove()
            WebWalletBridge.setWebWalletEnabled(false)
        }
    }

    @Test
    fun consentModalDisplaysTrustedIdentityAndFooterHint() = runTest {
        val now = Clock.System.now()
        val untrustedKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val trustedKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<web.dom.Element>())
        try {
            val untrustedCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.anonymous(untrustedKey, Algorithm.ESP256),
                subject = X500Name.fromName("CN=Untrusted First Verifier,O=Untrusted Org,C=US"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - 1.days,
                validUntil = now + 30.days,
            )
            val trustedCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.anonymous(trustedKey, Algorithm.ESP256),
                subject = X500Name.fromName("CN=Trusted Second Verifier,O=Trusted Org,C=US"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - 1.days,
                validUntil = now + 30.days,
            )
            val untrustedIdentity = OpenID4VPRequesterIdentity(
                certChain = X509CertChain(listOf(untrustedCert)),
                clientId = "x509_san_dns:untrusted.example",
            )
            val trustedIdentity = OpenID4VPRequesterIdentity(
                certChain = X509CertChain(listOf(trustedCert)),
                clientId = "x509_san_dns:trusted.example",
            )
            val requester = Requester(requesterIdentities = listOf(untrustedIdentity, trustedIdentity))
            val trusted = TrustedRequesterIdentity(
                identity = trustedIdentity,
                trustMetadata = TrustMetadata(displayName = "Verified Partner", testOnly = true),
            )
            val pending = PendingWalletConsentRequest(
                requester = requester,
                trustedRequesterIdentity = trusted,
                presentmentData = PresentmentData(useCases = emptyList()),
                preselectedDocuments = emptyList(),
                onDocumentsInFocus = {},
                deferred = CompletableDeferred(),
            )
            root.render(
                WalletConsentModal.create {
                    pendingRequest = pending
                    onCloseComplete = {}
                },
            )
            awaitBrowserTick(100)
            val renderedText = container.textContent.orEmpty()
            assertTrue("Trusted Verifier: Verified Partner" in renderedText)
            assertTrue("TEST ONLY ROOT" in renderedText)
            assertTrue("x509_san_dns:trusted.example" in renderedText)
            assertTrue("Trusted Second Verifier" in renderedText)
            assertTrue("Signed locally in your browser via SoftwareSecureArea." in renderedText)
            assertFalse("x509_san_dns:untrusted.example" in renderedText)
            assertFalse("Untrusted First Verifier" in renderedText)

            val buttons = container.querySelectorAll("button")
            val inspectButton = (0 until buttons.length).firstNotNullOfOrNull { idx ->
                (buttons.item(idx) as? HTMLButtonElement)?.takeIf {
                    it.textContent?.trim() == "Inspect Reader Cert PEM"
                }
            }
            assertNotNull(inspectButton)
            inspectButton.click()
            awaitBrowserTick(80)
            val expandedText = container.textContent.orEmpty()
            assertTrue(trustedCert.toPem().trimEnd() in expandedText)
            assertFalse(untrustedCert.toPem().trimEnd() in expandedText)
        } finally {
            root.unmount()
            container.remove()
            untrustedKey.close()
            trustedKey.close()
        }
    }

    @Test
    fun validateRedirectHttpsUriEnforcesStrictHttpsAndHost() {
        assertEquals(
            "https://verifier.example/done?ok=1",
            validateRedirectHttpsUri("https://verifier.example/done?ok=1"),
        )
        assertEquals(
            "https://[::1]:8443/cb",
            validateRedirectHttpsUri("https://[::1]:8443/cb"),
        )
        val invalidUris = listOf(
            "",
            "https://",
            "https:///path",
            "https://:443/path",
            "https://user@/path",
            "https://trusted.example@evil.example/cb",
            "https://\\evil.example/cb",
            "https://[]:8443/cb",
            "https://verifier.example/done\n",
            " https://verifier.example/done",
            "http://verifier.example/done",
            "javascript:alert(1)",
        )
        invalidUris.forEach { bad ->
            assertFailsWith<IllegalArgumentException>("Expected rejection for $bad") {
                validateRedirectHttpsUri(bad)
            }
        }
    }

    @Test
    fun generateLocalP384IacaHandlesDnMetacharactersAndRejectsControlChars() = runTest {
        val runtime = WebWalletRuntime.create(
            storage = EphemeralStorage(),
            seedStarterDocuments = false,
            loadBuiltInReaderRoots = false,
        )
        try {
            val summary = runtime.generateLocalP384Iaca("Test, CN=Injected")
            val cert = X509Cert.fromPem(summary.certPem)
            assertEquals("Test, CN=Injected", cert.subject.commonName)
            assertEquals(3, cert.subject.components.size)
            assertFailsWith<IllegalArgumentException> {
                runtime.generateLocalP384Iaca("Bad\nName")
            }
        } finally {
            runtime.close()
        }
    }

    @Test
    fun bleDeviceEngagementSessionUsesVersion11AndRoundTrips() = runTest {
        val eDeviceKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val serviceUuid = Uuid.random()
        try {
            val session = createBleDeviceEngagementSession(
                eDeviceKey = eDeviceKey,
                serviceUuid = serviceUuid,
            )
            assertEquals("1.1", session.deviceEngagement.version)
            assertTrue(session.qrUri.startsWith(DeviceEngagement.QR_URI_PREFIX))

            val payload = session.qrUri.removePrefix(DeviceEngagement.QR_URI_PREFIX).fromBase64Url()
            val decoded = DeviceEngagement.fromDataItem(
                dataItem = Cbor.decode(payload),
                engagementType = MdocEngagementType.DEVICE_QR,
            )
            assertEquals("1.1", decoded.version)
            assertEquals(listOf(MdocConnectionMethod.Ble.GattCentral(uuid = serviceUuid)), decoded.connectionMethods)
            assertEquals(Simple.TRUE, decoded.capabilities[Capability.READER_AUTH_ALL_SUPPORT])
            assertEquals(Simple.TRUE, decoded.capabilities[Capability.EXTENDED_REQUEST_SUPPORT])
        } finally {
            eDeviceKey.close()
        }
    }

    @Test
    fun walletProximityBlePanelRendersDeviceQrWithoutVersionError() = runTest {
        val runtime = WebWalletRuntime.create(
            storage = EphemeralStorage(),
            seedStarterDocuments = false,
            loadBuiltInReaderRoots = false,
        )
        val presentmentSource = SimplePresentmentSource(
            documentStore = runtime.documentStore,
            documentTypeRepository = runtime.documentTypeRepository,
            zkSystemRepository = runtime.zkSystemRepository,
            transactionDataRendererRepository = TransactionDataRendererRepository(),
            showConsentPromptFn = { _, _, data, preselected, _ ->
                data.toPresentmentSelection(data.defaultSelections(preselected))
            },
            domainsMdocSignature = listOf(WebWalletCredentialIssuer.DOMAIN_MDOC),
            domainsKeyBoundSdJwt = listOf(WebWalletCredentialIssuer.DOMAIN_SDJWT),
        )
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<web.dom.Element>())
        try {
            root.render(
                WalletProximityBlePanel.create {
                    this.runtime = runtime
                    this.presentmentSource = presentmentSource
                    this.pendingReaderQrUri = null
                    this.onConsumePendingReaderQrUri = {}
                    this.onLogEvent = {}
                }
            )
            var renderedText = ""
            var qrUri = ""
            for (attempt in 0 until 30) {
                awaitBrowserTick(50)
                renderedText = container.textContent.orEmpty()
                qrUri = container.querySelector("pre")?.textContent.orEmpty()
                if (qrUri.startsWith(DeviceEngagement.QR_URI_PREFIX) ||
                    "DeviceEngagement version must be 1.1" in renderedText ||
                    "Failed creating DeviceEngagement QR" in renderedText
                ) {
                    break
                }
            }
            assertFalse(
                "DeviceEngagement version must be 1.1" in renderedText,
                "Unexpected DeviceEngagement version error: $renderedText",
            )
            assertFalse(
                "Failed creating DeviceEngagement QR" in renderedText,
                "Unexpected QR creation error: $renderedText",
            )
            assertTrue(
                qrUri.startsWith(DeviceEngagement.QR_URI_PREFIX) &&
                    qrUri.length > DeviceEngagement.QR_URI_PREFIX.length,
                "Expected rendered DeviceEngagement QR URI in <pre>, got: $renderedText",
            )
            val renderedDe = DeviceEngagement.fromDataItem(
                dataItem = Cbor.decode(qrUri.removePrefix(DeviceEngagement.QR_URI_PREFIX).fromBase64Url()),
                engagementType = MdocEngagementType.DEVICE_QR,
            )
            assertEquals("1.1", renderedDe.version)
            val qrImg = container.querySelector("img")
            assertNotNull(qrImg, "Expected rendered QR <img> element")
            assertTrue(
                qrImg.getAttribute("src").orEmpty().startsWith("data:image/svg+xml;base64,"),
                "Expected SVG data URI on rendered QR image",
            )
        } finally {
            root.unmount()
            container.remove()
            runtime.close()
        }
    }

    @Test
    fun pqtLocalIacaPersistenceCredentialIssuanceAndNegativeValidation() = runTest {
        if (Algorithm.ML_DSA_65_ES256 !in Crypto.supportedHybridSigningAlgorithms) {
            return@runTest
        }
        val now = Clock.System.now()
        val storage = EphemeralStorage()
        val runtime = WebWalletRuntime.create(
            storage = storage,
            seedStarterDocuments = false,
            loadBuiltInReaderRoots = false,
        )
        val generatedSummary = try {
            val summary = runtime.generateLocalIaca(
                displayName = "PQ/T Test IACA",
                algorithm = Algorithm.ML_DSA_65_ES256,
                now = now,
            )
            assertEquals(WalletIacaMode.LOCAL_GENERATED, summary.mode)
            assertEquals("PQ/T Test IACA", summary.displayName)
            val parsedCert = X509Cert.fromPem(summary.certPem)
            val pub = parsedCert.publicKey as? HybridPublicKey
            assertNotNull(pub)
            assertEquals(Algorithm.ML_DSA_65_ES256, pub.algorithm)

            // Reject non-signing / KEM algorithms fail-closed for local IACA generation.
            assertFailsWith<IllegalArgumentException> {
                runtime.generateLocalIaca(
                    displayName = "Invalid KEM IACA",
                    algorithm = Algorithm.MLKEM768_P256,
                    now = now,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                runtime.generateLocalIaca(
                    displayName = "Invalid ML-KEM IACA",
                    algorithm = Algorithm.ML_KEM_768,
                    now = now,
                )
            }
            summary
        } finally {
            runtime.close()
        }

        // Reload from persistent storage and verify PQ/T local IACA survives reload.
        val reloaded = WebWalletRuntime.create(
            storage = storage,
            seedStarterDocuments = false,
            loadBuiltInReaderRoots = false,
        )
        try {
            val active = reloaded.getActiveIacaSummary()
            assertEquals(WalletIacaMode.LOCAL_GENERATED, active.mode)
            assertEquals("PQ/T Test IACA", active.displayName)
            assertEquals(generatedSummary.sha256FingerprintHex, active.sha256FingerprintHex)

            val iacaCert = X509Cert.fromPem(active.certPem)
            val iacaTrust = ConfigurableTrustManager(
                identifier = "pqtLocalIacaTrust",
                entries = listOf(
                    TrustEntryX509Cert(
                        identifier = "pqt-local-iaca",
                        metadata = TrustMetadata(displayName = "PQ/T Test IACA", testOnly = true),
                        certificate = iacaCert,
                    )
                ),
            )

            // Issue key-bound ISO mdoc with PQ/T IACA + PQ/T device key algorithm.
            val mdocDoc = reloaded.issueDocument(
                documentType = DrivingLicense.getDocumentType(),
                issueMdoc = true,
                issueSdJwt = false,
                deviceKeyAlgorithm = Algorithm.ML_DSA_65_ES256,
                now = now,
            )
            val mdocCred = mdocDoc.getCredentials().single() as KeyBoundMdocCredential
            val devicePub = mdocCred.getAttestation().publicKey as? HybridPublicKey
            assertNotNull(devicePub)
            assertEquals(Algorithm.ML_DSA_65_ES256, devicePub.algorithm)
            assertTrue(
                iacaTrust.verify(mdocCred.issuerCertChain.certificates, atTime = now).isTrusted,
                "Expected PQ/T DS cert to chain to PQ/T local IACA",
            )
            val issuerProvided = Cbor.decode(mdocCred.issuerProvidedData).asMap
            val issuerAuthCose = issuerProvided[Tstr("issuerAuth")]?.asCoseSign1
            assertNotNull(issuerAuthCose)
            assertEquals(
                Algorithm.ML_DSA_65_ES256.coseAlgorithmIdentifier,
                issuerAuthCose.protectedHeaders[Cose.COSE_LABEL_ALG.toCoseLabel]?.asNumber?.toInt(),
            )
            val dsCert = mdocCred.issuerCertChain.certificates.first()
            Cose.coseSign1Check(dsCert.publicKey, null, issuerAuthCose, Algorithm.ML_DSA_65_ES256)

            // Issue key-bound SD-JWT VC with PQ/T IACA + PQ/T device key algorithm.
            val sdJwtDeviceAlg = if (Algorithm.ML_DSA_44_ED25519 in reloaded.supportedDeviceKeyAlgorithms) {
                Algorithm.ML_DSA_44_ED25519
            } else {
                Algorithm.ML_DSA_65_ES256
            }
            val sdJwtDoc = reloaded.issueDocument(
                documentType = EUPersonalID.getDocumentType(),
                issueMdoc = false,
                issueSdJwt = true,
                deviceKeyAlgorithm = sdJwtDeviceAlg,
                now = now,
            )
            val sdJwtCred = sdJwtDoc.getCredentials().single() as KeyBoundSdJwtVcCredential
            val sdJwtDevicePub = sdJwtCred.getAttestation().publicKey as? HybridPublicKey
            assertNotNull(sdJwtDevicePub)
            assertEquals(sdJwtDeviceAlg, sdJwtDevicePub.algorithm)
            val sdJwt = SdJwt.fromCompactSerialization(sdJwtCred.issuerProvidedData.decodeToString())
            assertTrue(
                iacaTrust.verify(sdJwt.x5c!!.certificates, atTime = now).isTrusted,
                "Expected PQ/T SD-JWT DS cert to chain to PQ/T local IACA",
            )
            val sdJwtDsCert = sdJwt.x5c!!.certificates.first()
            val payload = sdJwt.verify(sdJwtDsCert.publicKey)
            assertEquals(EUPersonalID.EUPID_VCT, payload["vct"]!!.jsonPrimitive.content)

            // Custom PQ/T JWK IACA import path
            val customPqtPriv = createSigningPrivateKey(Algorithm.ML_DSA_65_ES256)
            try {
                val customPqtCert = MdocUtil.generateIacaCertificate(
                    iacaKey = AsymmetricKey.anonymous(customPqtPriv, Algorithm.ML_DSA_65_ES256),
                    subject = X500Name.fromName("C=US,CN=Custom PQ/T JWK IACA"),
                    serial = ASN1Integer.fromRandom(128),
                    validFrom = now - 1.days,
                    validUntil = now + 365.days,
                )
                val customPqtJwk = Json.encodeToString(JsonObject.serializer(), customPqtPriv.toJwk())
                val importedSummary = reloaded.importCustomIacaPem(
                    certChainInput = customPqtCert.toPem(),
                    privateKeyPem = customPqtJwk,
                    displayName = "Imported PQ/T JWK IACA",
                )
                assertEquals(WalletIacaMode.CUSTOM_IMPORTED, importedSummary.mode)
                assertEquals("Imported PQ/T JWK IACA", importedSummary.displayName)
            } finally {
                customPqtPriv.close()
            }

            // Reject non-signing / KEM algorithms fail-closed during credential issuance.
            assertFailsWith<IllegalArgumentException> {
                reloaded.issueDocument(
                    documentType = DrivingLicense.getDocumentType(),
                    issueMdoc = true,
                    issueSdJwt = false,
                    deviceKeyAlgorithm = Algorithm.MLKEM768_P256,
                    now = now,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                reloaded.issueDocument(
                    documentType = EUPersonalID.getDocumentType(),
                    issueMdoc = false,
                    issueSdJwt = true,
                    deviceKeyAlgorithm = Algorithm.ML_KEM_768,
                    now = now,
                )
            }
        } finally {
            reloaded.wipeWallet()
            reloaded.close()
        }
    }
}
