package org.multipaz.openid.vp

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.sdjwt.SdJwt
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.DEFAULT_MAX_JSON_DEPTH
import org.multipaz.util.toBase64Url
import org.multipaz.utopia.knowntypes.UtopiaMovieTicket
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.VerifierIdentity
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class VpTokenTest {
    companion object {
        private const val DNS_NAME = "verifier.example"
        private const val ORIGIN = "https://$DNS_NAME"
        private const val IFRAME_ORIGIN = "https://iframe.example"
        private const val RESPONSE_URI = "https://$DNS_NAME/response"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
    }

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private suspend fun setupHarness(): DocumentStoreTestHarness {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.documentTypeRepository.addDocumentType(UtopiaMovieTicket.getDocumentType())
        harness.documentTypeRepository.addTransactionType(PaymentTransaction)
        harness.provisionMdoc(
            displayName = "Test mDL",
            docType = DrivingLicense.MDL_DOCTYPE,
            data = mapOf(
                DrivingLicense.MDL_NAMESPACE to listOf(
                    "given_name" to Tstr("Erika"),
                    "family_name" to Tstr("Mustermann"),
                    "age_over_21" to Simple.TRUE,
                )
            ),
        )
        harness.provisionKeylessMdoc(
            displayName = "Keyless Movie Ticket",
            docType = UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE,
            data = mapOf(
                UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE to listOf(
                    "ticket_id" to Tstr("987654321"),
                )
            ),
        )
        return harness
    }

    private suspend fun createVerifierIdentity(harness: DocumentStoreTestHarness): VerifierIdentity {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCerts = harness.readerRootKey.certChain.certificates
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = key.publicKey,
            subject = X500Name.fromName("CN=VpToken Test Verifier"),
            dnsName = DNS_NAME,
            serial = ASN1Integer.fromRandom(128),
            validFrom = rootCerts.first().validityNotBefore,
            validUntil = rootCerts.first().validityNotAfter,
        )
        return VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(
                privateKey = key,
                certChain = X509CertChain(listOf(readerCert) + rootCerts),
            ),
            clientId = CLIENT_ID,
        )
    }

    @Test
    fun builderAndStrictSection81Parsing() = runTest {
        val harness = setupHarness()
        val docs = harness.documentStore.listDocumentIds().map { harness.documentStore.lookupDocument(it)!! }
        val mdocCred = docs.flatMap { it.getCertifiedCredentials() }
            .filterIsInstance<KeyBoundMdocCredential>()
            .first()

        val dummyReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API,
            nonce = "n-build",
            dcqlQuery = DcqlQuery.fromJson(
                buildJsonObject {
                    putJsonArray("credentials") {
                        add(
                            buildJsonObject {
                                put("id", "mdl")
                                put("format", "mso_mdoc")
                                putJsonObject("meta") { put("doctype_value", DrivingLicense.MDL_DOCTYPE) }
                                putJsonArray("claims") {
                                    add(
                                        buildJsonObject {
                                            putJsonArray("path") {
                                                add(DrivingLicense.MDL_NAMESPACE)
                                                add("given_name")
                                            }
                                        }
                                    )
                                }
                            }
                        )
                    }
                }
            ),
        )
        val transcript = dummyReq.computeSessionTranscript(origin = ORIGIN, responseEncryptionKey = null)
        val devResp = buildDeviceResponse(
            sessionTranscript = transcript,
            status = DeviceResponse.STATUS_OK,
        ) {
            addDocument(
                credential = mdocCred,
                requestedClaims = listOf(
                    MdocRequestedClaim(
                        docType = DrivingLicense.MDL_DOCTYPE,
                        namespaceName = DrivingLicense.MDL_NAMESPACE,
                        dataElementName = "given_name",
                        intentToRetain = false,
                    )
                ),
            )
        }
        val sdKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val keylessSdJwt = SdJwt.create(
            issuerKey = harness.dsKey,
            kbKey = null,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", UtopiaMovieTicket.MOVIE_TICKET_VCT)
            },
        )
        val kbSdJwt = SdJwt.create(
            issuerKey = harness.dsKey,
            kbKey = sdKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
            },
        ).present(
            signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
            nonce = "n-build",
            audience = "origin:$ORIGIN",
            creationTime = Clock.System.now(),
        )

        val token = buildVpToken {
            addDeviceResponse("mdl", devResp)
            addSdJwt("ticket", keylessSdJwt)
            addSdJwtKb("pid", kbSdJwt)
        }
        assertEquals(setOf("mdl", "ticket", "pid"), token.credentialQueryIds)
        assertEquals(token, VpToken.fromJson(token.toJson()))
        assertEquals(token, VpToken.fromJsonString(token.toJsonString()))
        val decodedResponses = token.getDeviceResponses("mdl")
        assertEquals(1, decodedResponses.size)
        // Documents remain gated until DeviceResponse.verify() is called
        assertFailsWith<IllegalStateException> {
            decodedResponses.single().documents
        }

        // Section 8.1 strict parsing rejections
        val badJsons = listOf(
            buildJsonObject { put("mdl", "bare-string") },
            buildJsonObject { putJsonArray("mdl") {} },
            buildJsonObject { putJsonArray("mdl") { add(123) } },
            buildJsonObject { putJsonArray("mdl") { add("") } },
            buildJsonObject { putJsonArray("") { add("abc") } },
        )
        for (bad in badJsons) {
            assertFailsWith<IllegalArgumentException> {
                VpToken.fromJson(bad)
            }
        }
        assertFailsWith<IllegalArgumentException> {
            VpToken.fromJsonString("""["array-not-object"]""")
        }
        val deep = "{".repeat(DEFAULT_MAX_JSON_DEPTH + 10) + "}".repeat(DEFAULT_MAX_JSON_DEPTH + 10)
        assertFailsWith<IllegalArgumentException> {
            VpToken.fromJsonString(deep)
        }
    }

    @Test
    fun verifyMdocPositiveAndNegativeControls() = runTest {
        val harness = setupHarness()
        val now = Clock.System.now()
        val verifierId = createVerifierIdentity(harness)
        val docs = harness.documentStore.listDocumentIds().map { harness.documentStore.lookupDocument(it)!! }
        val keyBoundCred = docs.flatMap { it.getCertifiedCredentials() }
            .filterIsInstance<KeyBoundMdocCredential>()
            .first()
        val keylessTicketCred = docs.flatMap { it.getCertifiedCredentials() }
            .filterIsInstance<KeylessMdocCredential>()
            .first()
        val validAki = ByteString(harness.dsKey.certChain.certificates.first().authorityKeyIdentifier!!)

        fun makeMdlDcql(
            multiple: Boolean = false,
            akiFilter: ByteString? = null,
            keyBindingRequired: Boolean = true,
        ): DcqlQuery = DcqlQuery.fromJson(
            buildJsonObject {
                putJsonArray("credentials") {
                    add(
                        buildJsonObject {
                            put("id", "mdl")
                            put("format", "mso_mdoc")
                            if (multiple) put("multiple", true)
                            if (!keyBindingRequired) put("require_cryptographic_holder_binding", false)
                            putJsonObject("meta") { put("doctype_value", DrivingLicense.MDL_DOCTYPE) }
                            if (akiFilter != null) {
                                putJsonArray("trusted_authorities") {
                                    add(
                                        buildJsonObject {
                                            put("type", "aki")
                                            putJsonArray("values") {
                                                add(akiFilter.toByteArray().toBase64Url())
                                            }
                                        }
                                    )
                                }
                            }
                            putJsonArray("claims") {
                                add(
                                    buildJsonObject {
                                        putJsonArray("path") {
                                            add(DrivingLicense.MDL_NAMESPACE)
                                            add("given_name")
                                        }
                                        put("intent_to_retain", false)
                                    }
                                )
                            }
                        }
                    )
                }
            }
        )

        val request = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "nonce-mdoc-verify",
            dcqlQuery = makeMdlDcql(akiFilter = validAki),
        ) {
            responseUri = RESPONSE_URI
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat.fromAlgorithms(
                        issuerAuthAlgorithms = listOf(Algorithm.ESP256),
                        deviceAuthAlgorithms = listOf(Algorithm.ESP256),
                    )
                )
            )
            addVerifierIdentity(verifierId)
        }
        val transcript = request.computeSessionTranscript()
        val claimList = listOf(
            MdocRequestedClaim(
                docType = DrivingLicense.MDL_DOCTYPE,
                namespaceName = DrivingLicense.MDL_NAMESPACE,
                dataElementName = "given_name",
                intentToRetain = false,
            )
        )
        val validDevResp = buildDeviceResponse(
            sessionTranscript = transcript,
            status = DeviceResponse.STATUS_OK,
        ) {
            addDocument(credential = keyBoundCred, requestedClaims = claimList)
        }
        val validToken = buildVpToken { addDeviceResponse("mdl", validDevResp) }

        val verified = validToken.verify(
            authorizationRequest = request,
            sessionTranscript = transcript,
            atTime = now,
            documentTypeRepository = harness.documentTypeRepository,
        )
        val mdocPres = assertIs<MdocVerifiedPresentation>(verified.single())
        assertEquals(DrivingLicense.MDL_DOCTYPE, mdocPres.docType)
        assertTrue(mdocPres.keyBound)

        // Negative: missing sessionTranscript
        assertFailsWith<IllegalStateException> {
            validToken.verify(authorizationRequest = request, sessionTranscript = null, atTime = now)
        }
        // Negative: transcript with wrong nonce
        val wrongNonceReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "wrong-nonce",
            dcqlQuery = makeMdlDcql(),
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentity(verifierId)
        }
        val wrongNonceTranscript = wrongNonceReq.computeSessionTranscript()
        assertFailsWith<IllegalStateException> {
            validToken.verify(
                authorizationRequest = wrongNonceReq,
                sessionTranscript = wrongNonceTranscript,
                atTime = now,
            )
        }
        // Negative: empty VpToken and unknown query ID
        assertFailsWith<IllegalStateException> {
            VpToken.fromPresentations(emptyMap()).verify(request, transcript, now)
        }
        assertFailsWith<IllegalStateException> {
            buildVpToken { addDeviceResponse("unknown", validDevResp) }.verify(request, transcript, now)
        }
        // Negative: multiple presentations when multiple=false
        val multiToken = buildVpToken {
            addDeviceResponse("mdl", validDevResp)
            addDeviceResponse("mdl", validDevResp)
        }
        assertFailsWith<IllegalStateException> {
            multiToken.verify(request, transcript, now)
        }
        // Negative: disallowed issuerauth_alg_values
        val es384OnlyReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "nonce-mdoc-verify",
            dcqlQuery = makeMdlDcql(),
        ) {
            responseUri = RESPONSE_URI
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat.fromAlgorithms(
                        issuerAuthAlgorithms = listOf(Algorithm.ESP384),
                        deviceAuthAlgorithms = listOf(Algorithm.ESP384),
                    )
                )
            )
            addVerifierIdentity(verifierId)
        }
        assertFailsWith<IllegalStateException> {
            validToken.verify(es384OnlyReq, transcript, now)
        }
        // Negative: trusted_authorities AKI mismatch
        val wrongAkiReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "nonce-mdoc-verify",
            dcqlQuery = makeMdlDcql(akiFilter = ByteString(byteArrayOf(1, 2, 3, 4))),
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentity(verifierId)
        }
        assertFailsWith<IllegalStateException> {
            validToken.verify(wrongAkiReq, transcript, now)
        }
        // Keyless Movie Ticket: rejected when key binding required, accepted when optional
        val keylessDevResp = buildDeviceResponse(
            sessionTranscript = transcript,
            status = DeviceResponse.STATUS_OK,
        ) {
            addKeylessDocument(
                docType = UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE,
                issuerAuth = keylessTicketCred.issuerAuth,
                issuerNamespaces = keylessTicketCred.issuerNamespaces,
            )
        }
        val keylessToken = buildVpToken { addDeviceResponse("ticket", keylessDevResp) }
        fun makeTicketDcql(keyBindingRequired: Boolean): DcqlQuery = DcqlQuery.fromJson(
            buildJsonObject {
                putJsonArray("credentials") {
                    add(
                        buildJsonObject {
                            put("id", "ticket")
                            put("format", "mso_mdoc")
                            if (!keyBindingRequired) put("require_cryptographic_holder_binding", false)
                            putJsonObject("meta") { put("doctype_value", UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE) }
                            putJsonArray("claims") {
                                add(
                                    buildJsonObject {
                                        putJsonArray("path") {
                                            add(UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE)
                                            add("ticket_id")
                                        }
                                        put("intent_to_retain", false)
                                    }
                                )
                            }
                        }
                    )
                }
            }
        )
        val keylessRequiredReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "nonce-mdoc-verify",
            dcqlQuery = makeTicketDcql(keyBindingRequired = true),
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentity(verifierId)
        }
        assertFailsWith<IllegalStateException> {
            keylessToken.verify(keylessRequiredReq, transcript, now)
        }
        val keylessAllowedReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "nonce-mdoc-verify",
            dcqlQuery = makeTicketDcql(keyBindingRequired = false),
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentity(verifierId)
        }
        val verifiedKeyless = keylessToken.verify(keylessAllowedReq, transcript, now)
        val keylessPres = assertIs<MdocVerifiedPresentation>(verifiedKeyless.single())
        assertEquals(UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE, keylessPres.docType)
        assertFalse(keylessPres.keyBound)
    }

    @Test
    fun verifySdJwtAudienceOriginAndTransactionDataControls() = runTest {
        val harness = setupHarness()
        val now = Clock.System.now()
        val verifierId = createVerifierIdentity(harness)
        val kbKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val txJson = PaymentTransaction.serializeOpenId4VpRequest(
            payload = PaymentTransaction.sampleData.payload,
            credentialIds = listOf("pid"),
            hashAlgorithms = listOf(Algorithm.SHA256),
        )
        val txHash = ByteString(
            Crypto.digest(
                algorithm = Algorithm.SHA256,
                message = txJson.encodeToByteArray().toBase64Url().encodeToByteArray(),
            )
        )

        val pidDcql = DcqlQuery.fromJson(
            buildJsonObject {
                putJsonArray("credentials") {
                    add(
                        buildJsonObject {
                            put("id", "pid")
                            put("format", "dc+sd-jwt")
                            putJsonObject("meta") {
                                putJsonArray("vct_values") { add(EUPersonalID.EUPID_VCT) }
                            }
                            putJsonArray("claims") {
                                add(
                                    buildJsonObject {
                                        putJsonArray("path") { add("given_name") }
                                    }
                                )
                            }
                        }
                    )
                }
            }
        )

        // 1. Signed multi-origin DC_API + transaction_data succeeds
        val multiOriginReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API,
            nonce = "nonce-sdjwt-1",
            dcqlQuery = pidDcql,
        ) {
            origin = ORIGIN
            expectedOrigins = listOf(ORIGIN, IFRAME_ORIGIN)
            addTransactionData(txJson)
            addVerifierIdentity(verifierId)
        }
        val sdJwt = SdJwt.create(
            issuerKey = harness.dsKey,
            kbKey = kbKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", (now - 1.days).epochSeconds)
                put("exp", (now + 10.days).epochSeconds)
            },
            creationTime = now - 1.days,
            expiresIn = 11.days,
        )
        val iframeKb = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey, Algorithm.ESP256),
            nonce = "nonce-sdjwt-1",
            audience = "origin:$IFRAME_ORIGIN",
            creationTime = now,
        ) {
            putJsonArray("transaction_data_hashes") { add(txHash.toByteArray().toBase64Url()) }
        }
        val iframeToken = buildVpToken { addSdJwtKb("pid", iframeKb) }

        val verifiedIframe = iframeToken.verify(
            authorizationRequest = multiOriginReq,
            atTime = now,
            documentTypeRepository = harness.documentTypeRepository,
        )
        val pidPres = assertIs<JsonVerifiedPresentation>(verifiedIframe.single())
        assertEquals(EUPersonalID.EUPID_VCT, pidPres.vct)
        assertEquals(1, pidPres.transactionData.size)

        // Negative: missing documentTypeRepository when request contains transaction_data
        assertFailsWith<IllegalArgumentException> {
            iframeToken.verify(authorizationRequest = multiOriginReq, atTime = now, documentTypeRepository = null)
        }

        // Negative: wrong origin audience rejected
        val evilKb = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey, Algorithm.ESP256),
            nonce = "nonce-sdjwt-1",
            audience = "origin:https://evil.example",
            creationTime = now,
        ) {
            putJsonArray("transaction_data_hashes") { add(txHash.toByteArray().toBase64Url()) }
        }
        assertFailsWith<IllegalStateException> {
            buildVpToken { addSdJwtKb("pid", evilKb) }.verify(
                authorizationRequest = multiOriginReq,
                atTime = now,
                documentTypeRepository = harness.documentTypeRepository,
            )
        }

        // 2. Unsigned dc_api without expected_origins: fails closed unless expectedAudience is supplied,
        //    never falling back to client_id even if injected into raw JSON.
        val unsignedDcWithClientId = AuthorizationRequest.fromJson(
            buildJsonObject {
                put("response_type", "vp_token")
                put("response_mode", "dc_api")
                put("nonce", "nonce-unsigned-sd")
                put("client_id", "https://spoofed-client-id.example")
                put("dcql_query", pidDcql.toJson())
            }
        )
        val spoofedClientIdKb = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey, Algorithm.ESP256),
            nonce = "nonce-unsigned-sd",
            audience = "https://spoofed-client-id.example",
            creationTime = now,
        )
        assertFailsWith<IllegalStateException> {
            buildVpToken { addSdJwtKb("pid", spoofedClientIdKb) }.verify(
                authorizationRequest = unsignedDcWithClientId,
                atTime = now,
                documentTypeRepository = harness.documentTypeRepository,
            )
        }
        val legitimateOriginKb = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey, Algorithm.ESP256),
            nonce = "nonce-unsigned-sd",
            audience = "origin:$ORIGIN",
            creationTime = now,
        )
        val verifiedUnsigned = buildVpToken { addSdJwtKb("pid", legitimateOriginKb) }.verify(
            authorizationRequest = unsignedDcWithClientId,
            atTime = now,
            documentTypeRepository = harness.documentTypeRepository,
            expectedAudience = "origin:$ORIGIN",
        )
        assertEquals(1, verifiedUnsigned.size)

        // 3. Keyless SD-JWT rejected when keyBindingRequired=true, AND rejected when cnf present even if false
        val keylessSdJwt = SdJwt.create(
            issuerKey = harness.dsKey,
            kbKey = null,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
            },
        )
        val directPostPidReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "nonce-sd-dp",
            dcqlQuery = pidDcql,
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentity(verifierId)
        }
        assertFailsWith<IllegalStateException> {
            buildVpToken { addSdJwt("pid", keylessSdJwt) }.verify(
                authorizationRequest = directPostPidReq,
                atTime = now,
                documentTypeRepository = harness.documentTypeRepository,
            )
        }
        val keylessAllowedDcql = DcqlQuery.fromJson(
            buildJsonObject {
                putJsonArray("credentials") {
                    add(
                        buildJsonObject {
                            put("id", "pid")
                            put("format", "dc+sd-jwt")
                            put("require_cryptographic_holder_binding", false)
                            putJsonObject("meta") {
                                putJsonArray("vct_values") { add(EUPersonalID.EUPID_VCT) }
                            }
                            putJsonArray("claims") {
                                add(
                                    buildJsonObject {
                                        putJsonArray("path") { add("given_name") }
                                    }
                                )
                            }
                        }
                    )
                }
            }
        )
        val keylessAllowedReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "nonce-sd-dp",
            dcqlQuery = keylessAllowedDcql,
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentity(verifierId)
        }
        // Key-bound credential stripped of ~kb-jwt (cnf still present) must fail closed even when binding optional
        assertFailsWith<IllegalStateException> {
            buildVpToken { addSdJwt("pid", sdJwt) }.verify(
                authorizationRequest = keylessAllowedReq,
                atTime = now,
                documentTypeRepository = harness.documentTypeRepository,
            )
        }
    }
}
