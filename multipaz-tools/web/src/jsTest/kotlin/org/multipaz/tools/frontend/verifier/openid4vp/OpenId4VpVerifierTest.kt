@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier.openid4vp

import kotlinx.browser.document
import kotlinx.browser.window
import kotlinx.coroutines.await
import kotlinx.coroutines.test.runTest
import org.w3c.fetch.Headers
import org.w3c.fetch.Request
import org.w3c.fetch.RequestInit
import org.w3c.fetch.Response
import org.w3c.fetch.ResponseInit
import react.FC
import react.Props
import react.create
import react.dom.client.createRoot
import react.useState
import web.dom.Element
import kotlin.js.Promise
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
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
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.claim.JsonClaim
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.AuthorizationResponse
import org.multipaz.openid.vp.buildAuthorizationRequest
import org.multipaz.openid.vp.buildVpToken
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.revocation.IdentifierList
import org.multipaz.revocation.RevocationStatus
import org.multipaz.revocation.StatusList
import org.multipaz.sdjwt.SdJwt
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.frontend.X509ParserComponent
import org.multipaz.tools.frontend.decodeInputToBytes
import org.multipaz.tools.frontend.verifier.RevocationProxyFetchResponse
import org.multipaz.tools.frontend.verifier.TrustedAuthorityOption
import org.multipaz.tools.frontend.verifier.VerifierRuntime
import org.multipaz.tools.frontend.verifier.buildX509InspectorPath
import org.multipaz.tools.frontend.verifier.createVerifierDocTypeRepository
import org.multipaz.tools.frontend.verifier.decodeSafeRasterImageDataUri
import org.multipaz.tools.frontend.verifier.generateSelfSignedReaderKey
import org.multipaz.tools.frontend.verifier.openExternalVerifierTool
import org.multipaz.tools.frontend.verifier.validateOpenId4VpScheme
import org.multipaz.trustmanagement.CompositeTrustManager
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustManagerInterface
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.trustmanagement.TrustPoint
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.VerifierIdentity
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class OpenId4VpVerifierTest {

    private val origin = "https://verifier.example.org"
    private val signedAt: Instant = Instant.fromEpochSeconds(Clock.System.now().epochSeconds) - 1.minutes
    private val validFrom: Instant = signedAt
    private val validUntil: Instant = signedAt + 30.days
    private val certValidFrom: Instant = signedAt - 2.days
    private val certValidUntil: Instant = signedAt + 60.days

    private data class VerifierFixture(
        val docTypeRepo: DocumentTypeRepository,
        val trustManager: CompositeTrustManager,
        val emptyTrustManager: CompositeTrustManager,
        val dsKey: AsymmetricKey.X509CertifiedExplicit,
        val mdlCred: KeyBoundMdocCredential,
    )

    private suspend fun createFixture(): VerifierFixture {
        val storage = EphemeralStorage()
        val secureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepo = SecureAreaRepository.Builder().add(secureArea).build()
        val documentStore = buildDocumentStore(storage, secureAreaRepo) {}
        val docTypeRepo = DocumentTypeRepository().apply {
            addDocumentType(DrivingLicense.getDocumentType())
            addDocumentType(EUPersonalID.getDocumentType())
            addTransactionType(PingTransaction)
        }
        val issuerTrust = TrustManager(storage = EphemeralStorage())
        val trustManager = CompositeTrustManager(listOf(issuerTrust), "test_trusted")
        val emptyTrustManager = CompositeTrustManager(emptyList(), "empty")

        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(iacaPriv),
            subject = X500Name.fromName("C=US,CN=Test OpenID4VP IACA"),
            serial = ASN1Integer(1),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        issuerTrust.addX509Cert(
            certificate = iacaCert,
            metadata = TrustMetadata(displayName = "Test IACA"),
        )
        val iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv)

        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = iacaKey,
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("C=US,CN=Test OpenID4VP DS"),
            serial = ASN1Integer(2),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert)), dsPriv)

        val doc = documentStore.createDocument()
        val issuerNamespaces = buildIssuerNamespaces(randomProvider = Random(42)) {
            addNamespace(DrivingLicense.MDL_NAMESPACE) {
                addDataElement("given_name", Tstr("Erika"))
                addDataElement("family_name", Tstr("Mustermann"))
                addDataElement("age_over_18", Simple.TRUE)
                addDataElement("issuing_country", Tstr("US"))
            }
        }
        val mdlCred = KeyBoundMdocCredential.create(
            document = doc,
            asReplacementForIdentifier = null,
            domain = "openid4vp_test",
            secureArea = secureArea,
            docType = DrivingLicense.MDL_DOCTYPE,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
        )
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = DrivingLicense.MDL_DOCTYPE,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            expectedUpdate = validUntil,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = mdlCred.getAttestation().publicKey,
        )
        val taggedEncodedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        // COSE_Sign1 with {1: -7} protected header is also compatible with Longfellow ZKP circuits.
        val encodedIssuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedEncodedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toCoseX5Chain()
                ),
            ).toDataItem()
        )
        val issuerProvidedAuth = Cbor.encode(
            buildCborMap {
                put("nameSpaces", issuerNamespaces.toDataItem())
                put("issuerAuth", RawCbor(encodedIssuerAuth))
            }
        )
        mdlCred.certify(issuerProvidedAuth)

        return VerifierFixture(
            docTypeRepo = docTypeRepo,
            trustManager = trustManager,
            emptyTrustManager = emptyTrustManager,
            dsKey = dsKey,
            mdlCred = mdlCred,
        )
    }

    private fun flipByte(raw: ByteArray): ByteArray = raw.copyOf().apply {
        this[size / 2] = (this[size / 2].toInt() xor 0xFF).toByte()
    }

    @Test
    fun testGenerateSelfSignedReaderKeyWithDnsSanAndClientIdPrefixes() = runTest {
        val withSan = generateSelfSignedReaderKey(
            id = "san-1",
            label = "SAN Reader",
            algorithm = Algorithm.ESP256,
            subjectCn = "verifier.example.org",
            dnsName = "verifier.example.org",
        )
        assertEquals(
            listOf("verifier.example.org"),
            withSan.certChain.certificates.first().subjectAlternativeNameDnsNames,
        )

        val sanExact = resolveOpenId4VpClientId(
            certChain = withSan.certChain,
            prefix = OpenId4VpClientIdPrefix.X509_SAN_DNS,
            expectedHost = "verifier.example.org",
        )
        assertEquals("x509_san_dns:verifier.example.org", sanExact.clientId)
        assertNull(sanExact.warning)
        assertNull(sanExact.error)

        val sanMismatch = resolveOpenId4VpClientId(
            certChain = withSan.certChain,
            prefix = OpenId4VpClientIdPrefix.X509_SAN_DNS,
            expectedHost = "localhost",
        )
        assertEquals("x509_san_dns:verifier.example.org", sanMismatch.clientId)
        assertNotNull(sanMismatch.warning)

        val withoutSan = generateSelfSignedReaderKey(
            id = "nosan-1",
            label = "No-SAN Reader",
            algorithm = Algorithm.ESP256,
            dnsName = null,
        )
        val noSanErr = resolveOpenId4VpClientId(
            certChain = withoutSan.certChain,
            prefix = OpenId4VpClientIdPrefix.X509_SAN_DNS,
        )
        assertNull(noSanErr.clientId)
        assertNotNull(noSanErr.error)

        val hashResolved = resolveOpenId4VpClientId(
            certChain = withoutSan.certChain,
            prefix = OpenId4VpClientIdPrefix.X509_HASH,
        )
        assertTrue(hashResolved.clientId!!.startsWith("x509_hash:"))
        assertNull(hashResolved.error)
        withSan.privateKey.close()
        withoutSan.privateKey.close()
    }

    @Test
    fun testUnsignedDcApiEncryptedAndUnencryptedMdocAndKeyBoundSdJwt() = runTest {
        val fix = createFixture()
        val now = Clock.System.now()
        val mdlQuery = OpenId4VpCredentialQueryDraft(
            id = "mdl",
            format = OpenId4VpCredentialFormat.MSO_MDOC,
            docType = DrivingLicense.MDL_DOCTYPE,
            claims = listOf(OpenId4VpClaimDraft("given_name", listOf(DrivingLicense.MDL_NAMESPACE, "given_name"))),
        )
        val pidQuery = OpenId4VpCredentialQueryDraft(
            id = "pid",
            format = OpenId4VpCredentialFormat.DC_SD_JWT,
            vctValues = listOf(EUPersonalID.EUPID_VCT),
            keyBindingRequired = true,
            claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
        )

        val sdKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuedSdJwt = SdJwt.create(
            issuerKey = fix.dsKey,
            kbKey = sdKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
            },
            creationTime = now - 1.minutes,
            expiresIn = 10.days,
        )

        suspend fun runDcApiRound(encryptResponse: Boolean, curve: EcCurve = EcCurve.P256) {
            val draft = OpenId4VpRequestDraft(
                credentials = listOf(mdlQuery, pidQuery),
                transportMode = OpenId4VpTransportMode.W3C_DC_API,
                authMode = OpenId4VpRequestAuthMode.UNSIGNED,
                encryptResponse = encryptResponse,
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyDraft(
                        id = "enc_key_1",
                        curve = curve,
                        kid = "enc-kid-1",
                    )
                ),
                clientMetadata = OpenId4VpClientMetadataDraft(
                    encryptedResponseEncValues = listOf("A128GCM"),
                ),
                requireApv = true,
            )
            val encPriv = if (encryptResponse) Crypto.createEcPrivateKey(curve) else null
            val dcql = draftToDcqlQuery(draft)
            val nonce = "nonce-unsigned-${curve.name}-$encryptResponse"
            val req = buildOpenId4VpAuthorizationRequest(
                draft = draft,
                dcqlQuery = dcql,
                nonce = nonce,
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionPublicKey = encPriv?.publicKey,
                responseEncryptionKeyId = encPriv?.let { "enc-kid-1" },
                signerIdentities = emptyList(),
                creationTime = now,
            )

            val transcript = req.computeSessionTranscript(origin = origin)
            val devResp = buildDeviceResponse(sessionTranscript = transcript, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val kbSdJwt = issuedSdJwt.present(
                signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
                nonce = nonce,
                audience = "origin:$origin",
                creationTime = now,
            )
            val vpToken = buildVpToken {
                addDeviceResponse("mdl", devResp)
                addSdJwtKb("pid", kbSdJwt)
            }
            val authResp = AuthorizationResponse.Success(vpToken = vpToken, state = null)
            val dcApiData = if (encryptResponse) {
                authResp.toEncryptedDcApiData(authorizationRequest = req)
            } else {
                authResp.toDcApiData()
            }

            val res = verifyOpenId4VpDcApiResponse(
                protocol = req.dcApiProtocol,
                responseData = dcApiData,
                authorizationRequest = req,
                origin = origin,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.VERIFIED, res.status, res.errorMessage)
            assertEquals(2, res.verifiedPresentations.size)
            assertEquals(encryptResponse, res.wasEncrypted)
            assertTrue(res.verifiedPresentations.all { it.trustResult?.isTrusted == true })

            // Untrusted TrustManager yields WARNING (not VERIFIED)
            val warnRes = verifyOpenId4VpDcApiResponse(
                protocol = req.dcApiProtocol,
                responseData = dcApiData,
                authorizationRequest = req,
                origin = origin,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.emptyTrustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.WARNING, warnRes.status)
            assertTrue(warnRes.verifiedPresentations.all { it.trustResult?.isTrusted == false })

            // Negative: wrong origin on unsigned DC API key-bound SD-JWT must FAIL
            val evilOriginRes = verifyOpenId4VpDcApiResponse(
                protocol = req.dcApiProtocol,
                responseData = dcApiData,
                authorizationRequest = req,
                origin = "https://attacker.example",
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, evilOriginRes.status)

            if (encryptResponse) {
                // Negative: wrong decryption key -> FAILED
                val wrongKey = Crypto.createEcPrivateKey(curve)
                val wrongKeyRes = verifyOpenId4VpDcApiResponse(
                    protocol = req.dcApiProtocol,
                    responseData = dcApiData,
                    authorizationRequest = req,
                    origin = origin,
                    responseEncryptionKey = wrongKey,
                    requireApv = true,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.FAILED, wrongKeyRes.status)
                wrongKey.close()

                // Negative: tampered JWE -> FAILED
                val jweStr = dcApiData["response"]!!.let { (it as JsonPrimitive).content }
                val parts = jweStr.split('.').toMutableList()
                parts[3] = ByteString(flipByte(parts[3].encodeToByteArray())).toBase64Url()
                val tamperedRes = verifyOpenId4VpDcApiResponse(
                    protocol = req.dcApiProtocol,
                    responseData = buildJsonObject { put("response", parts.joinToString(".")) },
                    authorizationRequest = req,
                    origin = origin,
                    responseEncryptionKey = encPriv,
                    requireApv = true,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.FAILED, tamperedRes.status)

                // Negative: missing apv in JWE header when requireApv = true -> FAILED
                val jweNoApv = JsonWebEncryption.encrypt(
                    claimsSet = authResp.toDcApiData(),
                    recipientPublicKey = encPriv!!.publicKey,
                    encAlg = Algorithm.A128GCM,
                    apu = null,
                    apv = null,
                    kid = "enc-kid-1",
                )
                val noApvRes = verifyOpenId4VpDcApiResponse(
                    protocol = req.dcApiProtocol,
                    responseData = buildJsonObject { put("response", jweNoApv) },
                    authorizationRequest = req,
                    origin = origin,
                    responseEncryptionKey = encPriv,
                    requireApv = true,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.FAILED, noApvRes.status)
            }
            encPriv?.close()
        }

        runDcApiRound(encryptResponse = true, curve = EcCurve.P256)
        runDcApiRound(encryptResponse = false)
        if (EcCurve.X25519 in Crypto.supportedCurves) {
            runDcApiRound(encryptResponse = true, curve = EcCurve.X25519)
        }
    }

    @Test
    fun testSignedMultisignedDcApiAndDirectPostWithStateTxDataAndErrors() = runTest {
        val fix = createFixture()
        val now = Clock.System.now()
        val reader1 = generateSelfSignedReaderKey(
            id = "r1",
            label = "R1",
            algorithm = Algorithm.ESP256,
            dnsName = "verifier.example.org",
        )
        val reader2 = generateSelfSignedReaderKey(
            id = "r2",
            label = "R2",
            algorithm = Algorithm.ESP384,
            dnsName = "verifier2.example.org",
        )
        val idSan = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(reader1.certChain, reader1.privateKey),
            clientId = "x509_san_dns:verifier.example.org",
        )
        val idHash = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(reader2.certChain, reader2.privateKey),
            clientId = computeX509HashClientId(reader2.certChain.certificates.first()),
        )

        val sdKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuedSdJwt = SdJwt.create(
            issuerKey = fix.dsKey,
            kbKey = sdKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
            },
            creationTime = now - 1.minutes,
            expiresIn = 10.days,
        )

        // 1. Signed and Multisigned DC API requests
        for (authMode in listOf(OpenId4VpRequestAuthMode.SIGNED, OpenId4VpRequestAuthMode.MULTISIGNED)) {
            val encPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            val draft = OpenId4VpRequestDraft(
                credentials = listOf(
                    OpenId4VpCredentialQueryDraft(
                        id = "pid",
                        format = OpenId4VpCredentialFormat.DC_SD_JWT,
                        vctValues = listOf(EUPersonalID.EUPID_VCT),
                        claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
                    )
                ),
                transportMode = OpenId4VpTransportMode.W3C_DC_API,
                authMode = authMode,
                encryptResponse = true,
            )
            val req = buildOpenId4VpAuthorizationRequest(
                draft = draft,
                dcqlQuery = draftToDcqlQuery(draft),
                nonce = "nonce-${authMode.name}",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionPublicKey = encPriv.publicKey,
                responseEncryptionKeyId = "enc-signed",
                signerIdentities = listOf(idSan, idHash),
                creationTime = now,
            )
            val kb = issuedSdJwt.present(
                signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
                nonce = req.nonce,
                audience = "origin:$origin",
                creationTime = now,
            )
            val encData = AuthorizationResponse.Success(
                vpToken = buildVpToken { addSdJwtKb("pid", kb) },
                state = null,
            ).toEncryptedDcApiData(req)

            val verified = verifyOpenId4VpDcApiResponse(
                protocol = req.dcApiProtocol,
                responseData = encData,
                authorizationRequest = req,
                origin = origin,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.VERIFIED, verified.status, verified.errorMessage)

            // Negative regression (F1): signed/multisigned DC API SD-JWT VC with unexpected or
            // blank caller origin must fail origin validation even when no mdoc query is present.
            val wrongOriginRes = verifyOpenId4VpDcApiResponse(
                protocol = req.dcApiProtocol,
                responseData = encData,
                authorizationRequest = req,
                origin = "https://evil.example.org",
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, wrongOriginRes.status)

            val blankOriginRes = verifyOpenId4VpDcApiResponse(
                protocol = req.dcApiProtocol,
                responseData = encData,
                authorizationRequest = req,
                origin = "   ",
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, blankOriginRes.status)

            // Negative regression (F1): multi-origin expected_origins must bind KB-JWT aud strictly
            // to the verified caller origin rather than accepting a token minted for another origin.
            val callerOrigin = origin
            val otherOrigin = "https://other.example.org"
            val multiOriginReq = buildAuthorizationRequest(
                responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
                nonce = "nonce-multi-${authMode.name}",
                dcqlQuery = draftToDcqlQuery(draft),
            ) {
                creationTime = now
                responseEncryptionKey = encPriv.publicKey
                responseEncryptionKeyId = "enc-multi"
                addVerifierIdentities(
                    if (authMode == OpenId4VpRequestAuthMode.SIGNED) listOf(idSan) else listOf(idSan, idHash)
                )
                expectedOrigins = listOf(callerOrigin, otherOrigin)
            }
            val kbOtherOrigin = issuedSdJwt.present(
                signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
                nonce = multiOriginReq.nonce,
                audience = "origin:$otherOrigin",
                creationTime = now,
            )
            val multiOriginData = AuthorizationResponse.Success(
                vpToken = buildVpToken { addSdJwtKb("pid", kbOtherOrigin) },
                state = null,
            ).toEncryptedDcApiData(multiOriginReq)
            val mismatchedAudRes = verifyOpenId4VpDcApiResponse(
                protocol = multiOriginReq.dcApiProtocol,
                responseData = multiOriginData,
                authorizationRequest = multiOriginReq,
                origin = origin,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, mismatchedAudRes.status)
            val matchingOtherOriginRes = verifyOpenId4VpDcApiResponse(
                protocol = multiOriginReq.dcApiProtocol,
                responseData = multiOriginData,
                authorizationRequest = multiOriginReq,
                origin = otherOrigin,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.VERIFIED, matchingOtherOriginRes.status, matchingOtherOriginRes.errorMessage)
            encPriv.close()
        }

        // 2. URI Scheme direct_post.jwt & direct_post with PingTransaction, state check, & Section 8.5 error
        val txDraft = buildPingTransactionDataDraft("Authorize transfer", "aabb", listOf("pid"))
        for (encrypted in listOf(true, false)) {
            val encPriv = if (encrypted) Crypto.createEcPrivateKey(EcCurve.P256) else null
            val draft = OpenId4VpRequestDraft(
                credentials = listOf(
                    OpenId4VpCredentialQueryDraft(
                        id = "pid",
                        format = OpenId4VpCredentialFormat.DC_SD_JWT,
                        vctValues = listOf(EUPersonalID.EUPID_VCT),
                        claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
                    )
                ),
                transactionData = listOf(txDraft),
                transportMode = OpenId4VpTransportMode.URI_SCHEME,
                authMode = OpenId4VpRequestAuthMode.SIGNED,
                encryptResponse = encrypted,
                includeState = true,
            )
            val req = buildOpenId4VpAuthorizationRequest(
                draft = draft,
                dcqlQuery = draftToDcqlQuery(draft),
                nonce = "nonce-dp-$encrypted",
                state = "state-dp-$encrypted",
                origin = origin,
                responseUri = "https://verifier.example.org/api/openid4vp/s/sess1/response",
                responseEncryptionPublicKey = encPriv?.publicKey,
                responseEncryptionKeyId = encPriv?.let { "enc-dp" },
                signerIdentities = listOf(idHash),
                creationTime = now,
            )
            val txDigest = Crypto.digest(Algorithm.SHA256, req.transactionData.single().encodeToByteString()).toBase64Url()
            val kbWithTx = issuedSdJwt.present(
                signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
                nonce = req.nonce,
                audience = idHash.clientId!!,
                creationTime = now,
            ) {
                putJsonArray("transaction_data_hashes") { add(txDigest) }
            }
            val okResp = AuthorizationResponse.Success(
                vpToken = buildVpToken { addSdJwtKb("pid", kbWithTx) },
                state = "state-dp-$encrypted",
            )
            val params = if (encrypted) {
                okResp.toEncryptedDirectPostParams(req)
            } else {
                okResp.toDirectPostParams()
            }
            val verifiedDp = verifyOpenId4VpDirectPostResponse(
                params = params,
                authorizationRequest = req,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.VERIFIED, verifiedDp.status, verifiedDp.errorMessage)
            assertEquals(true, verifiedDp.stateVerified)
            assertTrue(verifiedDp.verifiedPresentations.single().transactionResults.single().verified)

            // Negative: Missing transaction_data_hashes in KB-JWT -> FAILED
            val kbMissingTx = issuedSdJwt.present(
                signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
                nonce = req.nonce,
                audience = idHash.clientId!!,
                creationTime = now,
            )
            val missingTxResp = AuthorizationResponse.Success(
                vpToken = buildVpToken { addSdJwtKb("pid", kbMissingTx) },
                state = "state-dp-$encrypted",
            )
            val missingTxParams = if (encrypted) missingTxResp.toEncryptedDirectPostParams(req) else missingTxResp.toDirectPostParams()
            val missingTxResult = verifyOpenId4VpDirectPostResponse(
                params = missingTxParams,
                authorizationRequest = req,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, missingTxResult.status)

            // Negative: state mismatch -> FAILED
            val badStateResp = AuthorizationResponse.Success(
                vpToken = buildVpToken { addSdJwtKb("pid", kbWithTx) },
                state = "wrong-state",
            )
            val badStateParams = if (encrypted) badStateResp.toEncryptedDirectPostParams(req) else badStateResp.toDirectPostParams()
            val badStateRes = verifyOpenId4VpDirectPostResponse(
                params = badStateParams,
                authorizationRequest = req,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, badStateRes.status)

            // Section 8.5 Wallet Error
            val errRes = verifyOpenId4VpDirectPostResponse(
                params = mapOf(
                    "error" to "access_denied",
                    "error_description" to "User declined",
                    "state" to "state-dp-$encrypted",
                ),
                authorizationRequest = req,
                responseEncryptionKey = encPriv,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.WALLET_ERROR, errRes.status)
            assertEquals("access_denied", errRes.walletError)
            assertFalse(errRes.wasEncrypted)
            assertNull(errRes.apvVerified)
            encPriv?.close()
        }

        // 3. Unencrypted Section 8.5 Wallet Error under encrypted dc_api.jwt must report wasEncrypted=false, apvVerified=null
        val encDcApiErrPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val encDcApiErrDraft = OpenId4VpRequestDraft(
            credentials = listOf(
                OpenId4VpCredentialQueryDraft(
                    id = "pid",
                    format = OpenId4VpCredentialFormat.DC_SD_JWT,
                    vctValues = listOf(EUPersonalID.EUPID_VCT),
                    claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
                )
            ),
            transportMode = OpenId4VpTransportMode.W3C_DC_API,
            authMode = OpenId4VpRequestAuthMode.UNSIGNED,
            encryptResponse = true,
        )
        val encDcApiErrReq = buildOpenId4VpAuthorizationRequest(
            draft = encDcApiErrDraft,
            dcqlQuery = draftToDcqlQuery(encDcApiErrDraft),
            nonce = "nonce-dcapi-err",
            state = null,
            origin = origin,
            responseUri = null,
            responseEncryptionPublicKey = encDcApiErrPriv.publicKey,
            responseEncryptionKeyId = "enc-dcapi-err",
            signerIdentities = emptyList(),
            creationTime = now,
        )
        val dcApiErrRes = verifyOpenId4VpDcApiResponse(
            protocol = encDcApiErrReq.dcApiProtocol,
            responseData = buildJsonObject {
                put("error", "access_denied")
                put("error_description", "User declined DC API")
            },
            authorizationRequest = encDcApiErrReq,
            origin = origin,
            responseEncryptionKey = encDcApiErrPriv,
            requireApv = true,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            atTime = now,
        )
        assertEquals(OpenId4VpVerificationStatus.WALLET_ERROR, dcApiErrRes.status)
        assertEquals("access_denied", dcApiErrRes.walletError)
        assertFalse(dcApiErrRes.wasEncrypted)
        assertNull(dcApiErrRes.apvVerified)
        encDcApiErrPriv.close()

        reader1.privateKey.close()
        reader2.privateKey.close()
    }

    @Test
    fun testMsoMdocZkLongfellowWasmVerification() = runTest(timeout = 120.seconds) {
        val fix = createFixture()
        LongfellowZkSystem.initialize()
        val longfellowSystem = LongfellowZkSystem().apply { addDefaultCircuits() }
        val zkRepo = ZkSystemRepository().add(longfellowSystem)
        val oneAttrSpec = assertNotNull(
            longfellowSystem.systemSpecs.firstOrNull {
                it.getParam<Long>("num_attributes") == 1L && it.getParam<Long>("version") == 7L
            } ?: longfellowSystem.systemSpecs.firstOrNull {
                it.getParam<Long>("num_attributes") == 1L
            }
        )

        val zkQuery = OpenId4VpCredentialQueryDraft(
            id = "mdl_zk",
            format = OpenId4VpCredentialFormat.MSO_MDOC_ZK,
            docType = DrivingLicense.MDL_DOCTYPE,
            zkSystemSpecIds = listOf(oneAttrSpec.id),
            claims = listOf(OpenId4VpClaimDraft("age_over_18", listOf(DrivingLicense.MDL_NAMESPACE, "age_over_18"))),
        )
        val draft = OpenId4VpRequestDraft(
            credentials = listOf(zkQuery),
            transportMode = OpenId4VpTransportMode.W3C_DC_API,
            authMode = OpenId4VpRequestAuthMode.UNSIGNED,
            encryptResponse = true,
        )
        val encPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val req = buildOpenId4VpAuthorizationRequest(
            draft = draft,
            dcqlQuery = draftToDcqlQuery(draft, longfellowSystem.systemSpecs),
            nonce = "nonce-zk-wasm",
            state = null,
            origin = origin,
            responseUri = null,
            responseEncryptionPublicKey = encPriv.publicKey,
            responseEncryptionKeyId = "enc-zk",
            signerIdentities = emptyList(),
            creationTime = signedAt,
        )

        val st = req.computeSessionTranscript(origin = origin)
        val presentedMdoc = MdocDocument.fromPresentment(
            sessionTranscript = st,
            eReaderKey = null,
            credential = fix.mdlCred,
            requestedClaims = listOf(
                MdocRequestedClaim(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaceName = DrivingLicense.MDL_NAMESPACE,
                    dataElementName = "age_over_18",
                    intentToRetain = false,
                )
            ),
            docRequestIds = listOf(0),
        )
        val zkDoc = longfellowSystem.generateProof(
            zkSystemSpec = oneAttrSpec,
            document = presentedMdoc,
            sessionTranscript = st,
            timestamp = signedAt,
        ).copy(docRequestIds = listOf(0))

        val zkDevResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addZkDocument(zkDoc)
        }
        val dcApiData = AuthorizationResponse.Success(
            vpToken = buildVpToken { addDeviceResponse("mdl_zk", zkDevResp) },
            state = null,
        ).toEncryptedDcApiData(req)

        val res = verifyOpenId4VpDcApiResponse(
            protocol = req.dcApiProtocol,
            responseData = dcApiData,
            authorizationRequest = req,
            origin = origin,
            responseEncryptionKey = encPriv,
            requireApv = true,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            zkSystemRepository = zkRepo,
            atTime = signedAt,
        )
        assertEquals(OpenId4VpVerificationStatus.VERIFIED, res.status, res.errorMessage)
        assertTrue(res.verifiedPresentations.single().zkpUsed)
        assertEquals(oneAttrSpec.id, res.verifiedPresentations.single().zkSystemSpecId)

        // Negative: tampered proof bytes -> FAILED
        val tamperedZkDoc = ZkDocument(
            documentData = zkDoc.documentData,
            proof = ByteString(flipByte(zkDoc.proof.toByteArray())),
        ).copy(docRequestIds = listOf(0))
        val tamperedResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addZkDocument(tamperedZkDoc)
        }
        val tamperedData = AuthorizationResponse.Success(
            vpToken = buildVpToken { addDeviceResponse("mdl_zk", tamperedResp) },
            state = null,
        ).toEncryptedDcApiData(req)

        val tamperedRes = verifyOpenId4VpDcApiResponse(
            protocol = req.dcApiProtocol,
            responseData = tamperedData,
            authorizationRequest = req,
            origin = origin,
            responseEncryptionKey = encPriv,
            requireApv = true,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            zkSystemRepository = zkRepo,
            atTime = signedAt,
        )
        assertEquals(OpenId4VpVerificationStatus.FAILED, tamperedRes.status)
        encPriv.close()
    }

    @Test
    fun testOrCredentialSetsTemplatesImportsByValueUriAndStrictFormParsing() = runTest {
        val fix = createFixture()
        val now = Clock.System.now()

        // 1. OR credential_sets (satisfy either mDL OR EUPID; present only EUPID)
        val draft = OpenId4VpRequestDraft(
            credentials = listOf(
                OpenId4VpCredentialQueryDraft(
                    id = "mdl",
                    format = OpenId4VpCredentialFormat.MSO_MDOC,
                    docType = DrivingLicense.MDL_DOCTYPE,
                    claims = listOf(OpenId4VpClaimDraft("given_name", listOf(DrivingLicense.MDL_NAMESPACE, "given_name"))),
                ),
                OpenId4VpCredentialQueryDraft(
                    id = "pid",
                    format = OpenId4VpCredentialFormat.DC_SD_JWT,
                    vctValues = listOf(EUPersonalID.EUPID_VCT),
                    claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
                ),
            ),
            credentialSets = listOf(
                OpenId4VpCredentialSetDraft(
                    id = "or_set",
                    options = listOf(listOf("mdl"), listOf("pid")),
                    required = true,
                )
            ),
            transportMode = OpenId4VpTransportMode.W3C_DC_API,
            authMode = OpenId4VpRequestAuthMode.UNSIGNED,
            encryptResponse = false,
        )
        val req = buildOpenId4VpAuthorizationRequest(
            draft = draft,
            dcqlQuery = draftToDcqlQuery(draft),
            nonce = "nonce-or-set",
            state = null,
            origin = origin,
            responseUri = null,
            responseEncryptionPublicKey = null,
            responseEncryptionKeyId = null,
            signerIdentities = emptyList(),
            creationTime = now,
        )
        val sdKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sdJwt = SdJwt.create(
            issuerKey = fix.dsKey,
            kbKey = sdKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
            },
            creationTime = now - 1.minutes,
            expiresIn = 10.days,
        ).present(
            signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
            nonce = req.nonce,
            audience = "origin:$origin",
            creationTime = now,
        )
        val orRes = verifyOpenId4VpDcApiResponse(
            protocol = req.dcApiProtocol,
            responseData = AuthorizationResponse.Success(buildVpToken { addSdJwtKb("pid", sdJwt) }, null).toDcApiData(),
            authorizationRequest = req,
            origin = origin,
            responseEncryptionKey = null,
            requireApv = true,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            atTime = now,
        )
        assertEquals(OpenId4VpVerificationStatus.VERIFIED, orRes.status, orRes.errorMessage)
        assertEquals("pid", orRes.verifiedPresentations.single().credentialQueryId)

        // 2. buildByValueOpenId4VpUri & disallowed URI schemes
        val signer = generateSelfSignedReaderKey(
            id = "byval",
            label = "ByVal",
            algorithm = Algorithm.ESP256,
            dnsName = "verifier.example.org",
        )
        val signedUriDraft = draft.copy(
            transportMode = OpenId4VpTransportMode.URI_SCHEME,
            authMode = OpenId4VpRequestAuthMode.SIGNED,
            encryptResponse = true,
            uriRequestPassingMode = OpenId4VpUriRequestPassingMode.BY_VALUE,
        )
        val encPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val signedUriReq = buildOpenId4VpAuthorizationRequest(
            draft = signedUriDraft,
            dcqlQuery = draftToDcqlQuery(signedUriDraft),
            nonce = "nonce-byval",
            state = "st1",
            origin = origin,
            responseUri = "https://verifier.example.org/api/openid4vp/s/id1/response",
            responseEncryptionPublicKey = encPriv.publicKey,
            responseEncryptionKeyId = "enc-byval",
            signerIdentities = listOf(
                VerifierIdentity(
                    key = AsymmetricKey.X509CertifiedExplicit(signer.certChain, signer.privateKey),
                    clientId = "x509_san_dns:verifier.example.org",
                )
            ),
            creationTime = now,
        )
        val byValUri = buildByValueOpenId4VpUri(signedUriReq, scheme = "eudi-openid4vp")
        assertTrue(byValUri.startsWith("eudi-openid4vp://?client_id="))
        assertTrue(byValUri.contains("&request="))

        for (badScheme in listOf("javascript", "data", "http", "https", "file", "bad scheme!", "1invalid")) {
            assertNull(validateOpenId4VpScheme(badScheme), "Expected '$badScheme' to be rejected")
            assertFailsWith<IllegalArgumentException> {
                buildByValueOpenId4VpUri(signedUriReq, scheme = badScheme)
            }
        }

        // 3. Importer round-trip (raw DCQL, AuthReq JSON, compact JWS, and size/depth rejection)
        val importedFromJwt = importOpenId4VpInputToDraft(signedUriReq.requestJwt!!)
        assertEquals(OpenId4VpTransportMode.URI_SCHEME, importedFromJwt.transportMode)
        assertEquals(OpenId4VpRequestAuthMode.SIGNED, importedFromJwt.authMode)
        assertEquals(2, importedFromJwt.credentials.size)

        val importedFromJson = importOpenId4VpInputToDraft(req.toJsonString())
        assertEquals(OpenId4VpRequestAuthMode.UNSIGNED, importedFromJson.authMode)
        assertEquals(1, importedFromJson.credentialSets.size)

        val importedRawDcql = importOpenId4VpInputToDraft(req.dcqlQuery.toJson().toString())
        assertEquals(2, importedRawDcql.credentials.size)

        val deepJson = "{\"a\":".repeat(45) + "1" + "}".repeat(45)
        assertFailsWith<IllegalArgumentException> { importOpenId4VpInputToDraft(deepJson) }
        val headerB64 = "{\"alg\":\"ES256\"}".encodeToByteString().toBase64Url()
        val deepPayloadB64 = deepJson.encodeToByteString().toBase64Url()
        val fakeSigB64 = "sig".encodeToByteString().toBase64Url()
        assertFailsWith<IllegalArgumentException> {
            importOpenId4VpInputToDraft("$headerB64.$deepPayloadB64.$fakeSigB64")
        }
        assertFailsWith<IllegalArgumentException> {
            importOpenId4VpInputToDraft(
                """{"payload":"$deepPayloadB64","signatures":[{"protected":"$headerB64","signature":"$fakeSigB64"}]}"""
            )
        }
        assertFailsWith<IllegalArgumentException> { importOpenId4VpInputToDraft("x".repeat(MAX_OPENID4VP_IMPORT_CHARS + 10)) }

        // 4. Template share round-trip + no private key leak
        val encodedTpl = encodeOpenId4VpTemplateToBase64Url(signedUriDraft)
        val decodedTpl = decodeOpenId4VpTemplateFromBase64Url(encodedTpl)
        assertEquals(signedUriDraft.credentials, decodedTpl.credentials)
        assertEquals(signedUriDraft.encryptResponse, decodedTpl.encryptResponse)
        assertTrue(decodedTpl.signers.isEmpty())

        // 5. Strict manual form parser rejects duplicate keys and bad percent escapes
        val parsedOk = parseManualDirectPostFormParams("vp_token=a%20b&state=hello+world")
        assertEquals("a b", parsedOk["vp_token"])
        assertEquals("hello world", parsedOk["state"])
        assertFailsWith<IllegalArgumentException> { parseManualDirectPostFormParams("vp_token=1&vp_token=2") }
        assertFailsWith<IllegalArgumentException> { parseManualDirectPostFormParams("vp_token=%ZZ") }

        // 6. Reject empty-signature compact JWS (alg: none) on import
        assertFailsWith<IllegalArgumentException> {
            importOpenId4VpInputToDraft("eyJhbGciOiJub25lIn0.eyJub25jZSI6IjEyMyJ9.")
        }

        // 7. Encrypted verification with requireApv = false sets apvVerified = null (not false),
        //    and live key forRequestUriPost forwards expiresIn and audience cleanly.
        val tailoredPostReq = signedUriReq.forRequestUriPost(
            verifierIdentity = VerifierIdentity(
                key = AsymmetricKey.X509CertifiedExplicit(signer.certChain, signer.privateKey),
                clientId = "x509_san_dns:verifier.example.org",
            ),
            postedData = mapOf("wallet_nonce" to "wn-live-1"),
            expiresIn = 420.seconds,
            audience = "https://wallet.example.org",
            creationTime = now,
        )
        assertEquals("wn-live-1", tailoredPostReq.walletNonce)
        assertEquals(listOf("https://wallet.example.org"), tailoredPostReq.audience)

        val liveSdJwt = SdJwt.create(
            issuerKey = fix.dsKey,
            kbKey = sdKey.publicKey,
            claims = buildJsonObject { put("given_name", "Erika") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
            },
            creationTime = now - 1.minutes,
            expiresIn = 10.days,
        ).present(
            signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
            nonce = tailoredPostReq.nonce,
            audience = "x509_san_dns:verifier.example.org",
            creationTime = now,
        )
        val noApvParams = AuthorizationResponse.Success(
            vpToken = buildVpToken { addSdJwtKb("pid", liveSdJwt) },
            state = "st1",
        ).toEncryptedDirectPostParams(tailoredPostReq)
        val noApvRes = verifyOpenId4VpDirectPostResponse(
            params = noApvParams,
            authorizationRequest = tailoredPostReq,
            responseEncryptionKey = encPriv,
            requireApv = false,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            atTime = now,
        )
        assertEquals(OpenId4VpVerificationStatus.VERIFIED, noApvRes.status, noApvRes.errorMessage)
        assertNull(noApvRes.apvVerified)

        encPriv.close()
        signer.privateKey.close()

        // 8. Empty vp_token with optional-only credential_sets must fail closed (never vacuous VERIFIED)
        val optionalDcDraft = OpenId4VpRequestDraft(
            credentials = listOf(
                OpenId4VpCredentialQueryDraft(
                    id = "pid",
                    format = OpenId4VpCredentialFormat.DC_SD_JWT,
                    vctValues = listOf(EUPersonalID.EUPID_VCT),
                    claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
                )
            ),
            credentialSets = listOf(
                OpenId4VpCredentialSetDraft(
                    id = "opt_set",
                    options = listOf(listOf("pid")),
                    required = false,
                )
            ),
            transportMode = OpenId4VpTransportMode.W3C_DC_API,
            authMode = OpenId4VpRequestAuthMode.UNSIGNED,
            encryptResponse = false,
        )
        val optionalDcReq = buildOpenId4VpAuthorizationRequest(
            draft = optionalDcDraft,
            dcqlQuery = draftToDcqlQuery(optionalDcDraft),
            nonce = "nonce-opt-dcapi",
            state = null,
            origin = origin,
            responseUri = null,
            responseEncryptionPublicKey = null,
            responseEncryptionKeyId = null,
            signerIdentities = emptyList(),
            creationTime = now,
        )
        val emptyDcRes = verifyOpenId4VpDcApiResponse(
            protocol = optionalDcReq.dcApiProtocol,
            responseData = buildJsonObject { putJsonObject("vp_token") {} },
            authorizationRequest = optionalDcReq,
            origin = origin,
            responseEncryptionKey = null,
            requireApv = true,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            atTime = now,
        )
        assertEquals(OpenId4VpVerificationStatus.FAILED, emptyDcRes.status)
        assertTrue(emptyDcRes.verifiedPresentations.isEmpty())

        val optionalDpSigner = generateSelfSignedReaderKey(
            id = "opt-dp",
            label = "OptDp",
            algorithm = Algorithm.ESP256,
            dnsName = "verifier.example.org",
        )
        val optionalDpDraft = optionalDcDraft.copy(
            transportMode = OpenId4VpTransportMode.URI_SCHEME,
            authMode = OpenId4VpRequestAuthMode.SIGNED,
            encryptResponse = false,
            includeState = true,
        )
        val optionalDpReq = buildOpenId4VpAuthorizationRequest(
            draft = optionalDpDraft,
            dcqlQuery = draftToDcqlQuery(optionalDpDraft),
            nonce = "nonce-opt-dp",
            state = "opt-st",
            origin = origin,
            responseUri = "https://verifier.example.org/api/openid4vp/s/opt1/response",
            responseEncryptionPublicKey = null,
            responseEncryptionKeyId = null,
            signerIdentities = listOf(
                VerifierIdentity(
                    key = AsymmetricKey.X509CertifiedExplicit(optionalDpSigner.certChain, optionalDpSigner.privateKey),
                    clientId = "x509_san_dns:verifier.example.org",
                )
            ),
            creationTime = now,
        )
        val emptyDpRes = verifyOpenId4VpDirectPostResponse(
            params = mapOf("vp_token" to "{}", "state" to "opt-st"),
            authorizationRequest = optionalDpReq,
            responseEncryptionKey = null,
            requireApv = true,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            atTime = now,
        )
        assertEquals(OpenId4VpVerificationStatus.FAILED, emptyDpRes.status)
        assertTrue(emptyDpRes.verifiedPresentations.isEmpty())
        optionalDpSigner.privateKey.close()
    }

    @Test
    fun testOpenId4VpVerifierMountsOnceAcrossParentRerenders() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val originalFetch = window.asDynamic().fetch
        var readerRootsFetches = 0
        var trustedIssuersFetches = 0
        var triggerParentRerender: (() -> Unit)? = null
        val root = createRoot(container.unsafeCast<Element>())

        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> {
                        readerRootsFetches++
                        "[]"
                    }
                    url.contains("/api/verifier/trusted-issuers") -> {
                        trustedIssuersFetches++
                        """{"entries":[]}"""
                    }
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            val harness = FC<Props> {
                val (_, setTick) = useState(0)
                triggerParentRerender = { setTick { it + 1 } }
                OpenId4VpVerifierComponent {}
            }
            root.render(harness.create())

            repeat(20) {
                awaitBrowserTick(50)
                if (readerRootsFetches >= 1 && trustedIssuersFetches >= 1) return@repeat
            }
            assertEquals(1, readerRootsFetches, "Mount effect should fetch reader roots once")
            assertEquals(1, trustedIssuersFetches, "Mount effect should fetch trusted issuers once")

            // Simulate Main.kt's 100ms parent setTick re-render interval multiple times
            repeat(5) {
                triggerParentRerender?.invoke()
                awaitBrowserTick(60)
            }

            assertEquals(1, readerRootsFetches, "Parent re-renders must not re-run mount initialization")
            assertEquals(1, trustedIssuersFetches, "Parent re-renders must not re-run trusted issuer fetch")
            val text = container.textContent.orEmpty()
            assertTrue(text.contains("OpenID4VP Verifier"), "Expected 'OpenID4VP Verifier' heading, got: ${text.take(200)}")
            assertFalse(text.contains("OpenID Verifier"), "Stale 'OpenID Verifier' text must not appear")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun testClickDrivingLicenseInvokeDcApiAndSwitchToUriScheme() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val originalFetch = window.asDynamic().fetch
        val origCredsDescriptor = js("Object.getOwnPropertyDescriptor(window.navigator, 'credentials')")
        var capturedDigitalOpts: dynamic = null
        val root = createRoot(container.unsafeCast<Element>())

        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            val mockCreds = js("({})")
            mockCreds.get = { opts: dynamic ->
                capturedDigitalOpts = opts
                val mockData = js("({})")
                mockData.error = "access_denied"
                mockData.error_description = "User cancelled mock wallet"
                val mockResp = js("({})")
                mockResp.protocol = "openid4vp-v1-signed"
                mockResp.data = mockData
                Promise.resolve<Any?>(mockResp)
            }
            js(
                "Object.defineProperty(window.navigator, 'credentials', { configurable: true, writable: true, value: mockCreds })"
            )

            root.render(OpenId4VpVerifierComponent.create())

            // Wait for catalog & runtime initialization
            var pickButton: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                val headings = container.querySelectorAll("h3")
                for (i in 0 until headings.length) {
                    val h3 = headings.item(i) as? org.w3c.dom.HTMLElement ?: continue
                    if (h3.textContent.orEmpty().contains("US transportation", ignoreCase = true)) {
                        val cardBtn = h3.parentElement?.parentElement?.querySelector("button")
                            as? org.w3c.dom.HTMLButtonElement
                        if (cardBtn != null) {
                            pickButton = cardBtn
                            break
                        }
                    }
                }
                if (pickButton != null) return@repeat
            }
            assertNotNull(pickButton, "Expected 'US transportation' card button in catalog")
            pickButton!!.click()

            // Wait for Workbench & Invoke Digital Credentials API button to become ready
            var invokeBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                val buttons = container.querySelectorAll("button")
                for (i in 0 until buttons.length) {
                    val btn = buttons.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                    if (btn.textContent?.trim() == "Invoke Digital Credentials API" && !btn.disabled) {
                        invokeBtn = btn
                        break
                    }
                }
                if (invokeBtn != null) return@repeat
            }
            assertNotNull(invokeBtn, "Expected enabled 'Invoke Digital Credentials API' button")
            invokeBtn!!.click()

            repeat(30) {
                awaitBrowserTick(50)
                if (capturedDigitalOpts != null) return@repeat
            }
            assertNotNull(capturedDigitalOpts, "Expected navigator.credentials.get(...) to be invoked")
            val reqs = capturedDigitalOpts.digital.requests
            assertEquals(1, reqs.length as Int)
            val entryProtocol = reqs[0].protocol as String
            assertEquals("openid4vp-v1-signed", entryProtocol)
            val requestJws = reqs[0].data.request as String
            assertEquals(3, requestJws.split('.').size)

            // Verify automatic transition to dedicated Step 3 (Results) hiding Workbench
            var resultsReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("← Back to Request Workbench") && t.contains("Decoded Credentials")) {
                    resultsReady = true
                    return@repeat
                }
            }
            val afterInvokeText = container.textContent.orEmpty()
            assertFalse(
                afterInvokeText.contains("Missing requests in DC API object"),
                "Unexpected DC API wrapper error: $afterInvokeText",
            )
            assertTrue(resultsReady, "Expected dedicated Results view with Back button, got: ${afterInvokeText.take(400)}")
            assertTrue(afterInvokeText.contains("access_denied"))
            assertTrue(afterInvokeText.contains("Raw Response & Artifacts"))
            assertFalse(
                afterInvokeText.contains("Edit Raw DCQL JSON") ||
                    afterInvokeText.contains("Invoke Digital Credentials API"),
                "Request Workbench must be hidden while viewing Results step",
            )

            // Return to Request Workbench via Back button
            val resultButtons = container.querySelectorAll("button")
            var backToWorkbenchBtn: org.w3c.dom.HTMLButtonElement? = null
            for (i in 0 until resultButtons.length) {
                val btn = resultButtons.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (btn.textContent?.trim() == "← Back to Request Workbench") {
                    backToWorkbenchBtn = btn
                    break
                }
            }
            assertNotNull(backToWorkbenchBtn, "Expected '← Back to Request Workbench' button on Results view")
            backToWorkbenchBtn.click()
            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Edit Raw DCQL JSON")) return@repeat
            }

            // Switch transport to URI Scheme (direct_post): screen must NOT go blank
            val buttonsAfter = container.querySelectorAll("button")
            var uriSchemeBtn: org.w3c.dom.HTMLButtonElement? = null
            for (i in 0 until buttonsAfter.length) {
                val btn = buttonsAfter.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (btn.textContent?.trim() == OpenId4VpTransportMode.URI_SCHEME.label) {
                    uriSchemeBtn = btn
                    break
                }
            }
            assertNotNull(uriSchemeBtn, "Expected 'URI Scheme (direct_post)' transport toggle button")
            uriSchemeBtn.click()

            var uriSchemeReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Start URI Scheme Session (QR / Deep Link)") && t.contains("openid4vp://?client_id=")) {
                    uriSchemeReady = true
                    return@repeat
                }
            }
            val uriText = container.textContent.orEmpty()
            assertTrue(uriText.contains("OpenID4VP Verifier"), "Screen must not go blank after clicking URI Scheme")
            assertTrue(uriSchemeReady, "Expected URI Scheme session button & preview launch URI, got: ${uriText.take(400)}")

            // Switch back to W3C Digital Credentials API cleanly without crashing
            val buttonsOnUri = container.querySelectorAll("button")
            var dcApiBtn: org.w3c.dom.HTMLButtonElement? = null
            for (i in 0 until buttonsOnUri.length) {
                val btn = buttonsOnUri.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (btn.textContent?.trim() == OpenId4VpTransportMode.W3C_DC_API.label) {
                    dcApiBtn = btn
                    break
                }
            }
            assertNotNull(dcApiBtn)
            dcApiBtn.click()
            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Invoke Digital Credentials API")) return@repeat
            }
            assertTrue(container.textContent.orEmpty().contains("Invoke Digital Credentials API"))
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            if (origCredsDescriptor == null || origCredsDescriptor == undefined) {
                js("delete window.navigator.credentials")
            } else {
                js("Object.defineProperty(window.navigator, 'credentials', origCredsDescriptor)")
            }
        }
    }

    @Test
    fun testInspectX509ButtonOpensHashPayloadAndDecodesInX509Parser() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        val generatedKey = generateSelfSignedReaderKey(
            id = "x509-inspect-test",
            label = "Inspect X.509 Test Key",
            algorithm = Algorithm.ESP256,
            dnsName = "verifier.example.org",
        )
        val cert = generatedKey.certChain.certificates.first()
        val expectedDer = cert.encoded.toByteArray()
        val builtPath = buildX509InspectorPath(cert.toPem())
        assertTrue(builtPath.startsWith("/x509#"), "Expected /x509# fragment path, got: $builtPath")
        assertTrue(
            decodeInputToBytes(builtPath.removePrefix("/x509#")).contentEquals(expectedDer),
            "Decoded /x509 fragment must match certificate DER bytes",
        )

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val parserContainer = document.createElement("div")
        document.body!!.appendChild(parserContainer)
        val originalFetch = window.asDynamic().fetch
        val origOpenDescriptor = js("Object.getOwnPropertyDescriptor(window, 'open')")
        val origUrl = window.location.pathname + window.location.search + window.location.hash
        val openedCalls = mutableListOf<Triple<String, String?, String?>>()
        val root = createRoot(container.unsafeCast<Element>())
        val parserRoot = createRoot(parserContainer.unsafeCast<Element>())

        try {
            window.localStorage.removeItem("pending_x509_pem")

            val mockOpen: (dynamic, dynamic, dynamic) -> dynamic = { urlArg, targetArg, featuresArg ->
                openedCalls += Triple(
                    urlArg?.toString() ?: "",
                    targetArg?.toString(),
                    featuresArg?.toString(),
                )
                null
            }
            js(
                "Object.defineProperty(window, 'open', { configurable: true, writable: true, value: mockOpen })"
            )

            // Reject external/protocol-relative/script URLs before touching window.open
            assertFalse(openExternalVerifierTool("https://evil.example/x509"))
            assertFalse(openExternalVerifierTool("//evil.example/x509"))
            assertFalse(openExternalVerifierTool("javascript:alert(1)"))
            assertTrue(openedCalls.isEmpty(), "Unsafe external paths must not invoke window.open")

            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            root.render(OpenId4VpVerifierComponent.create())

            // Wait for OpenId4VpVerifierComponent mount init & auto-generated ephemeral key
            var keysBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                val btns = container.querySelectorAll("button")
                for (i in 0 until btns.length) {
                    val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                    if (btn.textContent?.contains("Reader Keys") == true) {
                        keysBtn = btn
                        return@repeat
                    }
                }
            }
            assertNotNull(keysBtn, "Expected 'Reader Keys' button")
            keysBtn!!.click()

            // Switch to Auto-Generated Single-Use tab inside ReaderKeysModal
            var autoTabBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(20) {
                awaitBrowserTick(40)
                val btns = container.querySelectorAll("button")
                for (i in 0 until btns.length) {
                    val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                    if (btn.textContent?.startsWith("Auto-Generated Single-Use") == true) {
                        autoTabBtn = btn
                        return@repeat
                    }
                }
            }
            assertNotNull(autoTabBtn, "Expected 'Auto-Generated Single-Use' tab button")
            autoTabBtn!!.click()

            var inspectBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(20) {
                awaitBrowserTick(40)
                val btns = container.querySelectorAll("button")
                for (i in 0 until btns.length) {
                    val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                    if (btn.textContent?.trim() == "Inspect /x509") {
                        inspectBtn = btn
                        return@repeat
                    }
                }
            }
            assertNotNull(inspectBtn, "Expected 'Inspect /x509' button inside ReaderKeysModal")
            inspectBtn!!.click()

            assertEquals(1, openedCalls.size, "Clicking Inspect /x509 must open one inspector tab")
            val (openedUrl, openedTarget, openedFeatures) = openedCalls.single()
            assertTrue(openedUrl.startsWith("/x509#"), "Expected /x509#<payload> URL, got: $openedUrl")
            assertEquals("_blank", openedTarget)
            assertEquals("noopener,noreferrer", openedFeatures)
            assertNull(
                window.localStorage.getItem("pending_x509_pem"),
                "Must not write stale pending_x509_pem localStorage key",
            )

            // Verify X509ParserComponent decodes the opened URL hash end-to-end
            window.history.replaceState(null, "", openedUrl)
            parserRoot.render(X509ParserComponent.create())
            var decodedInParser = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = parserContainer.textContent.orEmpty()
                if (t.contains("Certificate Identity") && !t.contains("Error parsing certificate")) {
                    decodedInParser = true
                    return@repeat
                }
            }
            assertTrue(
                decodedInParser,
                "Expected X509ParserComponent to decode $openedUrl, got: ${parserContainer.textContent.orEmpty().take(300)}",
            )
        } finally {
            generatedKey.privateKey.close()
            window.localStorage.removeItem("pending_x509_pem")
            parserRoot.unmount()
            root.unmount()
            parserContainer.remove()
            container.remove()
            window.asDynamic().fetch = originalFetch
            if (origOpenDescriptor == null || origOpenDescriptor == undefined) {
                js("delete window.open")
            } else {
                js("Object.defineProperty(window, 'open', origOpenDescriptor)")
            }
            window.history.replaceState(null, "", origUrl)
        }
    }

    @Test
    fun testClaimSetsHelpersRoundTripAndVerification() = runTest {
        val sampleClaims = listOf(
            OpenId4VpClaimDraft("given_name", listOf(DrivingLicense.MDL_NAMESPACE, "given_name")),
            OpenId4VpClaimDraft("family_name", listOf(DrivingLicense.MDL_NAMESPACE, "family_name")),
            OpenId4VpClaimDraft("age_over_18", listOf(DrivingLicense.MDL_NAMESPACE, "age_over_18")),
        )
        assertEquals("address_locality", uniqueOpenId4VpClaimId("address.locality", emptyList()))
        assertEquals("given_name_2", uniqueOpenId4VpClaimId("given_name", sampleClaims, isMdoc = true))

        val normalizedMdoc = ensureUniqueClaimIds(
            listOf(
                OpenId4VpClaimDraft("", listOf(DrivingLicense.MDL_NAMESPACE, "given_name")),
                OpenId4VpClaimDraft("", listOf("org.example.ns", "given_name")),
                OpenId4VpClaimDraft("given_name", listOf(DrivingLicense.MDL_NAMESPACE, "family_name")),
            ),
            isMdoc = true,
        )
        assertEquals(listOf("given_name", "given_name_2", "given_name_3"), normalizedMdoc.map { it.id })

        val normalizedSdJwt = ensureUniqueClaimIds(
            listOf(
                OpenId4VpClaimDraft("", listOf("   ")),
                OpenId4VpClaimDraft("", listOf("address", "locality")),
                OpenId4VpClaimDraft("", listOf("place_of_birth", "country")),
            ),
            isMdoc = false,
        )
        assertEquals(listOf("claim_0", "address_locality", "place_of_birth_country"), normalizedSdJwt.map { it.id })

        // dcqlQueryToDraft derives readable claim IDs when omitted and preserves explicit claim IDs verbatim
        val mdocNoIdsDcql = DcqlQuery.fromJsonString(
            """
            {
              "credentials": [{
                "id": "mdl",
                "format": "mso_mdoc",
                "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
                "claims": [
                  {"path": ["org.iso.18013.5.1", "given_name"]},
                  {"path": ["org.iso.18013.5.1.us", "given_name"]},
                  {"path": ["org.iso.18013.5.1", "family_name"]}
                ]
              }]
            }
            """.trimIndent()
        )
        assertEquals(
            listOf("given_name", "given_name_2", "family_name"),
            dcqlQueryToDraft(mdocNoIdsDcql).credentials.single().claims.map { it.id },
        )

        val sdJwtNoIdsDcql = DcqlQuery.fromJsonString(
            """
            {
              "credentials": [{
                "id": "pid",
                "format": "dc+sd-jwt",
                "meta": {"vct_values": ["urn:eudi:pid:1"]},
                "claims": [
                  {"path": ["given_name"]},
                  {"path": ["address", "locality"]},
                  {"path": ["place_of_birth", "country"]}
                ]
              }]
            }
            """.trimIndent()
        )
        assertEquals(
            listOf("given_name", "address_locality", "place_of_birth_country"),
            dcqlQueryToDraft(sdJwtNoIdsDcql).credentials.single().claims.map { it.id },
        )

        val explicitIdsWithClaimSetsDcql = DcqlQuery.fromJsonString(
            """
            {
              "credentials": [{
                "id": "mdl",
                "format": "mso_mdoc",
                "meta": {"doctype_value": "org.iso.18013.5.1.mDL"},
                "claims": [
                  {"id": "c0", "path": ["org.iso.18013.5.1", "given_name"]},
                  {"id": "c1", "path": ["org.iso.18013.5.1", "family_name"]}
                ],
                "claim_sets": [["c0"], ["c1"]]
              }]
            }
            """.trimIndent()
        )
        val explicitDraft = dcqlQueryToDraft(explicitIdsWithClaimSetsDcql).credentials.single()
        assertEquals(listOf("c0", "c1"), explicitDraft.claims.map { it.id })
        assertEquals(listOf(listOf("c0"), listOf("c1")), explicitDraft.claimSets)

        val portraitOrEquivCanned = DrivingLicense.getDocumentType().cannedRequests
            .first { it.id == "age_over_18_and_portrait_or_portrait_equivalence" }
        val portraitOrEquivCred = singleDocCannedToOpenId4VpDraft(portraitOrEquivCanned).credentials.single()
        assertEquals(listOf("age_over_18", "CHV_1", "portrait"), portraitOrEquivCred.claims.map { it.id })
        assertEquals(
            listOf(listOf("age_over_18", "CHV_1"), listOf("age_over_18", "portrait")),
            portraitOrEquivCred.claimSets,
        )

        val sets = listOf(listOf("given_name", "family_name"), listOf("age_over_18"))
        assertEquals(
            listOf(listOf("given_name", "family_name")),
            pruneClaimSetsForClaims(sampleClaims.dropLast(1), sets),
        )
        assertEquals(
            listOf(listOf("first_name", "family_name"), listOf("age_over_18")),
            renameClaimIdInClaimSets(sets, "given_name", "first_name"),
        )

        val draft = OpenId4VpRequestDraft(
            credentials = listOf(
                OpenId4VpCredentialQueryDraft(
                    id = "mdl",
                    format = OpenId4VpCredentialFormat.MSO_MDOC,
                    docType = DrivingLicense.MDL_DOCTYPE,
                    keyBindingRequired = true,
                    claims = sampleClaims,
                    claimSets = sets,
                )
            ),
            transportMode = OpenId4VpTransportMode.W3C_DC_API,
            authMode = OpenId4VpRequestAuthMode.UNSIGNED,
            encryptResponse = false,
        )
        val dcql = draftToDcqlQuery(draft)
        val dcqlCredJson = dcql.toJson()["credentials"]!!.jsonArray.single().jsonObject
        val wireClaimSets = dcqlCredJson["claim_sets"]!!.jsonArray.map { arr ->
            arr.jsonArray.map { it.jsonPrimitive.content }
        }
        assertEquals(sets, wireClaimSets)

        val roundTripDcqlDraft = dcqlQueryToDraft(DcqlQuery.fromJson(dcql.toJson()))
        assertEquals(sets, roundTripDcqlDraft.credentials.single().claimSets)

        val roundTripTpl = decodeOpenId4VpTemplateFromBase64Url(encodeOpenId4VpTemplateToBase64Url(draft))
        assertEquals(sets, roundTripTpl.credentials.single().claimSets)

        // End-to-end verification: second claim_set ["age_over_18"] succeeds; partial first claim_set ["given_name"] fails
        val fix = createFixture()
        val now = signedAt + 1.minutes
        val req = buildOpenId4VpAuthorizationRequest(
            draft = draft,
            dcqlQuery = dcql,
            nonce = "nonce-claim-sets",
            state = null,
            origin = origin,
            responseUri = null,
            responseEncryptionPublicKey = null,
            responseEncryptionKeyId = null,
            signerIdentities = emptyList(),
            creationTime = now,
        )
        val transcript = req.computeSessionTranscript(origin = origin)

        val devRespAgeOnly = buildDeviceResponse(sessionTranscript = transcript, status = DeviceResponse.STATUS_OK) {
            addDocument(
                credential = fix.mdlCred,
                requestedClaims = listOf(
                    MdocRequestedClaim(
                        docType = DrivingLicense.MDL_DOCTYPE,
                        namespaceName = DrivingLicense.MDL_NAMESPACE,
                        dataElementName = "age_over_18",
                        intentToRetain = false,
                    )
                ),
            )
        }
        val okRes = verifyOpenId4VpDcApiResponse(
            protocol = req.dcApiProtocol,
            responseData = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", devRespAgeOnly) },
                state = null,
            ).toDcApiData(),
            authorizationRequest = req,
            origin = origin,
            responseEncryptionKey = null,
            requireApv = false,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            atTime = now,
        )
        assertEquals(OpenId4VpVerificationStatus.VERIFIED, okRes.status, okRes.errorMessage)

        val devRespGivenOnly = buildDeviceResponse(sessionTranscript = transcript, status = DeviceResponse.STATUS_OK) {
            addDocument(
                credential = fix.mdlCred,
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
        val failRes = verifyOpenId4VpDcApiResponse(
            protocol = req.dcApiProtocol,
            responseData = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", devRespGivenOnly) },
                state = null,
            ).toDcApiData(),
            authorizationRequest = req,
            origin = origin,
            responseEncryptionKey = null,
            requireApv = false,
            trustManager = fix.trustManager,
            documentTypeRepository = fix.docTypeRepo,
            atTime = now,
        )
        assertEquals(OpenId4VpVerificationStatus.FAILED, failRes.status)
    }

    @Test
    fun testWorkbenchClaimSetsEditor() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        fun findButton(root: org.w3c.dom.Element, predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean): org.w3c.dom.HTMLButtonElement? {
            val btns = root.querySelectorAll("button")
            for (i in 0 until btns.length) {
                val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (predicate(btn)) return btn
            }
            return null
        }

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val originalFetch = window.asDynamic().fetch
        val root = createRoot(container.unsafeCast<Element>())

        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            root.render(OpenId4VpVerifierComponent.create())

            // Select "US transportation" catalog preset
            var usBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                val headings = container.querySelectorAll("h3")
                for (i in 0 until headings.length) {
                    val h3 = headings.item(i) as? org.w3c.dom.HTMLElement ?: continue
                    if (h3.textContent.orEmpty().contains("US transportation", ignoreCase = true)) {
                        val cardBtn = h3.parentElement?.parentElement?.querySelector("button")
                            as? org.w3c.dom.HTMLButtonElement
                        if (cardBtn != null) {
                            usBtn = cardBtn
                            break
                        }
                    }
                }
                if (usBtn != null) return@repeat
            }
            assertNotNull(usBtn, "Expected 'US transportation' catalog preset")
            usBtn!!.click()

            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Claim Sets (claim_sets")) return@repeat
            }
            assertTrue(
                container.textContent.orEmpty().contains("Claim Sets (claim_sets"),
                "Expected Claim Sets editor in Request Workbench",
            )
            assertNotNull(
                container.querySelector("input[title='DCQL claim identifier used by claim_sets']"),
                "Expected editable claim ID input in selected claims list",
            )

            // Switch live preview to "Claims JSON" tab so decoded dcql_query JSON is visible
            val claimsJsonTab = findButton(container) { it.textContent?.trim() == "Claims JSON" }
            assertNotNull(claimsJsonTab, "Expected 'Claims JSON' preview tab button")
            claimsJsonTab.click()
            awaitBrowserTick(50)

            // Add two claim_set options
            val addClaimSetBtn = findButton(container) { it.textContent?.trim() == "+ Add Claim Set" }
            assertNotNull(addClaimSetBtn)
            addClaimSetBtn.click()
            repeat(20) {
                awaitBrowserTick(40)
                if (container.textContent.orEmpty().contains("Option #1")) return@repeat
            }
            val addClaimSetBtn2 = findButton(container) { it.textContent?.trim() == "+ Add Claim Set" }
            assertNotNull(addClaimSetBtn2)
            addClaimSetBtn2.click()

            var optionsReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Option #1") && t.contains("Option #2") && t.contains("\"claim_sets\"")) {
                    optionsReady = true
                    return@repeat
                }
            }
            assertTrue(
                optionsReady,
                "Expected Option #1, Option #2, and claim_sets in live preview, got: ${container.textContent.orEmpty().takeLast(600)}",
            )
            assertTrue(container.textContent.orEmpty().contains("✓ given_name"))
            assertFalse(
                container.textContent.orEmpty().contains("claim_0"),
                "Claim sets should use readable claim identifiers rather than generic claim_0",
            )
            assertTrue(container.textContent.orEmpty().contains("Preferred"))
            assertTrue(container.textContent.orEmpty().contains("(1 claim)"))

            // Toggle an unselected claim chip inside Option #2 to add a second claim
            val toggleChip = findButton(container) { btn ->
                btn.title.contains(DrivingLicense.MDL_NAMESPACE) &&
                    !btn.textContent.orEmpty().startsWith("✓ ")
            }
            assertNotNull(toggleChip, "Expected an unselected claim chip in Option #2")
            toggleChip.click()
            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("(2 claims)")) return@repeat
            }
            assertTrue(container.textContent.orEmpty().contains("(2 claims)"))

            // Reorder Option #2 above Option #1
            val moveUpBtn = findButton(container) { it.title == "Move option up" && !it.disabled }
            assertNotNull(moveUpBtn, "Expected enabled Move option up button on Option #2")
            moveUpBtn.click()
            awaitBrowserTick(80)
            assertTrue(container.textContent.orEmpty().contains("\"claim_sets\""))

            // Clear claim_sets
            val clearBtn = findButton(container) { it.textContent?.trim() == "Clear" }
            assertNotNull(clearBtn, "Expected Clear button for claim_sets")
            clearBtn.click()
            var cleared = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (!t.contains("Option #1") && !t.contains("\"claim_sets\"")) {
                    cleared = true
                    return@repeat
                }
            }
            assertTrue(cleared, "Expected Clear to remove claim_sets from UI and live preview")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun testBlankQueryStartsEmptyAllowsRemovingToZeroAndUnpopulatedAdd() = runTest {
        // Unit validation checks for blank/unpopulated drafts and legacy template compatibility
        val emptyDraft = OpenId4VpRequestDraft()
        assertTrue(emptyDraft.credentials.isEmpty())
        assertFailsWith<IllegalArgumentException> { draftToDcqlQuery(emptyDraft) }

        val legacyTitledTemplate = """{"v":1,"title":"Legacy Title","credentials":[]}"""
            .encodeToByteString()
            .toBase64Url()
        val decodedLegacyDraft = decodeOpenId4VpTemplateFromBase64Url(legacyTitledTemplate)
        assertTrue(decodedLegacyDraft.credentials.isEmpty())

        assertFailsWith<IllegalArgumentException> {
            draftToDcqlQuery(
                OpenId4VpRequestDraft(
                    credentials = listOf(
                        OpenId4VpCredentialQueryDraft(
                            id = "cred_1",
                            format = OpenId4VpCredentialFormat.MSO_MDOC,
                        )
                    )
                )
            )
        }
        assertFailsWith<IllegalArgumentException> {
            draftToDcqlQuery(
                OpenId4VpRequestDraft(
                    credentials = listOf(
                        OpenId4VpCredentialQueryDraft(
                            id = "cred_zk_1",
                            format = OpenId4VpCredentialFormat.MSO_MDOC_ZK,
                        )
                    )
                )
            )
        }
        assertFailsWith<IllegalArgumentException> {
            draftToDcqlQuery(
                OpenId4VpRequestDraft(
                    credentials = listOf(
                        OpenId4VpCredentialQueryDraft(
                            id = "sdjwt_1",
                            format = OpenId4VpCredentialFormat.DC_SD_JWT,
                        )
                    )
                )
            )
        }

        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        fun findButton(root: org.w3c.dom.Element, predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean): org.w3c.dom.HTMLButtonElement? {
            val btns = root.querySelectorAll("button")
            for (i in 0 until btns.length) {
                val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (predicate(btn)) return btn
            }
            return null
        }

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val originalFetch = window.asDynamic().fetch
        val origCredsDescriptor = js("Object.getOwnPropertyDescriptor(window.navigator, 'credentials')")
        val root = createRoot(container.unsafeCast<Element>())

        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            val mockCreds = js("({})")
            mockCreds.get = { _: dynamic -> Promise.resolve<Any?>(null) }
            js(
                "Object.defineProperty(window.navigator, 'credentials', { configurable: true, writable: true, value: mockCreds })"
            )

            root.render(OpenId4VpVerifierComponent.create())

            // Wait for catalog & click "+ Blank DCQL Query"
            var blankBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                blankBtn = findButton(container) { it.textContent?.trim() == "+ Blank DCQL Query" }
                if (blankBtn != null) return@repeat
            }
            assertNotNull(blankBtn, "Expected '+ Blank DCQL Query' button")
            blankBtn!!.click()

            var blankReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("No credentials configured yet") &&
                    t.contains("At least one DCQL credential query is required")
                ) {
                    blankReady = true
                    return@repeat
                }
            }
            assertTrue(blankReady, "Blank query must start with 0 credentials and error preview")

            val templatesBtn = findButton(container) { it.textContent?.trim() == "← Templates" }
            assertNotNull(templatesBtn, "Expected '← Templates' button in workbench header bar")
            assertNull(
                templatesBtn.parentElement?.querySelector("input"),
                "Workbench header bar must not contain a request title input",
            )
            assertFalse(
                container.textContent.orEmpty().contains("Custom OpenID4VP Request"),
                "Workbench must not render removed request title label",
            )

            val invokeOnBlank = findButton(container) { it.textContent?.trim() == "Invoke Digital Credentials API" }
            assertNotNull(invokeOnBlank)
            assertTrue(invokeOnBlank.disabled, "Invoke button must be disabled when 0 credentials are configured")

            // Add ISO mdoc credential -> unpopulated (empty docType), not executable yet
            val addMdocBtn = findButton(container) { it.textContent?.trim() == "+ Add ISO mdoc" }
            assertNotNull(addMdocBtn)
            addMdocBtn.click()

            var unpopulatedMdocReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Credential #1") && t.contains("requires a docType")) {
                    unpopulatedMdocReady = true
                    return@repeat
                }
            }
            assertTrue(unpopulatedMdocReady, "Newly added ISO mdoc credential must require a docType before execution")

            val docTypeInput = container.querySelector("input[placeholder*='Enter docType']") as? org.w3c.dom.HTMLInputElement
            assertNotNull(docTypeInput, "Expected docType text input")
            assertEquals("", docTypeInput.value, "Newly added credential must not prepopulate a known docType")

            val invokeOnEmptyDocType = findButton(container) { it.textContent?.trim() == "Invoke Digital Credentials API" }
            assertNotNull(invokeOnEmptyDocType)
            assertTrue(invokeOnEmptyDocType.disabled, "Invoke button must be disabled while docType is empty")

            // Select known mDL docType -> request becomes valid & executable
            val selects = container.querySelectorAll("select")
            var docTypeSelect: org.w3c.dom.HTMLSelectElement? = null
            for (i in 0 until selects.length) {
                val sel = selects.item(i) as? org.w3c.dom.HTMLSelectElement ?: continue
                if (sel.textContent.orEmpty().contains("Select known docType")) {
                    docTypeSelect = sel
                    break
                }
            }
            assertNotNull(docTypeSelect, "Expected known docType select")
            val targetDocType = DrivingLicense.MDL_DOCTYPE
            val selDyn: dynamic = docTypeSelect
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');" +
                    "d.set.call(selDyn, targetDocType);" +
                    "selDyn.dispatchEvent(new Event('change', { bubbles: true }));"
            )

            var validMdocReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val invokeBtn = findButton(container) { it.textContent?.trim() == "Invoke Digital Credentials API" }
                if (invokeBtn != null && !invokeBtn.disabled) {
                    validMdocReady = true
                    return@repeat
                }
            }
            assertTrue(validMdocReady, "Invoke button must enable once a docType is selected")

            // Remove the sole credential -> back to 0 credentials and disabled Invoke button
            val removeBtn = findButton(container) { it.textContent?.trim() == "Remove" }
            assertNotNull(removeBtn, "Single credential card must have a Remove button")
            removeBtn.click()

            var backToZero = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                val invokeBtn = findButton(container) { it.textContent?.trim() == "Invoke Digital Credentials API" }
                if (t.contains("No credentials configured yet") && invokeBtn != null && invokeBtn.disabled) {
                    backToZero = true
                    return@repeat
                }
            }
            assertTrue(backToZero, "Removing sole credential must return to 0 credentials and disable execution")

            // Add SD-JWT VC -> unpopulated (no prepopulated VCT), not executable
            val addSdJwtBtn = findButton(container) { it.textContent?.trim() == "+ Add SD-JWT VC" }
            assertNotNull(addSdJwtBtn)
            addSdJwtBtn.click()

            var unpopulatedSdJwtReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                val invokeBtn = findButton(container) { it.textContent?.trim() == "Invoke Digital Credentials API" }
                if (t.contains("None selected yet") &&
                    t.contains("requires at least one VCT value") &&
                    invokeBtn != null && invokeBtn.disabled
                ) {
                    unpopulatedSdJwtReady = true
                    return@repeat
                }
            }
            assertTrue(unpopulatedSdJwtReady, "Newly added SD-JWT VC must have no prepopulated VCT and disable execution")
            assertFalse(
                container.textContent.orEmpty().contains("urn:eudi:pid:1×"),
                "Newly added SD-JWT VC must not render a prepopulated VCT chip",
            )
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            if (origCredsDescriptor == null || origCredsDescriptor == undefined) {
                js("delete window.navigator.credentials")
            } else {
                js("Object.defineProperty(window.navigator, 'credentials', origCredsDescriptor)")
            }
        }
    }

    @Test
    fun testCredentialSetsHelpersAndRenaming() {
        val creds = listOf(
            OpenId4VpCredentialQueryDraft(id = "cred_1", docType = DrivingLicense.MDL_DOCTYPE),
            OpenId4VpCredentialQueryDraft(id = "cred_2", docType = DrivingLicense.MDL_DOCTYPE),
        )
        val initialSets = listOf(
            OpenId4VpCredentialSetDraft(
                id = "set_1",
                options = listOf(listOf("cred_1", "cred_2"), listOf("cred_removed")),
                required = true,
            ),
            OpenId4VpCredentialSetDraft(
                id = "set_2",
                options = listOf(listOf("cred_removed")),
                required = false,
            ),
        )

        val pruned = pruneCredentialSetsForCredentials(creds, initialSets)
        assertEquals(1, pruned.size)
        assertEquals(listOf(listOf("cred_1", "cred_2")), pruned.single().options)

        val renamedSets = renameCredentialIdInCredentialSets(pruned, "cred_1", "mdl_primary")
        assertEquals(listOf(listOf("mdl_primary", "cred_2")), renamedSets.single().options)
        val mergedSets = renameCredentialIdInCredentialSets(renamedSets, "mdl_primary", "cred_2")
        assertEquals(listOf(listOf("cred_2")), mergedSets.single().options)
        assertEquals(renamedSets, renameCredentialIdInCredentialSets(renamedSets, "mdl_primary", "   "))

        val jsonTx = OpenId4VpTransactionDataDraft(
            id = "tx_1",
            type = "org.multipaz.transaction.ping",
            credentialIds = listOf("cred_1", "cred_2"),
            jsonPayload = """{"type":"org.multipaz.transaction.ping","credential_ids":["cred_1","cred_2"],"string":"hi"}""",
        )
        val nonJsonTx = OpenId4VpTransactionDataDraft(
            id = "tx_2",
            type = "custom",
            credentialIds = listOf("cred_1"),
            jsonPayload = "not-valid-json",
        )
        val renamedTxs = renameCredentialIdInTransactionData(
            transactionData = listOf(jsonTx, nonJsonTx),
            oldId = "cred_1",
            newId = "mdl_primary",
        )
        assertEquals(listOf("mdl_primary", "cred_2"), renamedTxs[0].credentialIds)
        val parsedTx = kotlinx.serialization.json.Json.parseToJsonElement(renamedTxs[0].jsonPayload).jsonObject
        assertEquals(
            listOf("mdl_primary", "cred_2"),
            parsedTx["credential_ids"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals("hi", parsedTx["string"]!!.jsonPrimitive.content)
        assertEquals(listOf("mdl_primary"), renamedTxs[1].credentialIds)
        assertEquals("not-valid-json", renamedTxs[1].jsonPayload)

        assertEquals(
            "Required: mdl AND photoid",
            formatCredentialSetSummary(OpenId4VpCredentialSetDraft("s1", listOf(listOf("mdl", "photoid")), required = true)),
        )
        assertEquals(
            "Required: mdl OR photoid",
            formatCredentialSetSummary(OpenId4VpCredentialSetDraft("s2", listOf(listOf("mdl"), listOf("photoid")), required = true)),
        )
        assertEquals(
            "Required: (cred_1 AND cred_2) OR cred_2",
            formatCredentialSetSummary(OpenId4VpCredentialSetDraft("s3", listOf(listOf("cred_1", "cred_2"), listOf("cred_2")), required = true)),
        )
        assertEquals(
            "Optional: cred_2",
            formatCredentialSetSummary(OpenId4VpCredentialSetDraft("s4", listOf(listOf("cred_2")), required = false)),
        )
    }

    @Test
    fun testCredentialSetsVisualEditorUi() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        fun findButton(root: org.w3c.dom.Element, predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean): org.w3c.dom.HTMLButtonElement? {
            val btns = root.querySelectorAll("button")
            for (i in 0 until btns.length) {
                val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (predicate(btn)) return btn
            }
            return null
        }

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val originalFetch = window.asDynamic().fetch
        val origCredsDescriptor = js("Object.getOwnPropertyDescriptor(window.navigator, 'credentials')")
        val root = createRoot(container.unsafeCast<Element>())

        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            val mockCreds = js("({})")
            mockCreds.get = { _: dynamic -> Promise.resolve<Any?>(null) }
            js(
                "Object.defineProperty(window.navigator, 'credentials', { configurable: true, writable: true, value: mockCreds })"
            )

            root.render(OpenId4VpVerifierComponent.create())

            // Open Blank DCQL Query workbench
            var blankBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                blankBtn = findButton(container) { it.textContent?.trim() == "+ Blank DCQL Query" }
                if (blankBtn != null) return@repeat
            }
            assertNotNull(blankBtn, "Expected '+ Blank DCQL Query' button")
            blankBtn!!.click()

            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("No credentials configured yet")) return@repeat
            }

            // Add 2 ISO mdoc credentials and populate docType on both
            val addMdocBtn1 = findButton(container) { it.textContent?.trim() == "+ Add ISO mdoc" }
            assertNotNull(addMdocBtn1)
            addMdocBtn1.click()
            repeat(20) {
                awaitBrowserTick(40)
                if (container.textContent.orEmpty().contains("Credential #1")) return@repeat
            }
            val addMdocBtn2 = findButton(container) { it.textContent?.trim() == "+ Add ISO mdoc" }
            assertNotNull(addMdocBtn2)
            addMdocBtn2.click()

            var twoCredsReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Credential #1") && t.contains("Credential #2") && t.contains("Quick start:")) {
                    twoCredsReady = true
                    return@repeat
                }
            }
            assertTrue(twoCredsReady, "Expected 2 credentials and Credential Sets quick-start buttons")

            val selects = container.querySelectorAll("select")
            val docTypeSelects = mutableListOf<org.w3c.dom.HTMLSelectElement>()
            for (i in 0 until selects.length) {
                val sel = selects.item(i) as? org.w3c.dom.HTMLSelectElement ?: continue
                if (sel.textContent.orEmpty().contains("Select known docType")) {
                    docTypeSelects += sel
                }
            }
            assertEquals(2, docTypeSelects.size, "Expected docType selects for both credentials")
            val targetDocType = DrivingLicense.MDL_DOCTYPE
            docTypeSelects.forEach { sel ->
                val selDyn: dynamic = sel
                js(
                    "var d = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');" +
                        "d.set.call(selDyn, targetDocType);" +
                        "selDyn.dispatchEvent(new Event('change', { bubbles: true }));"
                )
            }

            // Verify legacy syntax text input is gone and switch preview to Claims JSON tab
            assertNull(
                container.querySelector("input[placeholder*='Options e.g.']"),
                "Legacy pipe/comma credential_sets text input must not be rendered",
            )
            assertFalse(
                container.textContent.orEmpty().contains("Use ',' for AND"),
                "Legacy pipe/comma syntax help text must not be rendered",
            )

            val claimsJsonTab = findButton(container) { it.textContent?.trim() == "Claims JSON" }
            assertNotNull(claimsJsonTab, "Expected 'Claims JSON' preview tab button")
            claimsJsonTab.click()

            var validPreviewReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("\"cred_1\"") && t.contains("\"cred_2\"") && !t.contains("requires a docType")) {
                    validPreviewReady = true
                    return@repeat
                }
            }
            assertTrue(validPreviewReady, "Expected valid decoded DCQL JSON preview with both credentials")

            // Quick start: Required + Optional
            val reqOptBtn = findButton(container) { it.textContent?.trim() == "Required + Optional" }
            assertNotNull(reqOptBtn, "Expected 'Required + Optional' quick-start button")
            reqOptBtn.click()

            var reqOptApplied = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Set #1") &&
                    t.contains("Set #2") &&
                    t.contains("Required: cred_1") &&
                    t.contains("Optional: cred_2") &&
                    t.contains("\"credential_sets\"") &&
                    t.contains("\"required\": false")
                ) {
                    reqOptApplied = true
                    return@repeat
                }
            }
            assertTrue(reqOptApplied, "Expected 'Required + Optional' to create Set #1 (required) and Set #2 (optional)")

            // Clear credential_sets
            val credSetsClearBtn = findButton(container) { btn ->
                btn.textContent?.trim() == "Clear" &&
                    btn.parentElement?.parentElement?.textContent.orEmpty().contains("Credential Sets (OR / AND Combinations)")
            }
            assertNotNull(credSetsClearBtn, "Expected Clear button in Credential Sets header")
            credSetsClearBtn.click()

            var cleared = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (!t.contains("Set #1") && !t.contains("\"credential_sets\"")) {
                    cleared = true
                    return@repeat
                }
            }
            assertTrue(cleared, "Expected Clear to remove all credential_sets")

            // Quick start: Any One (OR)
            val anyOneBtn = findButton(container) { it.textContent?.trim() == "Any One (OR)" }
            assertNotNull(anyOneBtn, "Expected 'Any One (OR)' quick-start button")
            anyOneBtn.click()

            var anyOneApplied = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Set #1") &&
                    t.contains("Required: cred_1 OR cred_2") &&
                    t.contains("\"credential_sets\"")
                ) {
                    anyOneApplied = true
                    return@repeat
                }
            }
            assertTrue(anyOneApplied, "Expected 'Any One (OR)' to create a single OR credential set")

            // Toggle cred_2 chip inside Option #1 to form an AND combination
            val addCred2ToOpt1 = findButton(container) { btn ->
                btn.title.startsWith("cred_2 — ") && !btn.textContent.orEmpty().startsWith("✓ ")
            }
            assertNotNull(addCred2ToOpt1, "Expected inactive cred_2 toggle chip in Option #1")
            addCred2ToOpt1.click()

            var andComboApplied = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Required: (cred_1 AND cred_2) OR cred_2") &&
                    t.contains("2 credentials — all required together")
                ) {
                    andComboApplied = true
                    return@repeat
                }
            }
            assertTrue(andComboApplied, "Toggling cred_2 in Option #1 must produce AND combination")

            // Toggle Set #1 to Optional
            val optionalBtn = findButton(container) { it.textContent?.trim() == "Optional" }
            assertNotNull(optionalBtn, "Expected 'Optional' toggle button on Set #1")
            optionalBtn.click()

            var optionalApplied = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Optional: (cred_1 AND cred_2) OR cred_2") &&
                    t.contains("\"required\": false")
                ) {
                    optionalApplied = true
                    return@repeat
                }
            }
            assertTrue(optionalApplied, "Expected 'Optional' segmented toggle to update summary and DCQL JSON")

            // Rename cred_1 -> mdl_primary and verify credential_sets auto-syncs cleanly
            val queryIdInputs = container.querySelectorAll("input[placeholder='Query ID']")
            var cred1Input: org.w3c.dom.HTMLInputElement? = null
            for (i in 0 until queryIdInputs.length) {
                val inp = queryIdInputs.item(i) as? org.w3c.dom.HTMLInputElement ?: continue
                if (inp.value == "cred_1") {
                    cred1Input = inp
                    break
                }
            }
            assertNotNull(cred1Input, "Expected Query ID input for cred_1")
            val cred1Dyn: dynamic = cred1Input
            val nextCredId = "mdl_primary"
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');" +
                    "d.set.call(cred1Dyn, nextCredId);" +
                    "cred1Dyn.dispatchEvent(new Event('input', { bubbles: true }));"
            )

            var renameSynced = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Optional: (mdl_primary AND cred_2) OR cred_2") &&
                    t.contains("\"mdl_primary\"") &&
                    !t.contains("⚠ cred_1")
                ) {
                    renameSynced = true
                    return@repeat
                }
            }
            assertTrue(renameSynced, "Renaming cred_1 must propagate to credential_sets and live JSON without dangling chips")

            // Add another OR option, move an option up, and remove an option
            val addOrOptionBtn = findButton(container) { it.textContent?.trim() == "+ Add OR Option" }
            assertNotNull(addOrOptionBtn)
            addOrOptionBtn.click()

            var thirdOptionAdded = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Option #3") &&
                    t.contains("Optional: (mdl_primary AND cred_2) OR cred_2 OR mdl_primary")
                ) {
                    thirdOptionAdded = true
                    return@repeat
                }
            }
            assertTrue(thirdOptionAdded, "Expected + Add OR Option to append Option #3")

            val moveOptUpBtn = findButton(container) { it.title == "Move option up" && !it.disabled }
            assertNotNull(moveOptUpBtn, "Expected enabled 'Move option up' button")
            moveOptUpBtn.click()

            var optionReordered = false
            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Optional: cred_2 OR (mdl_primary AND cred_2) OR mdl_primary")) {
                    optionReordered = true
                    return@repeat
                }
            }
            assertTrue(optionReordered, "Expected Move option up to reorder Option #2 before Option #1")

            val removeOptionBtn = findButton(container) { it.title == "Remove option" }
            assertNotNull(removeOptionBtn, "Expected 'Remove option' button")
            removeOptionBtn.click()

            var optionRemoved = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (!t.contains("Option #3") && t.contains("\"credential_sets\"")) {
                    optionRemoved = true
                    return@repeat
                }
            }
            assertTrue(optionRemoved, "Expected Remove option to shrink options back to 2 while keeping valid credential_sets")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
            if (origCredsDescriptor == null || origCredsDescriptor == undefined) {
                js("delete window.navigator.credentials")
            } else {
                js("Object.defineProperty(window.navigator, 'credentials', origCredsDescriptor)")
            }
        }
    }

    @Test
    fun testMultiKeyResponseEncryptionAndClientMetadata() = runTest {
        val fix = createFixture()
        val now = signedAt + 1.minutes
        val mdlQuery = OpenId4VpCredentialQueryDraft(
            id = "mdl",
            format = OpenId4VpCredentialFormat.MSO_MDOC,
            docType = DrivingLicense.MDL_DOCTYPE,
            keyBindingRequired = true,
            claims = listOf(
                OpenId4VpClaimDraft("given_name", listOf(DrivingLicense.MDL_NAMESPACE, "given_name")),
            ),
        )

        // 1. Default OpenID4VPClientMetadata advertises full runtime-supported algorithms
        val defaultDraft = OpenId4VpRequestDraft(
            credentials = listOf(mdlQuery),
            authMode = OpenId4VpRequestAuthMode.UNSIGNED,
        )
        val defaultEncPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        try {
            val defaultReq = buildOpenId4VpAuthorizationRequest(
                draft = defaultDraft,
                dcqlQuery = draftToDcqlQuery(defaultDraft),
                nonce = "nonce-default-cm",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyMaterial(defaultEncPriv.publicKey, "enc-1")
                ),
                signerIdentities = emptyList(),
                creationTime = now,
            )
            val cm = defaultReq.clientMetadata!!
            assertEquals(supportedOpenId4VpEncryptionAlgorithms(), cm.encryptedResponseEncValuesSupported)
            assertEquals(supportedOpenId4VpMdocCoseAlgorithms(), cm.vpFormatsSupported!!.msoMdoc!!.issuerAuthAlgValues)
            assertEquals(supportedOpenId4VpMdocCoseAlgorithms(), cm.vpFormatsSupported!!.msoMdoc!!.deviceAuthAlgValues)
            assertNull(cm.vpFormatsSupported!!.sdJwtVc)
            assertEquals(supportedOpenId4VpSdJwtJoseAlgorithms(), OpenId4VpClientMetadataDraft().sdJwtVc.sdJwtAlgValues)
            assertEquals("ES256 (-7)", formatCoseAlgorithmLabel(-7))
            assertEquals("ESP256 (-9)", formatCoseAlgorithmLabel(-9))
            assertEquals("EdDSA (-8)", formatCoseAlgorithmLabel(-8))
            assertEquals("Ed25519 (-19)", formatCoseAlgorithmLabel(-19))
            assertEquals("COSE (-999)", formatCoseAlgorithmLabel(-999))
        } finally {
            defaultEncPriv.close()
        }

        // 2. Multi-key ordering, fallback Key #2 decryption + SessionTranscript thumbprint binding (DC API + direct_post.jwt)
        val key1 = Crypto.createEcPrivateKey(EcCurve.X25519)
        val key2 = Crypto.createEcPrivateKey(EcCurve.P256)
        val signer = generateSelfSignedReaderKey(
            id = "mk-signer",
            label = "MultiKey Signer",
            algorithm = Algorithm.ESP256,
            subjectCn = "verifier.example.org",
            dnsName = "verifier.example.org",
        )
        val signerIdentity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(signer.certChain, signer.privateKey),
            clientId = "x509_san_dns:verifier.example.org",
        )
        try {
            val encKeySpecs = listOf(
                OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.X25519, "enc-x25519"),
                OpenId4VpResponseEncryptionKeyDraft("k2", EcCurve.P256, "enc-p256"),
            )
            val keyMaterials = listOf(
                OpenId4VpResponseEncryptionKeyMaterial(key1.publicKey, "enc-x25519"),
                OpenId4VpResponseEncryptionKeyMaterial(key2.publicKey, "enc-p256"),
            )
            val sessionKeys = listOf(
                OpenId4VpSessionEncryptionKey("k1", "enc-x25519", key1),
                OpenId4VpSessionEncryptionKey("k2", "enc-p256", key2),
            )
            val multiKeyDraft = OpenId4VpRequestDraft(
                credentials = listOf(mdlQuery),
                transportMode = OpenId4VpTransportMode.W3C_DC_API,
                authMode = OpenId4VpRequestAuthMode.SIGNED,
                encryptResponse = true,
                responseEncryptionKeys = encKeySpecs,
                clientMetadata = OpenId4VpClientMetadataDraft(
                    encryptedResponseEncValues = listOf("A256GCM", "A128GCM"),
                    autoScopeVpFormats = false,
                    includeMsoMdoc = true,
                    includeMsoMdocZk = false,
                    includeSdJwtVc = true,
                ),
                requireApv = true,
            )
            val dcql = draftToDcqlQuery(multiKeyDraft)

            // Duplicate kid must fail closed
            assertFailsWith<IllegalArgumentException> {
                buildOpenId4VpAuthorizationRequest(
                    draft = multiKeyDraft,
                    dcqlQuery = dcql,
                    nonce = "nonce-dup-kid",
                    state = null,
                    origin = origin,
                    responseUri = null,
                    responseEncryptionKeys = listOf(
                        OpenId4VpResponseEncryptionKeyMaterial(key1.publicKey, "dup-kid"),
                        OpenId4VpResponseEncryptionKeyMaterial(key2.publicKey, "dup-kid"),
                    ),
                    signerIdentities = listOf(signerIdentity),
                    creationTime = now,
                )
            }

            val dcApiReq = buildOpenId4VpAuthorizationRequest(
                draft = multiKeyDraft,
                dcqlQuery = dcql,
                nonce = "nonce-multikey-dcapi",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = keyMaterials,
                signerIdentities = listOf(signerIdentity),
                creationTime = now,
            )
            val jwks = dcApiReq.clientMetadata!!.jwks
            assertEquals(2, jwks.size)
            assertEquals("enc-x25519", jwks[0]["kid"]!!.jsonPrimitive.content)
            assertEquals("X25519", jwks[0]["crv"]!!.jsonPrimitive.content)
            assertEquals("enc-p256", jwks[1]["kid"]!!.jsonPrimitive.content)
            assertEquals("P-256", jwks[1]["crv"]!!.jsonPrimitive.content)
            // Multipaz's selectEncryptionKey() happens to return the first compatible key (an implementation detail, not normative ordering)
            assertEquals("enc-x25519", dcApiReq.clientMetadata!!.selectEncryptionKey().kid)

            // Wallet chooses Key #2 (P-256, kid=enc-p256) and binds SessionTranscript to Key #2
            val transcriptKey2 = dcApiReq.computeSessionTranscript(
                origin = origin,
                responseEncryptionKey = key2.publicKey,
            )
            val devRespKey2 = buildDeviceResponse(sessionTranscript = transcriptKey2, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val authRespKey2 = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", devRespKey2) },
                state = null,
            )
            val dcApiEncryptedToKey2 = authRespKey2.toEncryptedDcApiData(
                recipientPublicKey = key2.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = dcApiReq.nonce,
                kid = "enc-p256",
            )
            val dcApiRes = verifyOpenId4VpDcApiResponse(
                protocol = dcApiReq.dcApiProtocol,
                responseData = dcApiEncryptedToKey2,
                authorizationRequest = dcApiReq,
                origin = origin,
                responseEncryptionKeys = sessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.VERIFIED, dcApiRes.status, dcApiRes.errorMessage)
            assertTrue(dcApiRes.encryptionSummary.orEmpty().contains("kid=enc-p256"))
            assertTrue(dcApiRes.encryptionSummary.orEmpty().contains("crv=P-256"))
            assertEquals(true, dcApiRes.apvVerified)

            // Same test over direct_post.jwt URI scheme transport
            val dpDraft = multiKeyDraft.copy(
                transportMode = OpenId4VpTransportMode.URI_SCHEME,
                authMode = OpenId4VpRequestAuthMode.SIGNED,
            )
            val dpReq = buildOpenId4VpAuthorizationRequest(
                draft = dpDraft,
                dcqlQuery = dcql,
                nonce = "nonce-multikey-dp",
                state = "st-multikey-dp",
                origin = origin,
                responseUri = "https://verifier.example.org/api/openid4vp/s/mk1/response",
                responseEncryptionKeys = keyMaterials,
                signerIdentities = listOf(signerIdentity),
                creationTime = now,
            )
            val dpTranscriptKey2 = dpReq.computeSessionTranscript(
                origin = null,
                responseEncryptionKey = key2.publicKey,
            )
            val dpDevResp = buildDeviceResponse(sessionTranscript = dpTranscriptKey2, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val dpAuthResp = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", dpDevResp) },
                state = dpReq.state,
            )
            val dpEncryptedToKey2 = dpAuthResp.toEncryptedDirectPostParams(
                recipientPublicKey = key2.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = dpReq.nonce,
                kid = "enc-p256",
            )
            val dpRes = verifyOpenId4VpDirectPostResponse(
                params = dpEncryptedToKey2,
                authorizationRequest = dpReq,
                responseEncryptionKeys = sessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.VERIFIED, dpRes.status, dpRes.errorMessage)
            assertTrue(dpRes.encryptionSummary.orEmpty().contains("kid=enc-p256"))
            assertTrue(dpRes.encryptionSummary.orEmpty().contains("crv=P-256"))

            // Negative 1: JWE encrypted to Key #2, BUT mDL signed over Key #1's SessionTranscript -> FAILED
            val transcriptKey1 = dcApiReq.computeSessionTranscript(
                origin = origin,
                responseEncryptionKey = key1.publicKey,
            )
            val crossKeyDevResp = buildDeviceResponse(sessionTranscript = transcriptKey1, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val crossKeyEncrypted = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", crossKeyDevResp) },
                state = null,
            ).toEncryptedDcApiData(
                recipientPublicKey = key2.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = dcApiReq.nonce,
                kid = "enc-p256",
            )
            val crossKeyRes = verifyOpenId4VpDcApiResponse(
                protocol = dcApiReq.dcApiProtocol,
                responseData = crossKeyEncrypted,
                authorizationRequest = dcApiReq,
                origin = origin,
                responseEncryptionKeys = sessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, crossKeyRes.status)

            // Negative 2: forged/unknown JWE kid -> FAILED
            val unknownKidData = authRespKey2.toEncryptedDcApiData(
                recipientPublicKey = key2.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = dcApiReq.nonce,
                kid = "enc-unknown",
            )
            val unknownKidRes = verifyOpenId4VpDcApiResponse(
                protocol = dcApiReq.dcApiProtocol,
                responseData = unknownKidData,
                authorizationRequest = dcApiReq,
                origin = origin,
                responseEncryptionKeys = sessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, unknownKidRes.status)

            // Negative 3: JWE enc not in encrypted_response_enc_values_supported -> FAILED
            val restrictedEncDraft = multiKeyDraft.copy(
                clientMetadata = OpenId4VpClientMetadataDraft(encryptedResponseEncValues = listOf("A256GCM")),
            )
            val restrictedEncReq = buildOpenId4VpAuthorizationRequest(
                draft = restrictedEncDraft,
                dcqlQuery = dcql,
                nonce = "nonce-restricted-enc",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = keyMaterials,
                signerIdentities = listOf(signerIdentity),
                creationTime = now,
            )
            val restrictedTranscript = restrictedEncReq.computeSessionTranscript(
                origin = origin,
                responseEncryptionKey = key2.publicKey,
            )
            val restrictedDevResp = buildDeviceResponse(sessionTranscript = restrictedTranscript, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val disallowedEncData = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", restrictedDevResp) },
                state = null,
            ).toEncryptedDcApiData(
                recipientPublicKey = key2.publicKey,
                encAlgorithm = Algorithm.A128GCM,
                nonce = restrictedEncReq.nonce,
                kid = "enc-p256",
            )
            val disallowedEncRes = verifyOpenId4VpDcApiResponse(
                protocol = restrictedEncReq.dcApiProtocol,
                responseData = disallowedEncData,
                authorizationRequest = restrictedEncReq,
                origin = origin,
                responseEncryptionKeys = sessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, disallowedEncRes.status)

            // Negative 4: IssuerAuth algorithm disallowed by vp_formats_supported -> FAILED
            val es384OnlyDraft = multiKeyDraft.copy(
                clientMetadata = OpenId4VpClientMetadataDraft(
                    msoMdoc = OpenId4VpMdocFormatDraft(
                        issuerAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                        deviceAuthAlgValues = null,
                    ),
                ),
            )
            val es384OnlyReq = buildOpenId4VpAuthorizationRequest(
                draft = es384OnlyDraft,
                dcqlQuery = dcql,
                nonce = "nonce-es384-only",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = keyMaterials,
                signerIdentities = listOf(signerIdentity),
                creationTime = now,
            )
            val es384Transcript = es384OnlyReq.computeSessionTranscript(
                origin = origin,
                responseEncryptionKey = key2.publicKey,
            )
            val es384DevResp = buildDeviceResponse(sessionTranscript = es384Transcript, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val disallowedIssuerAlgData = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", es384DevResp) },
                state = null,
            ).toEncryptedDcApiData(
                recipientPublicKey = key2.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = es384OnlyReq.nonce,
                kid = "enc-p256",
            )
            val disallowedIssuerAlgRes = verifyOpenId4VpDcApiResponse(
                protocol = es384OnlyReq.dcApiProtocol,
                responseData = disallowedIssuerAlgData,
                authorizationRequest = es384OnlyReq,
                origin = origin,
                responseEncryptionKeys = sessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, disallowedIssuerAlgRes.status)

            // 3. Import & template round-trip preserves multi-key order/kids and custom clientMetadata
            val unsignedMultiReq = buildOpenId4VpAuthorizationRequest(
                draft = multiKeyDraft.copy(authMode = OpenId4VpRequestAuthMode.UNSIGNED),
                dcqlQuery = dcql,
                nonce = "nonce-import-roundtrip",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = keyMaterials,
                signerIdentities = emptyList(),
                creationTime = now,
            )
            val importedDraft = importOpenId4VpInputToDraft(unsignedMultiReq.toJsonString())
            assertEquals(listOf(EcCurve.X25519, EcCurve.P256), importedDraft.responseEncryptionKeys.map { it.curve })
            assertEquals(listOf("enc-x25519", "enc-p256"), importedDraft.responseEncryptionKeys.map { it.kid })
            assertEquals(listOf("A256GCM", "A128GCM"), importedDraft.clientMetadata.encryptedResponseEncValues)
            assertFalse(importedDraft.clientMetadata.autoScopeVpFormats)
            assertTrue(importedDraft.clientMetadata.includeMsoMdoc)
            assertFalse(importedDraft.clientMetadata.includeMsoMdocZk)
            assertTrue(importedDraft.clientMetadata.includeSdJwtVc)

            val encodedTpl = encodeOpenId4VpTemplateToBase64Url(es384OnlyDraft)
            val decodedTpl = decodeOpenId4VpTemplateFromBase64Url(encodedTpl)
            assertEquals(listOf(EcCurve.X25519, EcCurve.P256), decodedTpl.responseEncryptionKeys.map { it.curve })
            assertEquals(listOf("enc-x25519", "enc-p256"), decodedTpl.responseEncryptionKeys.map { it.kid })
            assertEquals(
                listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                decodedTpl.clientMetadata.msoMdoc.issuerAuthAlgValues,
            )
            assertNull(decodedTpl.clientMetadata.msoMdoc.deviceAuthAlgValues)

            // Legacy share template compatibility
            val legacyTpl = """{"v":1,"credentials":[],"responseEncryptionCurve":"P384","responseEncryptionEncAlg":"A128GCM"}"""
                .encodeToByteString()
                .toBase64Url()
            val decodedLegacy = decodeOpenId4VpTemplateFromBase64Url(legacyTpl)
            assertEquals(listOf(EcCurve.P384), decodedLegacy.responseEncryptionKeys.map { it.curve })
            assertEquals(listOf("A128GCM"), decodedLegacy.clientMetadata.encryptedResponseEncValues)
        } finally {
            key1.close()
            key2.close()
            signer.privateKey.close()
        }

        // 4. Keyless multi-key decryption (2 keyless P-256 keys; wallet picks #2; wrong APV still fails closed)
        val keylessA = Crypto.createEcPrivateKey(EcCurve.P256)
        val keylessB = Crypto.createEcPrivateKey(EcCurve.P256)
        val dpDeepSigner = generateSelfSignedReaderKey(
            id = "deep-dp-signer",
            label = "Deep DP Signer",
            algorithm = Algorithm.ESP256,
            subjectCn = "verifier.example.org",
            dnsName = "verifier.example.org",
        )
        val dpDeepIdentity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(dpDeepSigner.certChain, dpDeepSigner.privateKey),
            clientId = "x509_san_dns:verifier.example.org",
        )
        try {
            val keylessDraft = OpenId4VpRequestDraft(
                credentials = listOf(mdlQuery),
                transportMode = OpenId4VpTransportMode.W3C_DC_API,
                authMode = OpenId4VpRequestAuthMode.UNSIGNED,
                encryptResponse = true,
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyDraft("ka", EcCurve.P256, ""),
                    OpenId4VpResponseEncryptionKeyDraft("kb", EcCurve.P256, ""),
                ),
                requireApv = true,
            )
            val keylessReq = buildOpenId4VpAuthorizationRequest(
                draft = keylessDraft,
                dcqlQuery = draftToDcqlQuery(keylessDraft),
                nonce = "nonce-keyless-multi",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyMaterial(keylessA.publicKey, null),
                    OpenId4VpResponseEncryptionKeyMaterial(keylessB.publicKey, null),
                ),
                signerIdentities = emptyList(),
                creationTime = now,
            )
            val keylessSessionKeys = listOf(
                OpenId4VpSessionEncryptionKey("ka", null, keylessA),
                OpenId4VpSessionEncryptionKey("kb", null, keylessB),
            )
            val keylessTranscriptB = keylessReq.computeSessionTranscript(
                origin = origin,
                responseEncryptionKey = keylessB.publicKey,
            )
            val keylessDevResp = buildDeviceResponse(sessionTranscript = keylessTranscriptB, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val keylessAuthResp = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", keylessDevResp) },
                state = null,
            )
            val encryptedToB = keylessAuthResp.toEncryptedDcApiData(
                recipientPublicKey = keylessB.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = keylessReq.nonce,
                kid = null,
            )
            val keylessOk = verifyOpenId4VpDcApiResponse(
                protocol = keylessReq.dcApiProtocol,
                responseData = encryptedToB,
                authorizationRequest = keylessReq,
                origin = origin,
                responseEncryptionKeys = keylessSessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.VERIFIED, keylessOk.status, keylessOk.errorMessage)

            val wrongApvEncryptedToB = keylessAuthResp.toEncryptedDcApiData(
                recipientPublicKey = keylessB.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = "wrong-apv",
                kid = null,
            )
            val keylessBadApv = verifyOpenId4VpDcApiResponse(
                protocol = keylessReq.dcApiProtocol,
                responseData = wrongApvEncryptedToB,
                authorizationRequest = keylessReq,
                origin = origin,
                responseEncryptionKeys = keylessSessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, keylessBadApv.status)

            // Negative 5: deeply nested JWE protected header JSON must fail cleanly without stack overflow
            val deepHeaderJson = """{"alg":"ECDH-ES","enc":"A256GCM","extra":""" +
                "[".repeat(64) + "1" + "]".repeat(64) + "}"
            val deepJwe = "${deepHeaderJson.encodeToByteString().toBase64Url()}.e.i.c.t"
            val deepDcApiFail = verifyOpenId4VpDcApiResponse(
                protocol = keylessReq.dcApiProtocol,
                responseData = buildJsonObject { put("response", deepJwe) },
                authorizationRequest = keylessReq,
                origin = origin,
                responseEncryptionKeys = keylessSessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, deepDcApiFail.status)
            assertEquals("JWE (5 parts)", deepDcApiFail.encryptionSummary)

            // Negative 6: mismatched DC API protocol -> FAILED
            val mismatchedProtoFail = verifyOpenId4VpDcApiResponse(
                protocol = "openid4vp-v1-signed",
                responseData = encryptedToB,
                authorizationRequest = keylessReq,
                origin = origin,
                responseEncryptionKeys = keylessSessionKeys,
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, mismatchedProtoFail.status)

            // Also verify deeply nested JWE protected header fails cleanly on direct_post.jwt
            val directPostEncReq = buildOpenId4VpAuthorizationRequest(
                draft = keylessDraft.copy(
                    transportMode = OpenId4VpTransportMode.URI_SCHEME,
                    authMode = OpenId4VpRequestAuthMode.SIGNED,
                ),
                dcqlQuery = draftToDcqlQuery(keylessDraft),
                nonce = "nonce-deep-dp",
                state = "st-deep-dp",
                origin = origin,
                responseUri = "https://verifier.example.org/api/openid4vp/s/deepdp/response",
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyMaterial(keylessA.publicKey, null),
                ),
                signerIdentities = listOf(dpDeepIdentity),
                creationTime = now,
            )
            val deepDirectPostFail = verifyOpenId4VpDirectPostResponse(
                params = mapOf("response" to deepJwe),
                authorizationRequest = directPostEncReq,
                responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("ka", null, keylessA)),
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, deepDirectPostFail.status)
            assertEquals("JWE (5 parts)", deepDirectPostFail.encryptionSummary)

            // Null rawDcqlOverride in template JSON must stay null (not literal "null")
            val nullOverrideTpl = """{"v":1,"credentials":[],"rawDcqlOverride":null}"""
                .encodeToByteString()
                .toBase64Url()
            assertNull(decodeOpenId4VpTemplateFromBase64Url(nullOverrideTpl).rawDcqlOverride)

            // Algorithm allowlist order does not affect default status (OpenID4VP 1.0 treats them as unordered sets)
            val reorderedDefaultCm = OpenId4VpClientMetadataDraft(
                encryptedResponseEncValues = supportedOpenId4VpEncryptionAlgorithms().reversed(),
                msoMdoc = OpenId4VpMdocFormatDraft(
                    issuerAuthAlgValues = supportedOpenId4VpMdocCoseAlgorithms().reversed(),
                    deviceAuthAlgValues = supportedOpenId4VpMdocCoseAlgorithms().reversed(),
                ),
                sdJwtVc = OpenId4VpSdJwtFormatDraft(
                    sdJwtAlgValues = supportedOpenId4VpSdJwtJoseAlgorithms().reversed(),
                    kbJwtAlgValues = supportedOpenId4VpSdJwtJoseAlgorithms().reversed(),
                ),
            )
            assertTrue(
                isDefaultOpenId4VpClientMetadata(reorderedDefaultCm),
                "Reordered default algorithm allowlists must still be treated as default",
            )
            assertFalse(
                isDefaultOpenId4VpClientMetadata(
                    reorderedDefaultCm.copy(
                        msoMdoc = reorderedDefaultCm.msoMdoc.copy(issuerAuthAlgValues = null),
                    ),
                ),
                "Omitting issuerauth_alg_values must mark client_metadata as customized",
            )
            if (supportedOpenId4VpEncryptionAlgorithms().size > 1) {
                assertFalse(
                    isDefaultOpenId4VpClientMetadata(
                        reorderedDefaultCm.copy(
                            encryptedResponseEncValues = reorderedDefaultCm.encryptedResponseEncValues.drop(1),
                        ),
                    ),
                    "Dropping an enc algorithm must mark client_metadata as customized",
                )
            }
        } finally {
            keylessA.close()
            keylessB.close()
            dpDeepSigner.privateKey.close()
        }
    }

    @Test
    fun testTransportResponseKeysAndClientMetadataUi() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        fun findButton(root: org.w3c.dom.Element, predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean): org.w3c.dom.HTMLButtonElement? {
            val btns = root.querySelectorAll("button")
            for (i in 0 until btns.length) {
                val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (predicate(btn)) return btn
            }
            return null
        }

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val originalFetch = window.asDynamic().fetch
        val root = createRoot(container.unsafeCast<Element>())

        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            root.render(OpenId4VpVerifierComponent.create())

            // Pick US transportation mDL preset
            var usBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                val h3s = container.querySelectorAll("h3")
                for (i in 0 until h3s.length) {
                    val h3 = h3s.item(i) ?: continue
                    if (h3.textContent.orEmpty().contains("US transportation")) {
                        val cardBtn = h3.parentElement?.parentElement?.querySelector("button") as? org.w3c.dom.HTMLButtonElement
                        if (cardBtn != null) {
                            usBtn = cardBtn
                            break
                        }
                    }
                }
                if (usBtn != null) return@repeat
            }
            assertNotNull(usBtn, "Expected 'US transportation' catalog preset")
            usBtn!!.click()

            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Transport & Response Security")) return@repeat
            }

            // Switch live preview to Claims JSON
            val claimsJsonTab = findButton(container) { it.textContent?.trim() == "Claims JSON" }
            assertNotNull(claimsJsonTab)
            claimsJsonTab.click()

            var previewReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("\"dcql_query\"") && t.contains("\"client_metadata\"")) {
                    previewReady = true
                    return@repeat
                }
            }
            assertTrue(previewReady, "Expected Claims JSON preview with client_metadata")

            // Client Metadata disclosure starts collapsed with "Default (All Algs)"
            val initialText = container.textContent.orEmpty()
            assertTrue(initialText.contains("▶ Client Metadata (client_metadata)"))
            assertTrue(initialText.contains("Default (All Algs)"))
            assertFalse(
                initialText.contains("JWE Content Encryption (encrypted_response_enc_values_supported)"),
                "Client Metadata details must be hidden until disclosure triangle is expanded",
            )

            // Add a second response encryption key and verify UI + live jwks without misleading ordering controls
            val addKeyBtn = findButton(container) { it.textContent?.trim() == "+ Add Key" }
            assertNotNull(addKeyBtn, "Expected '+ Add Key' button")
            addKeyBtn.click()

            var secondKeyReady = false
            repeat(30) {
                awaitBrowserTick(50)
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                val fullText = container.textContent.orEmpty()
                if (fullText.contains("#2") &&
                    fullText.contains("key order has no normative preference") &&
                    preText.contains("\"enc-1\"") &&
                    preText.contains("\"enc-2\"")
                ) {
                    secondKeyReady = true
                    return@repeat
                }
            }
            assertTrue(secondKeyReady, "Expected #1 and #2 encryption keys in UI and live jwks")
            assertFalse(
                container.textContent.orEmpty().contains("Preferred"),
                "Response encryption keys UI must not display a misleading 'Preferred' badge",
            )
            assertNull(
                findButton(container) { it.title == "Move encryption key up" },
                "Response encryption keys UI must not expose up-ordering controls",
            )
            assertNull(
                findButton(container) { it.title == "Move encryption key down" },
                "Response encryption keys UI must not expose down-ordering controls",
            )

            // Remove the second response encryption key
            val removeKeyBtns = buildList {
                val btns = container.querySelectorAll("button")
                for (i in 0 until btns.length) {
                    val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                    if (btn.title == "Remove encryption key") add(btn)
                }
            }
            assertEquals(2, removeKeyBtns.size, "Expected remove button on each key when 2 keys are configured")
            removeKeyBtns.last().click()

            var secondKeyRemoved = false
            repeat(30) {
                awaitBrowserTick(50)
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (preText.contains("\"enc-1\"") &&
                    !preText.contains("\"enc-2\"") &&
                    findButton(container) { it.title == "Remove encryption key" } == null
                ) {
                    secondKeyRemoved = true
                    return@repeat
                }
            }
            assertTrue(secondKeyRemoved, "Removing second encryption key must remove enc-2 from jwks and hide remove buttons")

            // Expand Client Metadata disclosure
            val clientMetaToggle = findButton(container) {
                it.textContent.orEmpty().contains("Client Metadata (client_metadata)")
            }
            assertNotNull(clientMetaToggle)
            clientMetaToggle.click()

            var clientMetaExpanded = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("▼ Client Metadata (client_metadata)") &&
                    t.contains("JWE Content Encryption (encrypted_response_enc_values_supported)") &&
                    t.contains("✓ A256GCM") &&
                    t.contains("✓ A128GCM")
                ) {
                    clientMetaExpanded = true
                    return@repeat
                }
            }
            assertTrue(clientMetaExpanded, "Expanding Client Metadata disclosure must show all supported enc chips checked")

            // Toggle off A256GCM -> badge updates to Customized and preview removes A256GCM
            val toggleA256GcmBtn = findButton(container) {
                it.title == "Toggle JWE content encryption algorithm A256GCM"
            }
            assertNotNull(toggleA256GcmBtn)
            toggleA256GcmBtn.click()

            var a256Removed = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (t.contains("Customized") && !t.contains("✓ A256GCM") && !preText.contains("\"A256GCM\"")) {
                    a256Removed = true
                    return@repeat
                }
            }
            assertTrue(a256Removed, "Toggling off A256GCM must mark metadata Customized and remove A256GCM from preview")

            // Expand mso_mdoc and omit issuerauth_alg_values
            val mdocToggleBtn = findButton(container) { it.textContent?.trim() == "▶ mso_mdoc" }
            assertNotNull(mdocToggleBtn, "Expected '▶ mso_mdoc' disclosure button")
            mdocToggleBtn.click()

            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("issuerauth_alg_values")) return@repeat
            }
            val omitIssuerBtn = findButton(container) { it.textContent?.trim() == "Omit (any)" }
            assertNotNull(omitIssuerBtn, "Expected 'Omit (any)' button for issuerauth_alg_values")
            omitIssuerBtn.click()

            var issuerOmitted = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (t.contains("issuerauth_alg_values (any / omitted)") && !preText.contains("\"issuerauth_alg_values\"")) {
                    issuerOmitted = true
                    return@repeat
                }
            }
            assertTrue(issuerOmitted, "Omit (any) must omit issuerauth_alg_values from client_metadata.vp_formats_supported")

            // Reset to Full Defaults
            val resetBtn = findButton(container) { it.textContent?.trim() == "Reset to Full Defaults" }
            assertNotNull(resetBtn, "Expected 'Reset to Full Defaults' button")
            resetBtn.click()

            var resetDone = false
            repeat(30) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (t.contains("Default (All Algs)") &&
                    !t.contains("Customized") &&
                    preText.contains("\"A256GCM\"") &&
                    preText.contains("\"issuerauth_alg_values\"")
                ) {
                    resetDone = true
                    return@repeat
                }
            }
            assertTrue(resetDone, "Reset to Full Defaults must restore all supported algorithms")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun testDocTypeScopedTrustAndJweDecryptionStatusAndImageSafety() = runTest {
        val fix = createFixture()
        val now = Clock.System.now()
        val encPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val sdKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerKey = generateSelfSignedReaderKey(
            id = "reader-dp",
            label = "DP Reader",
            algorithm = Algorithm.ESP256,
            dnsName = "verifier.example.org",
        )
        val signerIdentity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(readerKey.certChain, readerKey.privateKey),
            clientId = "x509_san_dns:verifier.example.org",
        )

        try {
            val mdlQuery = OpenId4VpCredentialQueryDraft(
                id = "mdl",
                format = OpenId4VpCredentialFormat.MSO_MDOC,
                docType = DrivingLicense.MDL_DOCTYPE,
                claims = listOf(OpenId4VpClaimDraft("given_name", listOf(DrivingLicense.MDL_NAMESPACE, "given_name"))),
            )
            val pidQuery = OpenId4VpCredentialQueryDraft(
                id = "pid",
                format = OpenId4VpCredentialFormat.DC_SD_JWT,
                vctValues = listOf(EUPersonalID.EUPID_VCT),
                keyBindingRequired = true,
                claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
            )
            val draft = OpenId4VpRequestDraft(
                credentials = listOf(mdlQuery, pidQuery),
                transportMode = OpenId4VpTransportMode.W3C_DC_API,
                authMode = OpenId4VpRequestAuthMode.UNSIGNED,
                encryptResponse = true,
                responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, "enc-1")),
            )
            val req = buildOpenId4VpAuthorizationRequest(
                draft = draft,
                dcqlQuery = draftToDcqlQuery(draft),
                nonce = "nonce-doctype-trust",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyMaterial(encPriv.publicKey, "enc-1")),
                signerIdentities = emptyList(),
                creationTime = now,
            )

            val issuedSdJwt = SdJwt.create(
                issuerKey = fix.dsKey,
                kbKey = sdKey.publicKey,
                claims = buildJsonObject { put("given_name", "Erika") },
                nonSdClaims = buildJsonObject {
                    put("iss", "https://issuer.example")
                    put("vct", EUPersonalID.EUPID_VCT)
                },
                creationTime = now - 1.minutes,
                expiresIn = 10.days,
            )
            val transcript = req.computeSessionTranscript(origin = origin)
            val devResp = buildDeviceResponse(sessionTranscript = transcript, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val kbSdJwt = issuedSdJwt.present(
                signingKey = AsymmetricKey.anonymous(sdKey, Algorithm.ESP256),
                nonce = req.nonce,
                audience = "origin:$origin",
                creationTime = now,
            )
            val dcApiData = AuthorizationResponse.Success(
                vpToken = buildVpToken {
                    addDeviceResponse("mdl", devResp)
                    addSdJwtKb("pid", kbSdJwt)
                },
                state = null,
            ).toEncryptedDcApiData(authorizationRequest = req)

            val recordedDocTypes = mutableListOf<String?>()
            val mdlOnlyTrustManager = object : TrustManagerInterface {
                override val identifier: String = "recording-mdl-only"
                override suspend fun getTrustPoints(): List<TrustPoint> = fix.trustManager.getTrustPoints()
                override suspend fun verify(
                    chain: List<X509Cert>,
                    atTime: Instant,
                    validateCaValidity: Boolean,
                    docType: String?,
                ): TrustResult {
                    recordedDocTypes += docType
                    return if (docType == DrivingLicense.MDL_DOCTYPE) {
                        fix.trustManager.verify(chain, atTime, validateCaValidity, docType)
                    } else {
                        TrustResult(
                            isTrusted = false,
                            error = IllegalStateException("Unauthorized docType '$docType'"),
                        )
                    }
                }
            }

            val scopedRes = verifyOpenId4VpDcApiResponse(
                protocol = req.dcApiProtocol,
                responseData = dcApiData,
                authorizationRequest = req,
                origin = origin,
                responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("k1", "enc-1", encPriv)),
                requireApv = true,
                trustManager = mdlOnlyTrustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(listOf<String?>(DrivingLicense.MDL_DOCTYPE, EUPersonalID.EUPID_VCT), recordedDocTypes)
            assertEquals(OpenId4VpVerificationStatus.WARNING, scopedRes.status, scopedRes.errorMessage)
            assertTrue(scopedRes.verifiedPresentations[0].trustResult?.isTrusted == true, "Expected mDL presentation to be trusted")
            assertFalse(scopedRes.verifiedPresentations[1].trustResult?.isTrusted == true, "Expected PID presentation to be rejected for docType")
            assertTrue(scopedRes.wasEncrypted, "Expected wasEncrypted=true on scopedRes")
            assertTrue(scopedRes.jweDecrypted, "Expected jweDecrypted=true on scopedRes")
            assertEquals(true, scopedRes.apvVerified)
            assertTrue(scopedRes.decryptedPayloadText.orEmpty().contains("\"vp_token\""), "Expected decryptedPayloadText to contain vp_token")

            // Wrong key / unknown kid failure must set wasEncrypted=true, jweDecrypted=false, decryptedPayloadText=null
            val unknownKidData = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", devResp) },
                state = null,
            ).toEncryptedDcApiData(
                recipientPublicKey = encPriv.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = req.nonce,
                kid = "enc-wrong",
            )
            val failedDecryptRes = verifyOpenId4VpDcApiResponse(
                protocol = req.dcApiProtocol,
                responseData = unknownKidData,
                authorizationRequest = req,
                origin = origin,
                responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("k1", "enc-1", encPriv)),
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, failedDecryptRes.status)
            assertTrue(failedDecryptRes.wasEncrypted)
            assertFalse(failedDecryptRes.jweDecrypted)
            assertNull(failedDecryptRes.decryptedPayloadText)
            assertEquals(false, failedDecryptRes.apvVerified)

            // Downstream state mismatch AFTER successful JWE decryption still reports jweDecrypted=true & decryptedPayloadText
            val dpDraft = OpenId4VpRequestDraft(
                credentials = listOf(mdlQuery),
                transportMode = OpenId4VpTransportMode.URI_SCHEME,
                authMode = OpenId4VpRequestAuthMode.SIGNED,
                encryptResponse = true,
                responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, "enc-1")),
            )
            val dpReq = buildOpenId4VpAuthorizationRequest(
                draft = dpDraft,
                dcqlQuery = draftToDcqlQuery(dpDraft),
                nonce = "nonce-dp-state-fail",
                state = "expected-state",
                origin = origin,
                responseUri = "https://verifier.example.org/api/openid4vp/s/dpstate/response",
                responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyMaterial(encPriv.publicKey, "enc-1")),
                signerIdentities = listOf(signerIdentity),
                creationTime = now,
            )
            val dpTranscript = dpReq.computeSessionTranscript(origin = null)
            val dpDevResp = buildDeviceResponse(sessionTranscript = dpTranscript, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val dpBadStateParams = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", dpDevResp) },
                state = "wrong-state",
            ).toEncryptedDirectPostParams(
                recipientPublicKey = encPriv.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = dpReq.nonce,
                kid = "enc-1",
            )
            val trace = buildOpenId4VpNegotiationTrace(
                requestPassingMode = "request_uri (POST)",
                walletNonce = "wn-abc",
                walletMetadataRaw = """{"vp_formats_supported":{"mso_mdoc":{}}}""",
                events = listOf("Received request_uri POST"),
            )
            val dpBadStateRes = verifyOpenId4VpDirectPostResponse(
                params = dpBadStateParams,
                authorizationRequest = dpReq,
                responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("k1", "enc-1", encPriv)),
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
                negotiationTrace = trace,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, dpBadStateRes.status)
            assertTrue(dpBadStateRes.wasEncrypted, "Expected wasEncrypted=true on dpBadStateRes")
            assertTrue(dpBadStateRes.jweDecrypted, "Expected jweDecrypted=true after JWE decrypt even when state mismatches: ${dpBadStateRes.errorMessage}")
            assertEquals(true, dpBadStateRes.apvVerified)
            assertEquals(false, dpBadStateRes.stateVerified)
            assertTrue(dpBadStateRes.decryptedPayloadText.orEmpty().contains("\"vp_token\""), "Expected decryptedPayloadText on dpBadStateRes")
            assertTrue(dpBadStateRes.negotiationTrace?.walletMetadataPretty.orEmpty().contains("vp_formats_supported"), "Expected pretty wallet_metadata on dpBadStateRes")

            // Unexpected state in encrypted direct_post.jwt when request omitted state -> FAILED, jweDecrypted=true, stateVerified=false
            val noStateDpReq = buildOpenId4VpAuthorizationRequest(
                draft = dpDraft.copy(includeState = false),
                dcqlQuery = draftToDcqlQuery(dpDraft.copy(includeState = false)),
                nonce = "nonce-dp-unexpected-state",
                state = null,
                origin = origin,
                responseUri = "https://verifier.example.org/api/openid4vp/s/dpnostate/response",
                responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyMaterial(encPriv.publicKey, "enc-1")),
                signerIdentities = listOf(signerIdentity),
                creationTime = now,
            )
            val noStateDpTranscript = noStateDpReq.computeSessionTranscript(origin = null)
            val noStateDpDevResp = buildDeviceResponse(sessionTranscript = noStateDpTranscript, status = DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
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
            val unexpectedStateParams = AuthorizationResponse.Success(
                vpToken = buildVpToken { addDeviceResponse("mdl", noStateDpDevResp) },
                state = "injected-state",
            ).toEncryptedDirectPostParams(
                recipientPublicKey = encPriv.publicKey,
                encAlgorithm = Algorithm.A256GCM,
                nonce = noStateDpReq.nonce,
                kid = "enc-1",
            )
            val unexpectedStateRes = verifyOpenId4VpDirectPostResponse(
                params = unexpectedStateParams,
                authorizationRequest = noStateDpReq,
                responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("k1", "enc-1", encPriv)),
                requireApv = true,
                trustManager = fix.trustManager,
                documentTypeRepository = fix.docTypeRepo,
                atTime = now,
            )
            assertEquals(OpenId4VpVerificationStatus.FAILED, unexpectedStateRes.status)
            assertTrue(unexpectedStateRes.jweDecrypted, "Expected jweDecrypted=true when unexpected state rejects response")
            assertEquals(false, unexpectedStateRes.stateVerified)
            assertTrue(unexpectedStateRes.errorMessage.orEmpty().contains("Unexpected 'state'"))

            // Safe raster image decoding: accept PNG/JPEG/GIF/WebP; reject SVG/HTML/non-image
            val minPng = ByteString(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
            val minJpeg = ByteString(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00, 0x10)
            val minGif = "GIF89a123456".encodeToByteString()
            val minWebp = "RIFF1234WEBP".encodeToByteString()
            assertTrue(decodeSafeRasterImageDataUri(minPng.toBase64()).orEmpty().startsWith("data:image/png;base64,"))
            assertTrue(decodeSafeRasterImageDataUri(minPng.toBase64Url()).orEmpty().startsWith("data:image/png;base64,"))
            assertTrue(decodeSafeRasterImageDataUri("data:image/png;base64,${minPng.toBase64()}").orEmpty().startsWith("data:image/png;base64,"))
            assertTrue(decodeSafeRasterImageDataUri(minJpeg.toBase64()).orEmpty().startsWith("data:image/jpeg;base64,"))
            assertTrue(decodeSafeRasterImageDataUri(minGif.toBase64()).orEmpty().startsWith("data:image/gif;base64,"))
            assertTrue(decodeSafeRasterImageDataUri(minWebp.toBase64()).orEmpty().startsWith("data:image/webp;base64,"))

            assertNull(decodeSafeRasterImageDataUri("data:image/svg+xml;base64," + "<svg></svg>".encodeToByteString().toBase64()))
            assertNull(decodeSafeRasterImageDataUri("data:text/html;base64," + "<script>1</script>".encodeToByteString().toBase64()))
            assertNull(decodeSafeRasterImageDataUri("plain non image string"))
            assertNull(decodeSafeRasterImageDataUri("<html>not a raster image</html>".encodeToByteString().toBase64()))

            // Negotiation trace handles deeply nested wallet_metadata fail-safe without throwing
            val deepTrace = buildOpenId4VpNegotiationTrace(
                requestPassingMode = "request_uri (POST)",
                walletNonce = "wn-deep",
                walletMetadataRaw = """{"nested":""" + "[".repeat(64) + "1" + "]".repeat(64) + "}",
                events = listOf("Received request_uri POST"),
            )
            assertEquals("wn-deep", deepTrace.walletNonce)
            assertNull(deepTrace.walletMetadataPretty)
        } finally {
            encPriv.close()
            sdKey.close()
            readerKey.privateKey.close()
        }
    }

    @Test
    fun testClaimValuesTrustedAuthoritiesAndAdvancedRequestParams() = runTest {
        val fix = createFixture()
        val now = Clock.System.now()
        val encPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerKey = generateSelfSignedReaderKey(
            id = "reader-adv",
            label = "Adv Reader",
            algorithm = Algorithm.ESP256,
            dnsName = "verifier.example.org",
        )
        val signerIdentity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(readerKey.certChain, readerKey.privateKey),
            clientId = "x509_san_dns:verifier.example.org",
        )
        val sampleAki = ByteString(10, 20, 30, 40, 50, 60, 70, 80).toBase64Url()

        try {
            val draft = OpenId4VpRequestDraft(
                credentials = listOf(
                    OpenId4VpCredentialQueryDraft(
                        id = "mdl",
                        format = OpenId4VpCredentialFormat.MSO_MDOC,
                        docType = DrivingLicense.MDL_DOCTYPE,
                        claims = listOf(
                            OpenId4VpClaimDraft(
                                id = "issuing_country",
                                path = listOf(DrivingLicense.MDL_NAMESPACE, "issuing_country"),
                                values = listOf(JsonPrimitive("US"), JsonPrimitive("CA")),
                            ),
                            OpenId4VpClaimDraft(
                                id = "age_over_18",
                                path = listOf(DrivingLicense.MDL_NAMESPACE, "age_over_18"),
                                values = listOf(JsonPrimitive(true)),
                            ),
                        ),
                        trustedAuthorityAkis = listOf(sampleAki),
                    ),
                    OpenId4VpCredentialQueryDraft(
                        id = "pid",
                        format = OpenId4VpCredentialFormat.DC_SD_JWT,
                        vctValues = listOf(EUPersonalID.EUPID_VCT),
                        claims = listOf(
                            OpenId4VpClaimDraft(
                                id = "age",
                                path = listOf("age"),
                                values = listOf(JsonPrimitive(21)),
                            ),
                        ),
                    ),
                ),
                transportMode = OpenId4VpTransportMode.W3C_DC_API,
                authMode = OpenId4VpRequestAuthMode.SIGNED,
                encryptResponse = true,
                responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, "enc-1")),
                includeExpiration = true,
                expiresInSeconds = 120,
                audience = "https://wallet.custom.example",
                expectedOrigins = listOf("https://app.example.org", "https://alt.example.org"),
                additionalClaims = mapOf(
                    "verifier_info" to buildJsonArray {
                        addJsonObject { put("format", "registration_cert") }
                    },
                ),
            )

            assertFalse(isDefaultOpenId4VpAdvancedRequestParams(draft))
            val dcql = draftToDcqlQuery(draft)
            val dcqlJson = dcql.toJson()
            val roundTrippedDcqlDraft = dcqlQueryToDraft(dcql)
            assertEquals(
                listOf(JsonPrimitive("US"), JsonPrimitive("CA")),
                roundTrippedDcqlDraft.credentials[0].claims[0].values,
            )
            assertEquals(listOf(JsonPrimitive(true)), roundTrippedDcqlDraft.credentials[0].claims[1].values)
            assertEquals(listOf(sampleAki), roundTrippedDcqlDraft.credentials[0].trustedAuthorityAkis)
            assertEquals(listOf(JsonPrimitive(21)), roundTrippedDcqlDraft.credentials[1].claims[0].values)

            val builtReq = buildOpenId4VpAuthorizationRequest(
                draft = draft,
                dcqlQuery = dcql,
                nonce = "nonce-adv-1",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyMaterial(encPriv.publicKey, "enc-1")),
                signerIdentities = listOf(signerIdentity),
                creationTime = now,
            )
            assertEquals(listOf("https://app.example.org", "https://alt.example.org"), builtReq.expectedOrigins)
            assertEquals(listOf("https://wallet.custom.example"), builtReq.audience)
            assertEquals(120L, (builtReq.expiresAt!! - builtReq.issuedAt!!).inWholeSeconds)
            assertTrue(builtReq.additionalClaims.containsKey("verifier_info"))

            // includeExpiration = false omits exp
            val noExpReq = buildOpenId4VpAuthorizationRequest(
                draft = draft.copy(includeExpiration = false),
                dcqlQuery = dcql,
                nonce = "nonce-adv-noexp",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyMaterial(encPriv.publicKey, "enc-1")),
                signerIdentities = listOf(signerIdentity),
                creationTime = now,
            )
            assertNull(noExpReq.expiresAt)

            // Import from signed Request JWT preserves advanced params, values, and trusted_authorities
            val importedDraft = importOpenId4VpInputToDraft(builtReq.requestJwt!!, defaultKeyRef = "builtin:p384")
            assertEquals(120, importedDraft.expiresInSeconds)
            assertEquals("https://wallet.custom.example", importedDraft.audience)
            assertEquals(listOf("https://app.example.org", "https://alt.example.org"), importedDraft.expectedOrigins)
            assertTrue(importedDraft.additionalClaims.containsKey("verifier_info"))
            assertEquals(listOf(sampleAki), importedDraft.credentials[0].trustedAuthorityAkis)
            assertEquals(
                listOf(JsonPrimitive("US"), JsonPrimitive("CA")),
                importedDraft.credentials[0].claims[0].values,
            )

            // #template= round-trip preserves all new fields, and legacy templates use safe defaults
            val encodedTpl = encodeOpenId4VpTemplateToBase64Url(draft)
            val decodedTpl = decodeOpenId4VpTemplateFromBase64Url(encodedTpl)
            assertEquals(draft.includeExpiration, decodedTpl.includeExpiration)
            assertEquals(120, decodedTpl.expiresInSeconds)
            assertEquals("https://wallet.custom.example", decodedTpl.audience)
            assertEquals(draft.expectedOrigins, decodedTpl.expectedOrigins)
            assertEquals(draft.additionalClaims, decodedTpl.additionalClaims)
            assertEquals(draft.credentials[0].claims[0].values, decodedTpl.credentials[0].claims[0].values)

            val legacyTpl = """{"v":1,"credentials":[]}""".encodeToByteString().toBase64Url()
            val legacyDecoded = decodeOpenId4VpTemplateFromBase64Url(legacyTpl)
            assertTrue(isDefaultOpenId4VpAdvancedRequestParams(legacyDecoded))

            // Helper & negative checks
            assertEquals(JsonPrimitive("US"), parseOpenId4VpClaimValue("US", "string"))
            assertEquals(JsonPrimitive(true), parseOpenId4VpClaimValue("true", "boolean"))
            assertEquals(JsonPrimitive(42L), parseOpenId4VpClaimValue("42", "number"))
            assertEquals(sampleAki, validateBase64UrlAki(" $sampleAki "))
            assertTrue(parseOpenId4VpAdditionalClaimValue("""{"k":[1,2]}""") is JsonObject)

            assertFailsWith<IllegalArgumentException> { parseOpenId4VpClaimValue("", "string") }
            assertFailsWith<IllegalArgumentException> { parseOpenId4VpClaimValue("maybe", "boolean") }
            assertFailsWith<IllegalArgumentException> { parseOpenId4VpClaimValue("NaN", "number") }
            assertFailsWith<IllegalArgumentException> { validateBase64UrlAki("invalid==") }
            assertFailsWith<IllegalArgumentException> { validateBase64UrlAki("") }

            for (badClaim in listOf("redirect_uri", "nonce", "dcql_query")) {
                assertFailsWith<IllegalArgumentException> {
                    buildOpenId4VpAuthorizationRequest(
                        draft = draft.copy(additionalClaims = mapOf(badClaim to JsonPrimitive("bad"))),
                        dcqlQuery = dcql,
                        nonce = "nonce-bad",
                        state = null,
                        origin = origin,
                        responseUri = null,
                        responseEncryptionKeys = listOf(OpenId4VpResponseEncryptionKeyMaterial(encPriv.publicKey, "enc-1")),
                        signerIdentities = listOf(signerIdentity),
                        creationTime = now,
                    )
                }
            }

            val badNullValuesTpl = """{"v":1,"credentials":[{"id":"c1","format":"MSO_MDOC","docType":"org.iso.18013.5.1.mDL","claims":[{"id":"x","path":["ns","el"],"values":[null]}]}]}"""
                .encodeToByteString().toBase64Url()
            assertFailsWith<IllegalArgumentException> { decodeOpenId4VpTemplateFromBase64Url(badNullValuesTpl) }

            val badStdClaimTpl = """{"v":1,"credentials":[],"additionalClaims":{"nonce":"injected"}}"""
                .encodeToByteString().toBase64Url()
            assertFailsWith<IllegalArgumentException> { decodeOpenId4VpTemplateFromBase64Url(badStdClaimTpl) }
        } finally {
            encPriv.close()
            readerKey.privateKey.close()
        }
    }

    @Test
    fun testNewWorkbenchAndResultViewerUi() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        fun findButton(root: org.w3c.dom.Element, predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean): org.w3c.dom.HTMLButtonElement? {
            val btns = root.querySelectorAll("button")
            for (i in 0 until btns.length) {
                val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (predicate(btn)) return btn
            }
            return null
        }

        fun setControlledInput(input: org.w3c.dom.HTMLInputElement, newVal: String) {
            val inpDyn: dynamic = input
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');" +
                    "d.set.call(inpDyn, newVal);" +
                    "inpDyn.dispatchEvent(new Event('input', { bubbles: true }));" +
                    "inpDyn.dispatchEvent(new Event('change', { bubbles: true }));"
            )
        }

        fun setControlledSelect(select: org.w3c.dom.HTMLSelectElement, newVal: String) {
            val selDyn: dynamic = select
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');" +
                    "d.set.call(selDyn, newVal);" +
                    "selDyn.dispatchEvent(new Event('change', { bubbles: true }));"
            )
        }

        // Part A: Workbench & Preview UI (claims[].values, trusted_authorities, Advanced Request Parameters)
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val originalFetch = window.asDynamic().fetch
        val root = createRoot(container.unsafeCast<Element>())

        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            root.render(OpenId4VpVerifierComponent.create())

            // Pick US transportation preset
            var usBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                val h3s = container.querySelectorAll("h3")
                for (i in 0 until h3s.length) {
                    val h3 = h3s.item(i) ?: continue
                    if (h3.textContent.orEmpty().contains("US transportation")) {
                        val cardBtn = h3.parentElement?.parentElement?.querySelector("button") as? org.w3c.dom.HTMLButtonElement
                        if (cardBtn != null) {
                            usBtn = cardBtn
                            break
                        }
                    }
                }
                if (usBtn != null) return@repeat
            }
            assertNotNull(usBtn, "Expected 'US transportation' preset")
            usBtn!!.click()

            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Transport & Response Security")) return@repeat
            }

            val claimsJsonTab = findButton(container) { it.textContent?.trim() == "Claims JSON" }
            assertNotNull(claimsJsonTab)
            claimsJsonTab.click()

            repeat(30) {
                awaitBrowserTick(50)
                if (container.querySelector("pre")?.textContent.orEmpty().contains("\"dcql_query\"")) return@repeat
            }

            // 1. Add boolean 'true' filter value on first claim
            val valuesBtn = findButton(container) { it.textContent?.trim() == "+ Values" }
            assertNotNull(valuesBtn, "Expected '+ Values' toggle button on claim row")
            valuesBtn.click()

            var typeSelect: org.w3c.dom.HTMLSelectElement? = null
            repeat(20) {
                awaitBrowserTick(50)
                val sel = container.querySelector("select[title='Claim filter value type']") as? org.w3c.dom.HTMLSelectElement
                if (sel != null) {
                    typeSelect = sel
                    return@repeat
                }
            }
            assertNotNull(typeSelect)
            setControlledSelect(typeSelect!!, "boolean")

            repeat(20) {
                awaitBrowserTick(50)
                if (findButton(container) { it.textContent?.trim() == "+ Add Value" } != null) return@repeat
            }
            val addValueBtn = findButton(container) { it.textContent?.trim() == "+ Add Value" }
            assertNotNull(addValueBtn)
            addValueBtn.click()

            var claimValuesRendered = false
            repeat(30) {
                awaitBrowserTick(50)
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (preText.contains("\"values\"") && preText.contains("true")) {
                    claimValuesRendered = true
                    return@repeat
                }
            }
            assertTrue(claimValuesRendered, "Expected claims[].values with true in Claims JSON preview")

            // 2. Expand Trusted Authorities and add valid base64url AKI
            val trustedAuthToggle = findButton(container) {
                it.textContent.orEmpty().contains("Trusted Authorities (trusted_authorities)")
            }
            assertNotNull(trustedAuthToggle)
            trustedAuthToggle.click()

            var akiInput: org.w3c.dom.HTMLInputElement? = null
            repeat(20) {
                awaitBrowserTick(50)
                val inp = container.querySelector("input[title='Base64url trusted authority AKI']") as? org.w3c.dom.HTMLInputElement
                if (inp != null) {
                    akiInput = inp
                    return@repeat
                }
            }
            assertNotNull(akiInput)
            val testAki = ByteString(1, 2, 3, 4, 5, 6).toBase64Url()
            setControlledInput(akiInput!!, testAki)
            awaitBrowserTick(50)

            val addAkiBtn = findButton(container) { it.textContent?.trim() == "+ Add AKI" }
            assertNotNull(addAkiBtn)
            addAkiBtn.click()

            var akiRendered = false
            repeat(30) {
                awaitBrowserTick(50)
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (preText.contains("\"trusted_authorities\"") && preText.contains(testAki)) {
                    akiRendered = true
                    return@repeat
                }
            }
            assertTrue(akiRendered, "Expected trusted_authorities with AKI in Claims JSON preview")

            // 3. Expand Advanced Request Parameters, add expected_origin + additional claim, then reset
            val advToggle = findButton(container) {
                it.textContent.orEmpty().contains("Advanced Request Parameters")
            }
            assertNotNull(advToggle)
            advToggle.click()

            var originInput: org.w3c.dom.HTMLInputElement? = null
            repeat(20) {
                awaitBrowserTick(50)
                val inp = container.querySelector("input[title='Expected caller origin for signed DC API requests']") as? org.w3c.dom.HTMLInputElement
                if (inp != null) {
                    originInput = inp
                    return@repeat
                }
            }
            assertNotNull(originInput)
            setControlledInput(originInput!!, "https://custom.origin.example")
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "+ Add Origin" }!!.click()

            var originApplied = false
            repeat(30) {
                awaitBrowserTick(50)
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (preText.contains("\"expected_origins\"") && preText.contains("https://custom.origin.example")) {
                    originApplied = true
                    return@repeat
                }
            }
            assertTrue(originApplied, "Expected custom expected_origins to appear in Claims JSON preview before adding custom claim")

            val extraKeyInput = container.querySelector("input[title='Custom Request Object claim name']") as? org.w3c.dom.HTMLInputElement
            val extraValInput = container.querySelector("input[title='Custom Request Object claim JSON value']") as? org.w3c.dom.HTMLInputElement
            assertNotNull(extraKeyInput)
            assertNotNull(extraValInput)
            setControlledInput(extraKeyInput, "verifier_ext")
            setControlledInput(extraValInput, """{"mode":"strict"}""")
            awaitBrowserTick(50)
            findButton(container) { it.textContent?.trim() == "+ Add Claim" }!!.click()

            var advApplied = false
            repeat(30) {
                awaitBrowserTick(50)
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (preText.contains("\"expected_origins\"") &&
                    preText.contains("https://custom.origin.example") &&
                    preText.contains("\"verifier_ext\"")
                ) {
                    advApplied = true
                    return@repeat
                }
            }
            assertTrue(advApplied, "Expected expected_origins and verifier_ext in Claims JSON preview")

            val resetAdvBtn = findButton(container) { it.textContent?.trim() == "Reset to Defaults" }
            assertNotNull(resetAdvBtn)
            resetAdvBtn.click()

            var advReset = false
            repeat(30) {
                awaitBrowserTick(50)
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (!preText.contains("https://custom.origin.example") && !preText.contains("\"verifier_ext\"")) {
                    advReset = true
                    return@repeat
                }
            }
            assertTrue(advReset, "Reset to Defaults must clear custom origin and additional claim")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }

        // Part B: OpenId4VpResultViewerPanel rendering (failed JWE badge, SD-JWT portrait <img>,
        // expectedUpdate, RevocationStatus.StatusList without <a> link, decrypted JWE + wallet_metadata artifacts)
        val fix = createFixture()
        val now = Clock.System.now()
        val pngBytes = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D)
        val sdVp = JsonVerifiedPresentation(
            documentSignerCertChain = fix.dsKey.certChain,
            issuerSignedClaims = listOf(
                JsonClaim(
                    displayName = "Portrait",
                    attribute = null,
                    vct = EUPersonalID.EUPID_VCT,
                    claimPath = buildJsonArray { add("portrait") },
                    value = JsonPrimitive(ByteString(pngBytes).toBase64Url()),
                ),
                JsonClaim(
                    displayName = "Unsafe SVG",
                    attribute = null,
                    vct = EUPersonalID.EUPID_VCT,
                    claimPath = buildJsonArray { add("note") },
                    value = JsonPrimitive("data:image/svg+xml;base64," + "<svg></svg>".encodeToByteString().toBase64()),
                ),
            ),
            deviceSignedClaims = emptyList(),
            zkpUsed = false,
            validFrom = validFrom,
            validUntil = validUntil,
            signedAt = signedAt,
            expectedUpdate = validUntil,
            vct = EUPersonalID.EUPID_VCT,
            transactionResponses = null,
            vpTokenIdentifier = "pid",
            transactionData = emptyList(),
            revocationStatus = RevocationStatus.StatusList(
                idx = 42,
                uri = "https://status.example.org/list/1",
                certificate = null,
            ),
            keyBound = true,
        )

        val failedJweContainer = document.createElement("div")
        document.body!!.appendChild(failedJweContainer)
        val failedRoot = createRoot(failedJweContainer.unsafeCast<Element>())
        try {
            val failedJweResult = OpenId4VpVerificationResult(
                status = OpenId4VpVerificationStatus.FAILED,
                protocolLabel = "W3C Digital Credentials API (openid4vp-v1-unsigned)",
                responseModeWire = "dc_api.jwt",
                wasEncrypted = true,
                jweDecrypted = false,
                encryptionSummary = "alg=ECDH-ES, enc=A256GCM, kid=enc-wrong",
                apvVerified = false,
                stateVerified = null,
                rawResponseText = """{"response":"a.b.c.d.e"}""",
                errorMessage = "Unknown key",
                checkedAt = now,
                durationMs = 5,
            )
            failedRoot.render(
                OpenId4VpResultViewerPanel.create {
                    this.result = failedJweResult
                    this.hasTrustedIssuers = true
                    this.onOpenTrustedIssuers = {}
                    this.onOpenX509Inspector = {}
                    this.onBackToConfigure = {}
                }
            )
            var renderedFailed = false
            repeat(20) {
                awaitBrowserTick(50)
                val t = failedJweContainer.textContent.orEmpty()
                if (t.contains("JWE Decryption Failed") && !t.contains("JWE Decrypted")) {
                    renderedFailed = true
                    return@repeat
                }
            }
            assertTrue(renderedFailed, "Failed JWE verification must show 'JWE Decryption Failed', never 'JWE Decrypted'")
        } finally {
            failedRoot.unmount()
            failedJweContainer.remove()
        }

        val okContainer = document.createElement("div")
        document.body!!.appendChild(okContainer)
        val okRoot = createRoot(okContainer.unsafeCast<Element>())
        try {
            val okResult = OpenId4VpVerificationResult(
                status = OpenId4VpVerificationStatus.VERIFIED,
                protocolLabel = "URI Scheme (direct_post.jwt)",
                responseModeWire = "direct_post.jwt",
                wasEncrypted = true,
                jweDecrypted = true,
                encryptionSummary = "alg=ECDH-ES, enc=A256GCM, kid=enc-1",
                apvVerified = true,
                stateVerified = true,
                rawResponseText = """{"response":"a.b.c.d.e"}""",
                decryptedPayloadText = """{"vp_token":{"pid":["ey..."]},"state":"st1"}""",
                negotiationTrace = buildOpenId4VpNegotiationTrace(
                    requestPassingMode = "request_uri (POST)",
                    walletNonce = "wn-trace-1",
                    walletMetadataRaw = """{"vp_formats_supported":{"dc+sd-jwt":{}}}""",
                    events = listOf("Received request_uri POST"),
                ),
                verifiedPresentations = listOf(
                    OpenId4VpVerifiedCredentialResult(
                        credentialQueryId = "pid",
                        format = "dc+sd-jwt",
                        presentation = sdVp,
                        trustResult = TrustResult(isTrusted = true),
                        rawEncodedPresentation = "",
                        claimsVerified = true,
                        keyBound = true,
                        zkpUsed = false,
                    )
                ),
                checkedAt = now,
                durationMs = 12,
            )
            okRoot.render(
                OpenId4VpResultViewerPanel.create {
                    this.result = okResult
                    this.hasTrustedIssuers = true
                    this.onOpenTrustedIssuers = {}
                    this.onOpenX509Inspector = {}
                    this.onBackToConfigure = {}
                }
            )
            var renderedDecoded = false
            repeat(20) {
                awaitBrowserTick(50)
                val img = okContainer.querySelector("img") as? org.w3c.dom.HTMLImageElement
                val t = okContainer.textContent.orEmpty()
                if (img != null &&
                    img.src.startsWith("data:image/png;base64,") &&
                    t.contains("JWE Decrypted") &&
                    t.contains("wallet_nonce Bound") &&
                    t.contains("expectedUpdate=") &&
                    t.contains("Token Status List") &&
                    t.contains("idx=42") &&
                    t.contains("https://status.example.org/list/1")
                ) {
                    renderedDecoded = true
                    return@repeat
                }
            }
            assertTrue(renderedDecoded, "Result viewer must render SD-JWT portrait <img>, wallet_nonce badge, expectedUpdate, and StatusList")
            assertEquals(1, okContainer.querySelectorAll("img").length, "Only safe raster image should render as <img>, not SVG")
            assertNull(okContainer.querySelector("a"), "Status URI must render as plain text without clickable <a> links")

            val rawTab = findButton(okContainer) { it.textContent?.trim() == "Raw Response & Artifacts" }
            assertNotNull(rawTab)
            rawTab.click()

            var renderedArtifacts = false
            repeat(20) {
                awaitBrowserTick(50)
                val t = okContainer.textContent.orEmpty()
                if (t.contains("Decrypted JWE Payload JSON") &&
                    t.contains("request_uri POST Negotiation Trace") &&
                    t.contains("wn-trace-1") &&
                    t.contains("Wallet Metadata (wallet_metadata)") &&
                    t.contains("vp_formats_supported")
                ) {
                    renderedArtifacts = true
                    return@repeat
                }
            }
            assertTrue(renderedArtifacts, "Raw Artifacts tab must show decrypted JWE payload, negotiation trace, and wallet_metadata")
        } finally {
            okRoot.unmount()
            okContainer.remove()
        }
    }

    @Test
    fun testEditingCredentialIdPreservesInputFocusAndCardState() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        fun findButton(root: org.w3c.dom.Element, predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean): org.w3c.dom.HTMLButtonElement? {
            val btns = root.querySelectorAll("button")
            for (i in 0 until btns.length) {
                val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (predicate(btn)) return btn
            }
            return null
        }

        fun setControlledInput(input: org.w3c.dom.HTMLInputElement, newVal: String) {
            val inpDyn: dynamic = input
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');" +
                    "d.set.call(inpDyn, newVal);" +
                    "inpDyn.dispatchEvent(new Event('input', { bubbles: true }));" +
                    "inpDyn.dispatchEvent(new Event('change', { bubbles: true }));"
            )
        }

        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val originalFetch = window.asDynamic().fetch
        val root = createRoot(container.unsafeCast<Element>())

        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }

            root.render(OpenId4VpVerifierComponent.create())

            // Pick US transportation mDL preset
            var usBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(30) {
                awaitBrowserTick(50)
                val h3s = container.querySelectorAll("h3")
                for (i in 0 until h3s.length) {
                    val h3 = h3s.item(i) ?: continue
                    if (h3.textContent.orEmpty().contains("US transportation")) {
                        val cardBtn = h3.parentElement?.parentElement?.querySelector("button") as? org.w3c.dom.HTMLButtonElement
                        if (cardBtn != null) {
                            usBtn = cardBtn
                            break
                        }
                    }
                }
                if (usBtn != null) return@repeat
            }
            assertNotNull(usBtn, "Expected 'US transportation' preset")
            usBtn!!.click()

            repeat(30) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("Transport & Response Security")) return@repeat
            }

            val claimsJsonTab = findButton(container) { it.textContent?.trim() == "Claims JSON" }
            assertNotNull(claimsJsonTab)
            claimsJsonTab.click()

            repeat(30) {
                awaitBrowserTick(50)
                if (container.querySelector("pre")?.textContent.orEmpty().contains("\"dcql_query\"")) return@repeat
            }

            // Expand Trusted Authorities disclosure to verify per-card UI state also survives cred.id edits
            val trustedAuthToggle = findButton(container) {
                it.textContent.orEmpty().contains("Trusted Authorities (trusted_authorities)")
            }
            assertNotNull(trustedAuthToggle)
            trustedAuthToggle.click()

            repeat(20) {
                awaitBrowserTick(50)
                if (container.textContent.orEmpty().contains("▼ Trusted Authorities (trusted_authorities)")) return@repeat
            }

            val queryIdInput = container.querySelector("input[placeholder='Query ID']") as? org.w3c.dom.HTMLInputElement
            assertNotNull(queryIdInput, "Expected Credential Query ID input")
            queryIdInput.focus()
            assertTrue(document.activeElement === queryIdInput, "Expected Query ID input to hold initial focus")

            for (stepVal in listOf("m", "md", "mdl_custom")) {
                setControlledInput(queryIdInput, stepVal)
                awaitBrowserTick(50)
                assertTrue(
                    document.activeElement === queryIdInput,
                    "Editing credential Query ID to '$stepVal' must preserve DOM focus on the same input element",
                )
                assertEquals(stepVal, queryIdInput.value)
                assertTrue(
                    container.textContent.orEmpty().contains("▼ Trusted Authorities (trusted_authorities)"),
                    "Editing credential Query ID must not collapse Trusted Authorities section",
                )
            }

            var previewUpdated = false
            repeat(30) {
                awaitBrowserTick(50)
                val preText = container.querySelector("pre")?.textContent.orEmpty()
                if (preText.contains("\"id\": \"mdl_custom\"")) {
                    previewUpdated = true
                    return@repeat
                }
            }
            assertTrue(previewUpdated, "Expected updated Query ID 'mdl_custom' in live Claims JSON preview")
        } finally {
            root.unmount()
            container.remove()
            window.asDynamic().fetch = originalFetch
        }
    }

    @Test
    fun testUriSchemeRelayRequestInitValidatesInBrowserRequestConstructor() {
        val postHeaders = Headers().apply {
            set("Content-Type", "application/json")
            set("Authorization", "Bearer tok-post")
        }
        val postInit = buildOpenId4VpRelayRequestInit(
            method = "POST",
            headers = postHeaders,
            body = """{"mode":"get"}""",
        )
        val putInit = buildOpenId4VpRelayRequestInit(
            method = "PUT",
            headers = Headers().apply {
                set("Content-Type", "application/json")
                set("Authorization", "Bearer tok-put")
            },
            body = """{"requestJwt":"a.b.c"}""",
        )
        val getInit = buildOpenId4VpRelayRequestInit(
            method = "GET",
            headers = Headers().apply { set("Authorization", "Bearer tok-get") },
        )
        val deleteInit = buildOpenId4VpRelayRequestInit(
            method = "DELETE",
            headers = Headers().apply { set("Authorization", "Bearer tok-del") },
        )

        val omittedDictProps = listOf("cache", "mode", "credentials", "redirect", "referrerPolicy")
        listOf(
            "POST" to postInit,
            "PUT" to putInit,
            "GET" to getInit,
            "DELETE" to deleteInit,
        ).forEach { (expectedMethod, initObj) ->
            val req = Request("https://verifier.example.org/api/openid4vp/sessions", initObj)
            assertEquals(expectedMethod, req.method)
            val initDyn: dynamic = initObj
            for (prop in omittedDictProps) {
                val hasOwn = js("Object.prototype.hasOwnProperty.call(initDyn, prop)") as Boolean
                assertFalse(hasOwn, "RequestInit for $expectedMethod must not set own property '$prop'")
            }
        }
        val postReq = Request("https://verifier.example.org/api/openid4vp/sessions", postInit)
        assertEquals("application/json", postReq.headers.get("Content-Type"))
        assertEquals("Bearer tok-post", postReq.headers.get("Authorization"))

        val getReq = Request("https://verifier.example.org/api/openid4vp/sessions/sess/poll", getInit)
        assertEquals("GET", getReq.method)
        assertEquals("Bearer tok-get", getReq.headers.get("Authorization"))
        assertFalse(js("Object.prototype.hasOwnProperty.call(getInit, 'body')") as Boolean)
    }

    @Test
    fun testUriSchemeRelaySessionEndToEndAndNegativeChecks() = runTest {
        val readerKey = generateSelfSignedReaderKey(
            id = "uri-relay-r1",
            label = "URI Relay Test Reader",
            algorithm = Algorithm.ESP256,
            dnsName = "verifier.example.org",
        )
        val identity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(readerKey.certChain, readerKey.privateKey),
            clientId = "x509_san_dns:verifier.example.org",
        )

        val originalFetch = window.asDynamic().fetch
        val fetchCalls = mutableListOf<Triple<String, String, String?>>()
        var fetchHandler: (url: String, req: Request, bodyText: String?) -> Promise<Response> = { _, _, _ ->
            error("Unexpected fetch")
        }

        fun mockResponse(body: String?, status: Short): Response {
            val respInit = js("({})").unsafeCast<ResponseInit>()
            respInit.status = status
            return if (body == null) {
                Response(null, respInit)
            } else {
                Response(body, respInit)
            }
        }

        try {
            window.asDynamic().fetch = { input: dynamic, init: dynamic ->
                val url = input.toString()
                val reqUrl = if (url.startsWith("http://") || url.startsWith("https://")) {
                    url
                } else {
                    "https://verifier.example.org$url"
                }
                // Exercise Chromium's real WebIDL RequestInit dictionary parser on every fetch call.
                val req = if (init == undefined || init == null) {
                    Request(reqUrl)
                } else {
                    Request(reqUrl, init.unsafeCast<RequestInit>())
                }
                val bodyText = if (init != undefined && init != null && init.body != undefined && init.body != null) {
                    init.body.toString()
                } else {
                    null
                }
                fetchCalls += Triple(req.method, url, bodyText)
                fetchHandler(url, req, bodyText)
            }

            suspend fun buildSessionForDraft(
                draft: OpenId4VpRequestDraft,
                responseUri: String,
                onReleaseSigningKeys: suspend () -> Unit = {},
            ): OpenId4VpPreparedLiveSession {
                val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
                val authReq = buildOpenId4VpAuthorizationRequest(
                    draft = draft,
                    dcqlQuery = draftToDcqlQuery(draft),
                    nonce = "nonce-uri-test",
                    state = "state-uri-test",
                    origin = origin,
                    responseUri = responseUri,
                    responseEncryptionPublicKey = encKey.publicKey,
                    responseEncryptionKeyId = "enc-uri-1",
                    signerIdentities = listOf(identity),
                )
                return OpenId4VpPreparedLiveSession(
                    authorizationRequest = authReq,
                    signerIdentity = identity,
                    encryptionPrivateKeys = listOf(
                        OpenId4VpSessionEncryptionKey(
                            specId = "enc-uri-1",
                            kid = "enc-uri-1",
                            privateKey = encKey,
                        )
                    ),
                    releaseSigningKeys = onReleaseSigningKeys,
                )
            }

            val baseDraft = OpenId4VpRequestDraft(
                credentials = listOf(
                    OpenId4VpCredentialQueryDraft(
                        id = "pid",
                        format = OpenId4VpCredentialFormat.DC_SD_JWT,
                        vctValues = listOf(EUPersonalID.EUPID_VCT),
                        claims = listOf(OpenId4VpClaimDraft("given_name", listOf("given_name"))),
                    )
                ),
                transportMode = OpenId4VpTransportMode.URI_SCHEME,
                authMode = OpenId4VpRequestAuthMode.SIGNED,
                uriScheme = "openid4vp",
                encryptResponse = true,
            )

            // 1. Negative: non-HTTPS origin fails before issuing any fetch calls
            fetchCalls.clear()
            var nonHttpsPhase = ""
            var nonHttpsErr = ""
            runOpenId4VpRelaySession(
                draft = baseDraft,
                origin = "http://localhost:9876",
                isCancelled = { false },
                onPhaseChange = { nonHttpsPhase = it },
                onLaunchUri = {},
                onTrace = {},
                onError = { nonHttpsErr = it },
                onPrepareRequest = { error("Should not prepare request for non-HTTPS origin") },
                onResponseReceived = { _, _, _, _ -> error("Should not receive response") },
            )
            assertEquals("Session Failed", nonHttpsPhase)
            assertTrue(nonHttpsErr.contains("requires an HTTPS origin"), "Unexpected error: $nonHttpsErr")
            assertEquals(0, fetchCalls.size)

            // 2. Negative: HTTP 500 on session creation fails cleanly
            fetchCalls.clear()
            fetchHandler = { _, _, _ ->
                Promise.resolve(mockResponse("""{"error":"server_error"}""", 500))
            }
            var createErrPhase = ""
            var createErrMsg = ""
            runOpenId4VpRelaySession(
                draft = baseDraft,
                origin = origin,
                isCancelled = { false },
                onPhaseChange = { createErrPhase = it },
                onLaunchUri = {},
                onTrace = {},
                onError = { createErrMsg = it },
                onPrepareRequest = { error("Should not prepare request on create failure") },
                onResponseReceived = { _, _, _, _ -> error("Should not receive response") },
            )
            assertEquals("Session Failed", createErrPhase)
            assertEquals("Relay rejected session creation (HTTP 500)", createErrMsg)
            assertEquals(listOf("POST"), fetchCalls.map { it.first })

            // 3. Positive: REQUEST_URI_GET
            fetchCalls.clear()
            val getDraft = baseDraft.copy(uriRequestPassingMode = OpenId4VpUriRequestPassingMode.REQUEST_URI_GET)
            var getPollCount = 0
            fetchHandler = { url, req, _ ->
                when {
                    req.method == "POST" && url == "/api/openid4vp/sessions" ->
                        Promise.resolve(
                            mockResponse(
                                """{"sessionId":"sess_get_1234567890","browserToken":"tok_get_secret","expiresAtEpochMs":9999999999999}""",
                                201,
                            )
                        )
                    req.method == "PUT" && url == "/api/openid4vp/sessions/sess_get_1234567890/request-object" -> {
                        assertEquals("Bearer tok_get_secret", req.headers.get("Authorization"))
                        Promise.resolve(mockResponse(null, 204))
                    }
                    req.method == "GET" && url == "/api/openid4vp/sessions/sess_get_1234567890/poll" -> {
                        assertEquals("Bearer tok_get_secret", req.headers.get("Authorization"))
                        getPollCount++
                        val body = if (getPollCount == 1) {
                            """{"timeout":true}"""
                        } else {
                            """{"event":{"eventId":"ev_get_1","kind":"direct_post_response","receivedAtEpochMs":1000,"responseParams":{"response":"jwe.token.here"}}}"""
                        }
                        Promise.resolve(mockResponse(body, 200))
                    }
                    req.method == "DELETE" && url == "/api/openid4vp/sessions/sess_get_1234567890" -> {
                        assertEquals("Bearer tok_get_secret", req.headers.get("Authorization"))
                        Promise.resolve(mockResponse(null, 204))
                    }
                    else -> error("Unexpected request: ${req.method} $url")
                }
            }
            var getLaunchUri = ""
            var getReceivedParams: Map<String, String>? = null
            var getErr = ""
            runOpenId4VpRelaySession(
                draft = getDraft,
                origin = origin,
                isCancelled = { false },
                onPhaseChange = {},
                onLaunchUri = { getLaunchUri = it },
                onTrace = {},
                onError = { getErr = it },
                onPrepareRequest = { responseUri -> buildSessionForDraft(getDraft, responseUri) },
                onResponseReceived = { params, _, encKeys, _ ->
                    assertTrue(encKeys.all { !it.privateKey.isDestroyed })
                    getReceivedParams = params
                    encKeys.forEach { it.privateKey.close() }
                },
            )
            assertEquals("", getErr)
            assertTrue(getLaunchUri.contains("request_uri="), "Expected request_uri in $getLaunchUri")
            assertTrue(getLaunchUri.contains("request_uri_method=get"), "Expected request_uri_method=get in $getLaunchUri")
            assertEquals(mapOf("response" to "jwe.token.here"), getReceivedParams)
            assertEquals(
                listOf(
                    "POST /api/openid4vp/sessions",
                    "PUT /api/openid4vp/sessions/sess_get_1234567890/request-object",
                    "GET /api/openid4vp/sessions/sess_get_1234567890/poll",
                    "GET /api/openid4vp/sessions/sess_get_1234567890/poll",
                    "DELETE /api/openid4vp/sessions/sess_get_1234567890",
                ),
                fetchCalls.map { "${it.first} ${it.second}" },
            )

            // 4. Positive: REQUEST_URI_POST (including JSON null walletMetadata check)
            fetchCalls.clear()
            val postDraft = baseDraft.copy(uriRequestPassingMode = OpenId4VpUriRequestPassingMode.REQUEST_URI_POST)
            var postPollCount = 0
            var postedRequestObjectBody: JsonObject? = null
            var postReleaseCalled = false
            fetchHandler = { url, req, bodyText ->
                when {
                    req.method == "POST" && url == "/api/openid4vp/sessions" ->
                        Promise.resolve(
                            mockResponse(
                                """{"sessionId":"sess_post_1234567890","browserToken":"tok_post_secret","expiresAtEpochMs":9999999999999}""",
                                201,
                            )
                        )
                    req.method == "GET" && url == "/api/openid4vp/sessions/sess_post_1234567890/poll" -> {
                        postPollCount++
                        val body = if (postPollCount == 1) {
                            """{"event":{"eventId":"ev_post_1","kind":"request_uri_post","receivedAtEpochMs":1000,"walletMetadata":null,"walletNonce":"wallet-nonce-123","rawPostParams":{"wallet_nonce":"wallet-nonce-123"}}}"""
                        } else {
                            """{"event":{"eventId":"ev_post_2","kind":"direct_post_response","receivedAtEpochMs":1001,"responseParams":{"response":"jwe.post.resp"}}}"""
                        }
                        Promise.resolve(mockResponse(body, 200))
                    }
                    req.method == "POST" && url == "/api/openid4vp/sessions/sess_post_1234567890/request-object" -> {
                        assertEquals("Bearer tok_post_secret", req.headers.get("Authorization"))
                        postedRequestObjectBody = Json.parseToJsonElement(requireNotNull(bodyText)).jsonObject
                        Promise.resolve(mockResponse(null, 204))
                    }
                    req.method == "DELETE" && url == "/api/openid4vp/sessions/sess_post_1234567890" ->
                        Promise.resolve(mockResponse(null, 204))
                    else -> error("Unexpected request: ${req.method} $url")
                }
            }
            var postLaunchUri = ""
            var postReceivedAuthReq: AuthorizationRequest? = null
            var postTrace: OpenId4VpNegotiationTrace? = null
            var postErr = ""
            runOpenId4VpRelaySession(
                draft = postDraft,
                origin = origin,
                isCancelled = { false },
                onPhaseChange = {},
                onLaunchUri = { postLaunchUri = it },
                onTrace = {},
                onError = { postErr = it },
                onPrepareRequest = { responseUri ->
                    buildSessionForDraft(postDraft, responseUri) { postReleaseCalled = true }
                },
                onResponseReceived = { _, authReq, encKeys, trace ->
                    postReceivedAuthReq = authReq
                    postTrace = trace
                    encKeys.forEach { it.privateKey.close() }
                },
            )
            assertEquals("", postErr)
            assertTrue(postLaunchUri.contains("request_uri_method=post"))
            assertTrue(postReleaseCalled, "Expected releaseSigningKeys in finally")
            assertNotNull(postedRequestObjectBody)
            assertEquals("ev_post_1", postedRequestObjectBody!!["eventId"]!!.jsonPrimitive.content)
            val negotiatedJwt = postedRequestObjectBody!!["requestJwt"]!!.jsonPrimitive.content
            val jwtPayload = Json.parseToJsonElement(
                negotiatedJwt.split('.')[1].fromBase64Url().decodeToString()
            ).jsonObject
            assertEquals("wallet-nonce-123", jwtPayload["wallet_nonce"]?.jsonPrimitive?.content)
            assertEquals(negotiatedJwt, postReceivedAuthReq?.requestJwt)
            assertNull(postTrace?.walletMetadataRaw, "JSON null walletMetadata must remain Kotlin null")
            assertEquals("wallet-nonce-123", postTrace?.walletNonce)
            assertFalse(fetchCalls.any { it.first == "PUT" }, "REQUEST_URI_POST must not pre-stage via PUT")

            // 5. Positive: BY_VALUE
            fetchCalls.clear()
            val byValDraft = baseDraft.copy(uriRequestPassingMode = OpenId4VpUriRequestPassingMode.BY_VALUE)
            fetchHandler = { url, req, _ ->
                when {
                    req.method == "POST" && url == "/api/openid4vp/sessions" ->
                        Promise.resolve(
                            mockResponse(
                                """{"sessionId":"sess_byval_12345678","browserToken":"tok_byval_secret","expiresAtEpochMs":9999999999999}""",
                                201,
                            )
                        )
                    req.method == "GET" && url == "/api/openid4vp/sessions/sess_byval_12345678/poll" ->
                        Promise.resolve(
                            mockResponse(
                                """{"event":{"eventId":"ev_bv_1","kind":"direct_post_response","receivedAtEpochMs":1000,"responseParams":{"response":"jwe.byval"}}}""",
                                200,
                            )
                        )
                    req.method == "DELETE" && url == "/api/openid4vp/sessions/sess_byval_12345678" ->
                        Promise.resolve(mockResponse(null, 204))
                    else -> error("Unexpected request: ${req.method} $url")
                }
            }
            var byValLaunchUri = ""
            var byValParams: Map<String, String>? = null
            runOpenId4VpRelaySession(
                draft = byValDraft,
                origin = origin,
                isCancelled = { false },
                onPhaseChange = {},
                onLaunchUri = { byValLaunchUri = it },
                onTrace = {},
                onError = { error("Unexpected error: $it") },
                onPrepareRequest = { responseUri -> buildSessionForDraft(byValDraft, responseUri) },
                onResponseReceived = { params, _, encKeys, _ ->
                    byValParams = params
                    encKeys.forEach { it.privateKey.close() }
                },
            )
            assertTrue(byValLaunchUri.contains("&request="), "Expected inline request= in $byValLaunchUri")
            assertEquals(mapOf("response" to "jwe.byval"), byValParams)

            // 6. Cleanup: HTTP 410 poll triggers DELETE in finally, invokes releaseSigningKeys, and closes encKeys
            fetchCalls.clear()
            var cleanupReleaseCalled = false
            var cleanupOnResponseCalled = false
            var cleanupPhase = ""
            var cleanupErr = ""
            var cleanupPrepared: OpenId4VpPreparedLiveSession? = null
            fetchHandler = { url, req, _ ->
                when {
                    req.method == "POST" && url == "/api/openid4vp/sessions" ->
                        Promise.resolve(
                            mockResponse(
                                """{"sessionId":"sess_err_1234567890","browserToken":"tok_err_secret","expiresAtEpochMs":9999999999999}""",
                                201,
                            )
                        )
                    req.method == "PUT" && url == "/api/openid4vp/sessions/sess_err_1234567890/request-object" ->
                        Promise.resolve(mockResponse(null, 204))
                    req.method == "GET" && url == "/api/openid4vp/sessions/sess_err_1234567890/poll" ->
                        Promise.resolve(mockResponse("""{"error":"session_not_found"}""", 410))
                    req.method == "DELETE" && url == "/api/openid4vp/sessions/sess_err_1234567890" ->
                        Promise.resolve(mockResponse(null, 204))
                    else -> error("Unexpected request: ${req.method} $url")
                }
            }
            runOpenId4VpRelaySession(
                draft = getDraft,
                origin = origin,
                isCancelled = { false },
                onPhaseChange = { cleanupPhase = it },
                onLaunchUri = {},
                onTrace = {},
                onError = { cleanupErr = it },
                onPrepareRequest = { responseUri ->
                    buildSessionForDraft(getDraft, responseUri) { cleanupReleaseCalled = true }.also {
                        cleanupPrepared = it
                    }
                },
                onResponseReceived = { _, _, encKeys, _ ->
                    cleanupOnResponseCalled = true
                    encKeys.forEach { it.privateKey.close() }
                },
            )
            assertFalse(cleanupOnResponseCalled)
            assertTrue(cleanupReleaseCalled, "Expected releaseSigningKeys in finally on poll error")
            assertTrue(
                cleanupPrepared?.encryptionPrivateKeys?.all { it.privateKey.isDestroyed } == true,
                "Expected encryption keys to be closed on poll failure",
            )
            assertEquals("Session Failed", cleanupPhase)
            assertEquals("Relay poll terminated (HTTP 410)", cleanupErr)
            assertEquals(
                "DELETE /api/openid4vp/sessions/sess_err_1234567890",
                fetchCalls.last().let { "${it.first} ${it.second}" },
            )
        } finally {
            window.asDynamic().fetch = originalFetch
            readerKey.privateKey.close()
        }
    }

    @Test
    fun testOpenId4VpVerifierOmits11BlurbAndSupportsUnifiedIssuerPicker() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        fun findButton(
            root: org.w3c.dom.Element,
            predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean,
        ): org.w3c.dom.HTMLButtonElement? {
            val btns = root.querySelectorAll("button")
            for (i in 0 until btns.length) {
                val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (predicate(btn)) return btn
            }
            return null
        }

        fun setControlledInput(input: org.w3c.dom.HTMLInputElement, newVal: String) {
            val inpDyn: dynamic = input
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');" +
                    "d.set.call(inpDyn, newVal);" +
                    "inpDyn.dispatchEvent(new Event('input', { bubbles: true }));" +
                    "inpDyn.dispatchEvent(new Event('change', { bubbles: true }));"
            )
        }

        fun setControlledSelect(select: org.w3c.dom.HTMLSelectElement, newVal: String) {
            val selDyn: dynamic = select
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');" +
                    "d.set.call(selDyn, newVal);" +
                    "selDyn.dispatchEvent(new Event('change', { bubbles: true }));"
            )
        }

        // 1. Verify OpenID4VP verifier no longer displays the removed OpenID4VP 1.1 blurb
        val blurbContainer = document.createElement("div")
        document.body!!.appendChild(blurbContainer)
        val originalFetch = window.asDynamic().fetch
        val blurbRoot = createRoot(blurbContainer.unsafeCast<Element>())
        try {
            window.asDynamic().fetch = { input: dynamic, _: dynamic ->
                val url = input.toString()
                val jsonBody = when {
                    url.contains("/api/verifier/reader-roots") -> "[]"
                    url.contains("/api/verifier/trusted-issuers") -> """{"entries":[]}"""
                    else -> "{}"
                }
                Promise.resolve(Response(jsonBody, ResponseInit(status = 200)))
            }
            blurbRoot.render(OpenId4VpVerifierComponent.create())
            var mounted = false
            repeat(30) {
                awaitBrowserTick(50)
                if (blurbContainer.textContent.orEmpty().contains("OpenID4VP")) {
                    mounted = true
                    return@repeat
                }
            }
            assertTrue(mounted, "Expected OpenId4VpVerifierComponent to render")
            assertFalse(
                blurbContainer.textContent.orEmpty().contains("OpenID4VP 1.1 support will follow once published"),
                "OpenID4VP 1.1 blurb must be removed",
            )
        } finally {
            blurbRoot.unmount()
            blurbContainer.remove()
            window.asDynamic().fetch = originalFetch
        }

        // 2. Verify upgraded Trusted Authorities picker (chips, All Trusted / Clear, Manage, Hex AKI, Cert SKI)
        val now = Clock.System.now()
        val caPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val caCert = X509Cert.Builder(
            publicKey = caPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(caPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer(701),
            subject = X500Name.fromName("C=US,CN=Extracted Issuer CA"),
            issuer = X500Name.fromName("C=US,CN=Extracted Issuer CA"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        )
            .setBasicConstraints(ca = true, pathLenConstraint = null)
            .includeSubjectKeyIdentifier()
            .build()
        val certSkiB64 = caCert.subjectKeyIdentifier!!.toBase64Url()

        val optA = TrustedAuthorityOption(
            akiHex = "01020304",
            akiBase64Url = ByteString(1, 2, 3, 4).toBase64Url(),
            label = "Utopia DMV (VICAL)",
            docTypes = listOf(DrivingLicense.MDL_DOCTYPE),
        )
        val optB = TrustedAuthorityOption(
            akiHex = "05060708",
            akiBase64Url = ByteString(5, 6, 7, 8).toBase64Url(),
            label = "EU PID Issuer",
            docTypes = listOf(EUPersonalID.EUPID_VCT),
        )
        val initialDraft = OpenId4VpRequestDraft(
            credentials = listOf(
                OpenId4VpCredentialQueryDraft(
                    id = "mdl",
                    format = OpenId4VpCredentialFormat.MSO_MDOC,
                    docType = DrivingLicense.MDL_DOCTYPE,
                    claims = listOf(
                        OpenId4VpClaimDraft(
                            id = "given_name",
                            path = listOf(DrivingLicense.MDL_NAMESPACE, "given_name"),
                        )
                    ),
                )
            ),
        )
        var latestDraft = initialDraft
        var manageClicked = false
        val repo = createVerifierDocTypeRepository()
        val wbContainer = document.createElement("div")
        document.body!!.appendChild(wbContainer)
        val wbRoot = createRoot(wbContainer.unsafeCast<Element>())
        try {
            val harness = FC<Props> {
                var d by useState(initialDraft)
                OpenId4VpWorkbenchStep {
                    this.draft = d
                    this.onChangeDraft = { next ->
                        latestDraft = next
                        d = next
                    }
                    this.docTypeRepository = repo
                    this.poolStatuses = emptyList()
                    this.importedKeys = emptyList()
                    this.ephemeralKeys = emptyList()
                    this.signerResolutions = emptyMap()
                    this.trustedAuthorityOptions = listOf(optB, optA)
                    this.onOpenReaderKeys = {}
                    this.onOpenTrustedIssuers = { manageClicked = true }
                    this.onBackToCatalog = {}
                    this.onImportInput = {}
                }
            }
            wbRoot.render(harness.create())

            var toggleBtn: org.w3c.dom.HTMLButtonElement? = null
            repeat(20) {
                awaitBrowserTick(50)
                toggleBtn = findButton(wbContainer) {
                    it.textContent.orEmpty().contains("Trusted Authorities (trusted_authorities)")
                }
                if (toggleBtn != null) return@repeat
            }
            assertNotNull(toggleBtn)
            toggleBtn!!.click()
            awaitBrowserTick(50)

            // Toggle first trusted issuer chip on and off
            val utChip = findButton(wbContainer) { it.textContent.orEmpty().contains("Utopia DMV (VICAL)") }
            assertNotNull(utChip)
            assertTrue(utChip.textContent.orEmpty().contains("[matches]"), "Matching docType chip should be tagged")
            utChip.click()
            awaitBrowserTick(50)
            assertEquals(listOf(optA.akiBase64Url), latestDraft.credentials[0].trustedAuthorityAkis)

            findButton(wbContainer) { it.textContent.orEmpty().contains("Utopia DMV (VICAL)") }!!.click()
            awaitBrowserTick(50)
            assertTrue(latestDraft.credentials[0].trustedAuthorityAkis.isEmpty())

            // All Trusted + Clear + Manage Trusted Issuers
            findButton(wbContainer) { it.textContent?.trim() == "All Trusted" }!!.click()
            awaitBrowserTick(50)
            assertEquals(setOf(optA.akiBase64Url, optB.akiBase64Url), latestDraft.credentials[0].trustedAuthorityAkis.toSet())

            findButton(wbContainer) { it.textContent?.trim() == "Clear" }!!.click()
            awaitBrowserTick(50)
            assertTrue(latestDraft.credentials[0].trustedAuthorityAkis.isEmpty())

            findButton(wbContainer) { it.textContent?.trim() == "Manage Trusted Issuers" }!!.click()
            assertTrue(manageClicked)

            // Switch AKI input format to hex and enter colon-separated hex aa:bb:cc:dd -> qrvM3Q
            val fmtSelect = wbContainer.querySelector("select[title='AKI input format']") as? org.w3c.dom.HTMLSelectElement
            assertNotNull(fmtSelect)
            setControlledSelect(fmtSelect, "hex")
            awaitBrowserTick(50)

            val hexInput = wbContainer.querySelector("input[title='Hex trusted authority AKI']") as? org.w3c.dom.HTMLInputElement
            assertNotNull(hexInput)
            setControlledInput(hexInput, "aa:bb:cc:dd")
            awaitBrowserTick(50)
            findButton(wbContainer) { it.textContent?.trim() == "+ Add AKI" }!!.click()
            awaitBrowserTick(50)
            val expectedHexB64 = ByteString(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte()).toBase64Url()
            assertEquals(listOf(expectedHexB64), latestDraft.credentials[0].trustedAuthorityAkis)

            // Extract from X.509 Cert PEM
            findButton(wbContainer) { it.textContent?.trim() == "Extract from X.509 Cert" }!!.click()
            awaitBrowserTick(50)
            val certInput = wbContainer.querySelector(
                "input[title='Paste X.509 certificate PEM, Hex, or Base64 to extract SKI']"
            ) as? org.w3c.dom.HTMLInputElement
            assertNotNull(certInput)
            setControlledInput(certInput, caCert.toPem())
            awaitBrowserTick(50)
            findButton(wbContainer) { it.textContent?.trim() == "+ Extract AKI" }!!.click()
            awaitBrowserTick(50)
            assertEquals(listOf(expectedHexB64, certSkiB64), latestDraft.credentials[0].trustedAuthorityAkis)

            // Invalid base64url AKI displays error without mutating state
            setControlledSelect(
                wbContainer.querySelector("select[title='AKI input format']") as org.w3c.dom.HTMLSelectElement,
                "base64url",
            )
            awaitBrowserTick(50)
            val b64Input = wbContainer.querySelector(
                "input[title='Base64url trusted authority AKI']"
            ) as org.w3c.dom.HTMLInputElement
            setControlledInput(b64Input, "bad=aki")
            awaitBrowserTick(50)
            findButton(wbContainer) { it.textContent?.trim() == "+ Add AKI" }!!.click()
            awaitBrowserTick(50)
            assertTrue(wbContainer.textContent.orEmpty().contains("unpadded base64url"))
            assertEquals(listOf(expectedHexB64, certSkiB64), latestDraft.credentials[0].trustedAuthorityAkis)
        } finally {
            wbRoot.unmount()
            wbContainer.remove()
        }
    }

    @Test
    fun testOpenId4VpResultViewerDisplaysRevocationArtifacts() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }

        fun findButton(
            root: org.w3c.dom.Element,
            predicate: (org.w3c.dom.HTMLButtonElement) -> Boolean,
        ): org.w3c.dom.HTMLButtonElement? {
            val btns = root.querySelectorAll("button")
            for (i in 0 until btns.length) {
                val btn = btns.item(i) as? org.w3c.dom.HTMLButtonElement ?: continue
                if (predicate(btn)) return btn
            }
            return null
        }

        val fix = createFixture()
        val dsCert = fix.dsKey.certChain.certificates.first()
        val rt = VerifierRuntime.initialize()
        rt.clearRevocationCache()
        val now = Clock.System.now()
        val jwtStatusUri = "https://status.example.org/oid4vp-list.jwt"
        val cwtIdUri = "https://status.example.org/oid4vp-idlist.cwt"
        val aggUri = "https://status.example.org/oid4vp-agg"
        val revokedId = ByteString(0x01, 0x02, 0x03)

        val jwtStatusBytes = StatusList.Builder(2).apply {
            addStatus(0, 1)
        }.build().compress(aggregationUri = aggUri).serializeAsJwt(fix.dsKey, jwtStatusUri).encodeToByteArray()
        val idListBytes = IdentifierList(
            identifiers = setOf(revokedId),
            creationTime = now - 1.minutes,
            expirationTime = now + 20.minutes,
            aggregationUri = aggUri,
        ).serializeAsCwt(fix.dsKey, cwtIdUri)
        val manifestBytes = """{"status_lists":["$jwtStatusUri","$cwtIdUri"]}""".encodeToByteArray()

        rt.revocationArtifactStore.record(
            uri = jwtStatusUri,
            acceptHeader = "application/statuslist+jwt",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/statuslist+jwt"),
            decodedBody = jwtStatusBytes,
        )
        rt.revocationArtifactStore.record(
            uri = cwtIdUri,
            acceptHeader = "application/identifierlist+cwt",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/identifierlist+cwt"),
            decodedBody = idListBytes,
        )
        rt.revocationArtifactStore.record(
            uri = aggUri,
            acceptHeader = "application/json",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/json"),
            decodedBody = manifestBytes,
        )

        val sdVp = JsonVerifiedPresentation(
            documentSignerCertChain = fix.dsKey.certChain,
            issuerSignedClaims = emptyList(),
            deviceSignedClaims = emptyList(),
            zkpUsed = false,
            validFrom = validFrom,
            validUntil = validUntil,
            signedAt = signedAt,
            expectedUpdate = validUntil,
            vct = EUPersonalID.EUPID_VCT,
            transactionResponses = null,
            vpTokenIdentifier = "pid",
            transactionData = emptyList(),
            revocationStatus = RevocationStatus.StatusList(
                idx = 0,
                uri = jwtStatusUri,
                certificate = dsCert,
            ),
            keyBound = true,
        )
        val mdocVp = MdocVerifiedPresentation(
            documentSignerCertChain = fix.dsKey.certChain,
            issuerSignedClaims = emptyList(),
            deviceSignedClaims = emptyList(),
            zkpUsed = false,
            validFrom = validFrom,
            validUntil = validUntil,
            signedAt = signedAt,
            expectedUpdate = validUntil,
            docType = DrivingLicense.MDL_DOCTYPE,
            transactionResponses = null,
            vpTokenIdentifier = "mdl",
            transactionData = emptyList(),
            revocationStatus = RevocationStatus.IdentifierList(
                id = revokedId,
                uri = cwtIdUri,
                certificate = null,
            ),
        )

        val openedX509 = mutableListOf<String>()
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        try {
            root.render(
                OpenId4VpResultViewerPanel.create {
                    this.result = OpenId4VpVerificationResult(
                        status = OpenId4VpVerificationStatus.VERIFIED,
                        protocolLabel = "W3C Digital Credentials API (openid4vp-v1-signed)",
                        responseModeWire = "dc_api.jwt",
                        wasEncrypted = true,
                        jweDecrypted = true,
                        encryptionSummary = "alg=ECDH-ES, enc=A256GCM",
                        apvVerified = true,
                        stateVerified = true,
                        rawResponseText = """{"response":"enc"}""",
                        verifiedPresentations = listOf(
                            OpenId4VpVerifiedCredentialResult(
                                credentialQueryId = "pid",
                                format = "dc+sd-jwt",
                                presentation = sdVp,
                                trustResult = TrustResult(isTrusted = true),
                                rawEncodedPresentation = "",
                                claimsVerified = true,
                                keyBound = true,
                                zkpUsed = false,
                            ),
                            OpenId4VpVerifiedCredentialResult(
                                credentialQueryId = "mdl",
                                format = "mso_mdoc",
                                presentation = mdocVp,
                                trustResult = TrustResult(isTrusted = true),
                                rawEncodedPresentation = "",
                                claimsVerified = true,
                                keyBound = true,
                                zkpUsed = false,
                            ),
                        ),
                        checkedAt = now,
                        durationMs = 5,
                    )
                    this.runtime = rt
                    this.trustEntriesVersion = 1
                    this.hasTrustedIssuers = true
                    this.onOpenTrustedIssuers = {}
                    this.onOpenX509Inspector = { openedX509 += it }
                    this.onBackToConfigure = {}
                }
            )

            repeat(20) {
                awaitBrowserTick(50)
                if (findButton(container) { it.textContent?.trim() == "Raw Response & Artifacts" } != null) return@repeat
            }
            val rawTab = findButton(container) { it.textContent?.trim() == "Raw Response & Artifacts" }
            assertNotNull(rawTab)
            rawTab.click()

            repeat(20) {
                awaitBrowserTick(50)
                val t = container.textContent.orEmpty()
                if (t.contains("Revocation Artifacts Decoded") && t.contains("Revocation Raw Artifacts")) {
                    return@repeat
                }
            }
            val rawText = container.textContent.orEmpty()
            assertTrue(rawText.contains("Revocation Artifacts Decoded"), "Got: $rawText")
            assertTrue(rawText.contains("Revocation Raw Artifacts"), "Got: $rawText")
            assertTrue(rawText.contains("// JWT Claims Payload"))
            assertTrue(rawText.contains("# CWT Claims Payload (decoded)"))
            assertTrue(rawText.contains("identifier_list: 1 revoked identifier(s)"))
            assertTrue(rawText.contains(ByteString(idListBytes).toHex()))
            assertTrue(rawText.contains("Embedded Status Signing Certificate"))
            assertNotNull(findButton(container) { it.textContent?.trim() == "Open in CBOR Decoder ↗" })
            assertNotNull(findButton(container) { it.textContent?.trim() == "Open in JWT / SD-JWT Inspector ↗" })
            val inspectBtn = findButton(container) { it.textContent?.trim() == "Inspect /x509" }
            assertNotNull(inspectBtn)
            inspectBtn.click()
            assertTrue(openedX509.isNotEmpty())
            assertNull(container.querySelector("a"), "Must render plain URIs/buttons without clickable <a> tags")
        } finally {
            rt.clearRevocationCache()
            root.unmount()
            container.remove()
        }
    }

    @Test
    fun joseHpkeSelectionTemplateImportAndOmittedEncMetadata() = runTest {
        val now = Clock.System.now()
        val origin = "https://verifier.example"
        val responseUri = "$origin/response"
        val supportedAlgs = supportedOpenId4VpResponseEncryptionAlgs()
        assertTrue(Algorithm.ECDH_ES in supportedAlgs)
        assertTrue(Algorithm.HPKE_0 in supportedAlgs, "Expected HPKE-0 in supported algs: $supportedAlgs")
        assertTrue(Algorithm.HPKE_0_KE in supportedAlgs, "Expected HPKE-0-KE in supported algs: $supportedAlgs")
        assertTrue(formatOpenId4VpResponseEncryptionAlgLabel(Algorithm.HPKE_0).contains("HPKE-0"))
        assertTrue(formatOpenId4VpResponseEncryptionAlgLabel(Algorithm.HPKE_0_KE).contains("Key Enc"))

        val mdlQuery = OpenId4VpCredentialQueryDraft(
            id = "mdl",
            format = OpenId4VpCredentialFormat.MSO_MDOC,
            docType = DrivingLicense.MDL_DOCTYPE,
            claims = listOf(OpenId4VpClaimDraft("given_name", listOf(DrivingLicense.MDL_NAMESPACE, "given_name"))),
        )

        // 1. Integrated HPKE omits encrypted_response_enc_values_supported per OpenID4VP 1.1 §5.1
        val hpkeIntegratedKey = createOpenId4VpEncryptionPrivateKey(Algorithm.HPKE_0)
        val hpkeKeKey = createOpenId4VpEncryptionPrivateKey(Algorithm.HPKE_0_KE)
        val ecdhKey = createOpenId4VpEncryptionPrivateKey(Algorithm.ECDH_ES, EcCurve.P256)
        try {
            val integratedDraft = OpenId4VpRequestDraft(
                credentials = listOf(mdlQuery),
                transportMode = OpenId4VpTransportMode.W3C_DC_API,
                authMode = OpenId4VpRequestAuthMode.UNSIGNED,
                encryptResponse = true,
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyDraft(
                        id = "k1",
                        curve = EcCurve.P256,
                        kid = "hpke-int-1",
                        alg = Algorithm.HPKE_0,
                    )
                ),
            )
            assertTrue(allOpenId4VpKeysAreHpkeIntegrated(integratedDraft.responseEncryptionKeys))
            assertTrue(anyOpenId4VpKeyIsHpke(integratedDraft.responseEncryptionKeys))
            assertTrue(matchesOpenId4VpEncryptionKeySpec(hpkeIntegratedKey, integratedDraft.responseEncryptionKeys.single()))

            val integratedReq = buildOpenId4VpAuthorizationRequest(
                draft = integratedDraft,
                dcqlQuery = draftToDcqlQuery(integratedDraft),
                nonce = "nonce-hpke-int",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyMaterial(
                        publicKey = hpkeIntegratedKey.publicKey,
                        kid = "hpke-int-1",
                        alg = Algorithm.HPKE_0,
                    )
                ),
                signerIdentities = emptyList(),
                creationTime = now,
            )
            assertNull(
                integratedReq.clientMetadata?.encryptedResponseEncValuesSupported,
                "HPKE Integrated request must omit encrypted_response_enc_values_supported",
            )
            assertEquals("HPKE-0", integratedReq.clientMetadata?.jwks?.single()?.get("alg")?.jsonPrimitive?.content)

            // 2. Key Encryption HPKE retains encrypted_response_enc_values_supported
            val keDraft = integratedDraft.copy(
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyDraft(
                        id = "k1",
                        curve = EcCurve.P256,
                        kid = "hpke-ke-1",
                        alg = Algorithm.HPKE_0_KE,
                    )
                ),
            )
            assertFalse(allOpenId4VpKeysAreHpkeIntegrated(keDraft.responseEncryptionKeys))
            val keReq = buildOpenId4VpAuthorizationRequest(
                draft = keDraft,
                dcqlQuery = draftToDcqlQuery(keDraft),
                nonce = "nonce-hpke-ke",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyMaterial(
                        publicKey = hpkeKeKey.publicKey,
                        kid = "hpke-ke-1",
                        alg = Algorithm.HPKE_0_KE,
                    )
                ),
                signerIdentities = emptyList(),
                creationTime = now,
            )
            assertNotNull(keReq.clientMetadata?.encryptedResponseEncValuesSupported)
            assertEquals("HPKE-0-KE", keReq.clientMetadata?.jwks?.single()?.get("alg")?.jsonPrimitive?.content)

            // 3. Mixed ECDH-ES + HPKE-0 retains encrypted_response_enc_values_supported
            val mixedDraft = integratedDraft.copy(
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, "hpke-int-1", Algorithm.HPKE_0),
                    OpenId4VpResponseEncryptionKeyDraft("k2", EcCurve.P256, "ecdh-1", Algorithm.ECDH_ES),
                ),
            )
            val mixedReq = buildOpenId4VpAuthorizationRequest(
                draft = mixedDraft,
                dcqlQuery = draftToDcqlQuery(mixedDraft),
                nonce = "nonce-hpke-mixed",
                state = null,
                origin = origin,
                responseUri = null,
                responseEncryptionKeys = listOf(
                    OpenId4VpResponseEncryptionKeyMaterial(hpkeIntegratedKey.publicKey, "hpke-int-1", Algorithm.HPKE_0),
                    OpenId4VpResponseEncryptionKeyMaterial(ecdhKey.publicKey, "ecdh-1", Algorithm.ECDH_ES),
                ),
                signerIdentities = emptyList(),
                creationTime = now,
            )
            assertNotNull(mixedReq.clientMetadata?.encryptedResponseEncValuesSupported)

            // 4. Import OpenID4VP request with HPKE + ECDH-ES jwks preserves algs & kids
            val imported = importOpenId4VpInputToDraft(mixedReq.toJsonString())
            assertEquals(2, imported.responseEncryptionKeys.size)
            assertEquals(Algorithm.HPKE_0, imported.responseEncryptionKeys[0].alg)
            assertEquals("hpke-int-1", imported.responseEncryptionKeys[0].kid)
            assertEquals(Algorithm.ECDH_ES, imported.responseEncryptionKeys[1].alg)
            assertEquals("ecdh-1", imported.responseEncryptionKeys[1].kid)

            // 5. #template= round-trip preserves HPKE algs (including PQ/PQT if supported) & legacy fallback
            val templateKeys = buildList {
                add(OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, "hpke-0", Algorithm.HPKE_0))
                add(OpenId4VpResponseEncryptionKeyDraft("k2", EcCurve.P256, "hpke-0-ke", Algorithm.HPKE_0_KE))
                if (Algorithm.HPKE_8 in supportedAlgs) {
                    add(OpenId4VpResponseEncryptionKeyDraft("k3", EcCurve.P256, "hpke-8", Algorithm.HPKE_8))
                }
                if (Algorithm.HPKE_12 in supportedAlgs) {
                    add(OpenId4VpResponseEncryptionKeyDraft("k4", EcCurve.P256, "hpke-12", Algorithm.HPKE_12))
                }
            }
            val encodedTemplate = encodeOpenId4VpTemplateToBase64Url(
                integratedDraft.copy(
                    transportMode = OpenId4VpTransportMode.URI_SCHEME,
                    responseEncryptionKeys = templateKeys,
                )
            )
            val decodedTemplate = decodeOpenId4VpTemplateFromBase64Url(encodedTemplate)
            assertEquals(templateKeys.map { it.alg }, decodedTemplate.responseEncryptionKeys.map { it.alg })
            assertEquals(templateKeys.map { it.kid }, decodedTemplate.responseEncryptionKeys.map { it.kid })

            // Legacy v1 template without "alg" defaults to ECDH-ES
            val legacyJson = buildJsonObject {
                put("v", 1)
                putJsonArray("credentials") {}
                put("encryptResponse", true)
                putJsonArray("responseEncryptionKeys") {
                    addJsonObject {
                        put("curve", "P256")
                        put("kid", "legacy-1")
                    }
                }
            }
            val legacyDecoded = decodeOpenId4VpTemplateFromBase64Url(
                Json.encodeToString(JsonObject.serializer(), legacyJson).encodeToByteString().toBase64Url()
            )
            assertEquals(Algorithm.ECDH_ES, legacyDecoded.responseEncryptionKeys.single().alg)
            assertEquals("legacy-1", legacyDecoded.responseEncryptionKeys.single().kid)
        } finally {
            hpkeIntegratedKey.close()
            hpkeKeKey.close()
            ecdhKey.close()
        }
    }

    @Test
    fun joseHpkeDcApiAndDirectPostVerificationRoundTripsAndNegatives() = runTest {
        val now = Clock.System.now()
        val origin = "https://verifier.example"
        val responseUri = "$origin/api/openid4vp/s/hpke/response"
        val fix = createFixture()
        val signer = generateSelfSignedReaderKey(
            id = "hpke-signer",
            label = "HPKE Test Verifier",
            algorithm = Algorithm.ESP256,
            subjectCn = "verifier.example",
            autoRotate = false,
            dnsName = "verifier.example",
        )
        val verifierIdentity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(signer.certChain, signer.privateKey, signer.algorithm),
            clientId = "x509_san_dns:verifier.example",
        )
        val mdlQuery = OpenId4VpCredentialQueryDraft(
            id = "mdl",
            format = OpenId4VpCredentialFormat.MSO_MDOC,
            docType = DrivingLicense.MDL_DOCTYPE,
            claims = listOf(OpenId4VpClaimDraft("given_name", listOf(DrivingLicense.MDL_NAMESPACE, "given_name"))),
        )

        val supportedAlgs = supportedOpenId4VpResponseEncryptionAlgs()
        val algsToTest = buildList {
            add(Algorithm.HPKE_0)
            add(Algorithm.HPKE_0_KE)
            if (Algorithm.HPKE_8 in supportedAlgs) add(Algorithm.HPKE_8)
            if (Algorithm.HPKE_12 in supportedAlgs) add(Algorithm.HPKE_12)
            if (Algorithm.HPKE_8_KE in supportedAlgs) add(Algorithm.HPKE_8_KE)
        }

        try {
            for (alg in algsToTest) {
                val encPriv = createOpenId4VpEncryptionPrivateKey(alg)
                val kid = "kid-${alg.joseAlgorithmIdentifier}"
                try {
                    // --- DC API (dc_api.jwt) ---
                    val dcDraft = OpenId4VpRequestDraft(
                        credentials = listOf(mdlQuery),
                        transportMode = OpenId4VpTransportMode.W3C_DC_API,
                        authMode = OpenId4VpRequestAuthMode.UNSIGNED,
                        encryptResponse = true,
                        responseEncryptionKeys = listOf(
                            OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, kid, alg)
                        ),
                    )
                    val dcReq = buildOpenId4VpAuthorizationRequest(
                        draft = dcDraft,
                        dcqlQuery = draftToDcqlQuery(dcDraft),
                        nonce = "dc-nonce-${alg.name}",
                        state = null,
                        origin = origin,
                        responseUri = null,
                        responseEncryptionKeys = listOf(
                            OpenId4VpResponseEncryptionKeyMaterial(encPriv.publicKey, kid, alg)
                        ),
                        signerIdentities = emptyList(),
                        creationTime = now,
                    )
                    val dcTranscript = dcReq.computeSessionTranscript(origin = origin)
                    val dcDevResp = buildDeviceResponse(sessionTranscript = dcTranscript, status = DeviceResponse.STATUS_OK) {
                        addDocument(
                            credential = fix.mdlCred,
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
                    val dcApiData = AuthorizationResponse.Success(
                        vpToken = buildVpToken { addDeviceResponse("mdl", dcDevResp) },
                        state = null,
                    ).toEncryptedDcApiData(authorizationRequest = dcReq, origin = origin)

                    val dcVerified = verifyOpenId4VpDcApiResponse(
                        protocol = dcReq.dcApiProtocol,
                        responseData = dcApiData,
                        authorizationRequest = dcReq,
                        origin = origin,
                        responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("k1", kid, encPriv, alg)),
                        requireApv = true,
                        trustManager = fix.trustManager,
                        documentTypeRepository = fix.docTypeRepo,
                        atTime = now,
                    )
                    assertEquals(OpenId4VpVerificationStatus.VERIFIED, dcVerified.status, "DC API $alg: ${dcVerified.errorMessage}")
                    assertTrue(dcVerified.wasEncrypted)
                    assertTrue(dcVerified.jweDecrypted)
                    assertNull(dcVerified.apvVerified, "JOSE-HPKE uses session_info rather than ECDH-ES apv")
                    assertTrue(
                        dcVerified.encryptionSummary.orEmpty().contains("alg=${alg.joseAlgorithmIdentifier}"),
                        "Unexpected summary: ${dcVerified.encryptionSummary}",
                    )
                    if (alg.isJoseHpkeIntegrated) {
                        assertTrue(dcVerified.encryptionSummary.orEmpty().contains("HPKE Integrated"))
                    }

                    // Wrong origin must fail HPKE session_info AEAD authentication
                    val wrongOriginRes = verifyOpenId4VpDcApiResponse(
                        protocol = dcReq.dcApiProtocol,
                        responseData = dcApiData,
                        authorizationRequest = dcReq,
                        origin = "https://attacker.example",
                        responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("k1", kid, encPriv, alg)),
                        requireApv = true,
                        trustManager = fix.trustManager,
                        documentTypeRepository = fix.docTypeRepo,
                        atTime = now,
                    )
                    assertEquals(OpenId4VpVerificationStatus.FAILED, wrongOriginRes.status)
                    assertFalse(wrongOriginRes.jweDecrypted)

                    // --- URI Scheme (direct_post.jwt) ---
                    val dpDraft = OpenId4VpRequestDraft(
                        credentials = listOf(mdlQuery),
                        transportMode = OpenId4VpTransportMode.URI_SCHEME,
                        authMode = OpenId4VpRequestAuthMode.SIGNED,
                        encryptResponse = true,
                        includeState = true,
                        responseEncryptionKeys = listOf(
                            OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, kid, alg)
                        ),
                    )
                    val dpReq = buildOpenId4VpAuthorizationRequest(
                        draft = dpDraft,
                        dcqlQuery = draftToDcqlQuery(dpDraft),
                        nonce = "dp-nonce-${alg.name}",
                        state = "dp-state-${alg.name}",
                        origin = origin,
                        responseUri = responseUri,
                        responseEncryptionKeys = listOf(
                            OpenId4VpResponseEncryptionKeyMaterial(encPriv.publicKey, kid, alg)
                        ),
                        signerIdentities = listOf(verifierIdentity),
                        creationTime = now,
                    )
                    val dpTranscript = dpReq.computeSessionTranscript()
                    val dpDevResp = buildDeviceResponse(sessionTranscript = dpTranscript, status = DeviceResponse.STATUS_OK) {
                        addDocument(
                            credential = fix.mdlCred,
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
                    val dpParams = AuthorizationResponse.Success(
                        vpToken = buildVpToken { addDeviceResponse("mdl", dpDevResp) },
                        state = dpReq.state,
                    ).toEncryptedDirectPostParams(authorizationRequest = dpReq)

                    val dpVerified = verifyOpenId4VpDirectPostResponse(
                        params = dpParams,
                        authorizationRequest = dpReq,
                        responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("k1", kid, encPriv, alg)),
                        requireApv = true,
                        trustManager = fix.trustManager,
                        documentTypeRepository = fix.docTypeRepo,
                        atTime = now,
                    )
                    assertEquals(OpenId4VpVerificationStatus.VERIFIED, dpVerified.status, "Direct Post $alg: ${dpVerified.errorMessage}")
                    assertTrue(dpVerified.jweDecrypted)
                    assertEquals(true, dpVerified.stateVerified)
                    assertNull(dpVerified.apvVerified)
                } finally {
                    encPriv.close()
                }
            }

            // Multi-key keyless jwks mixing ECDH-ES + HPKE-0 + HPKE-0-KE selects by alg
            val kEcdh = createOpenId4VpEncryptionPrivateKey(Algorithm.ECDH_ES, EcCurve.P256)
            val kHpkeInt = createOpenId4VpEncryptionPrivateKey(Algorithm.HPKE_0)
            val kHpkeKe = createOpenId4VpEncryptionPrivateKey(Algorithm.HPKE_0_KE)
            try {
                val multiDraft = OpenId4VpRequestDraft(
                    credentials = listOf(mdlQuery),
                    transportMode = OpenId4VpTransportMode.W3C_DC_API,
                    authMode = OpenId4VpRequestAuthMode.UNSIGNED,
                    encryptResponse = true,
                    responseEncryptionKeys = listOf(
                        OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, "", Algorithm.ECDH_ES),
                        OpenId4VpResponseEncryptionKeyDraft("k2", EcCurve.P256, "", Algorithm.HPKE_0),
                        OpenId4VpResponseEncryptionKeyDraft("k3", EcCurve.P256, "", Algorithm.HPKE_0_KE),
                    ),
                )
                val multiReq = buildOpenId4VpAuthorizationRequest(
                    draft = multiDraft,
                    dcqlQuery = draftToDcqlQuery(multiDraft),
                    nonce = "nonce-multi-hpke",
                    state = null,
                    origin = origin,
                    responseUri = null,
                    responseEncryptionKeys = listOf(
                        OpenId4VpResponseEncryptionKeyMaterial(kEcdh.publicKey, null, Algorithm.ECDH_ES),
                        OpenId4VpResponseEncryptionKeyMaterial(kHpkeInt.publicKey, null, Algorithm.HPKE_0),
                        OpenId4VpResponseEncryptionKeyMaterial(kHpkeKe.publicKey, null, Algorithm.HPKE_0_KE),
                    ),
                    signerIdentities = emptyList(),
                    creationTime = now,
                )
                val transcriptForHpkeKe = multiReq.computeSessionTranscript(
                    origin = origin,
                    responseEncryptionKey = kHpkeKe.publicKey,
                    responseEncryptionAlg = Algorithm.HPKE_0_KE,
                )
                val devResp = buildDeviceResponse(sessionTranscript = transcriptForHpkeKe, status = DeviceResponse.STATUS_OK) {
                    addDocument(
                        credential = fix.mdlCred,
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
                val hpkeKeData = AuthorizationResponse.Success(
                    vpToken = buildVpToken { addDeviceResponse("mdl", devResp) },
                    state = null,
                ).toEncryptedDcApiData(
                    recipientPublicKey = kHpkeKe.publicKey,
                    encAlgorithm = Algorithm.A256GCM,
                    nonce = multiReq.nonce,
                    kid = null,
                    alg = Algorithm.HPKE_0_KE,
                    origin = origin,
                )
                val multiSessionKeys = listOf(
                    OpenId4VpSessionEncryptionKey("k1", null, kEcdh, Algorithm.ECDH_ES),
                    OpenId4VpSessionEncryptionKey("k2", null, kHpkeInt, Algorithm.HPKE_0),
                    OpenId4VpSessionEncryptionKey("k3", null, kHpkeKe, Algorithm.HPKE_0_KE),
                )
                val multiRes = verifyOpenId4VpDcApiResponse(
                    protocol = multiReq.dcApiProtocol,
                    responseData = hpkeKeData,
                    authorizationRequest = multiReq,
                    origin = origin,
                    responseEncryptionKeys = multiSessionKeys,
                    requireApv = true,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.VERIFIED, multiRes.status, multiRes.errorMessage)
                assertTrue(multiRes.encryptionSummary.orEmpty().contains("alg=HPKE-0-KE"))

                // Cross-algorithm substitution: ECDH-ES JWE sent to a key advertised as HPKE-0 must fail
                val crossAlgJwe = AuthorizationResponse.Success(
                    vpToken = buildVpToken { addDeviceResponse("mdl", devResp) },
                    state = null,
                ).toEncryptedDcApiData(
                    recipientPublicKey = kHpkeInt.publicKey,
                    encAlgorithm = Algorithm.A256GCM,
                    nonce = multiReq.nonce,
                    kid = null,
                    alg = Algorithm.ECDH_ES,
                )
                val crossAlgFail = verifyOpenId4VpDcApiResponse(
                    protocol = multiReq.dcApiProtocol,
                    responseData = crossAlgJwe,
                    authorizationRequest = multiReq,
                    origin = origin,
                    responseEncryptionKeys = listOf(OpenId4VpSessionEncryptionKey("k2", null, kHpkeInt, Algorithm.HPKE_0)),
                    requireApv = false,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.FAILED, crossAlgFail.status)
                assertFalse(crossAlgFail.jweDecrypted)

                // (a) DC API selectedAlg pinning when clientMetadata omits jwks:
                //     ECDH-ES JWE MUST be rejected when session key is pinned to HPKE-0,
                //     while valid HPKE-0 JWE succeeds.
                val noJwksDcReq = AuthorizationRequest.fromJson(
                    buildJsonObject {
                        put("response_type", "vp_token")
                        put("response_mode", "dc_api.jwt")
                        put("nonce", "nonce-no-jwks-pin")
                        put("dcql_query", draftToDcqlQuery(multiDraft).toJson())
                    }
                )
                val noJwksTranscript = noJwksDcReq.computeSessionTranscript(
                    origin = origin,
                    responseEncryptionKey = kHpkeInt.publicKey,
                    responseEncryptionAlg = Algorithm.HPKE_0,
                )
                val noJwksDevResp = buildDeviceResponse(sessionTranscript = noJwksTranscript, status = DeviceResponse.STATUS_OK) {
                    addDocument(
                        credential = fix.mdlCred,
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
                val noJwksEcdhDowngrade = AuthorizationResponse.Success(
                    vpToken = buildVpToken { addDeviceResponse("mdl", noJwksDevResp) },
                    state = null,
                ).toEncryptedDcApiData(
                    recipientPublicKey = kHpkeInt.publicKey,
                    encAlgorithm = Algorithm.A128GCM,
                    nonce = noJwksDcReq.nonce,
                    kid = "pin-1",
                    alg = Algorithm.ECDH_ES,
                )
                val noJwksDowngradeFail = verifyOpenId4VpDcApiResponse(
                    protocol = noJwksDcReq.dcApiProtocol,
                    responseData = noJwksEcdhDowngrade,
                    authorizationRequest = noJwksDcReq,
                    origin = origin,
                    responseEncryptionKeys = listOf(
                        OpenId4VpSessionEncryptionKey("k-pin", "pin-1", kHpkeInt, Algorithm.HPKE_0)
                    ),
                    requireApv = false,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.FAILED, noJwksDowngradeFail.status)
                assertFalse(noJwksDowngradeFail.jweDecrypted)

                val noJwksValidHpke = AuthorizationResponse.Success(
                    vpToken = buildVpToken { addDeviceResponse("mdl", noJwksDevResp) },
                    state = null,
                ).toEncryptedDcApiData(
                    recipientPublicKey = kHpkeInt.publicKey,
                    encAlgorithm = null,
                    nonce = noJwksDcReq.nonce,
                    kid = "pin-1",
                    alg = Algorithm.HPKE_0,
                    origin = origin,
                )
                val noJwksValidRes = verifyOpenId4VpDcApiResponse(
                    protocol = noJwksDcReq.dcApiProtocol,
                    responseData = noJwksValidHpke,
                    authorizationRequest = noJwksDcReq,
                    origin = origin,
                    responseEncryptionKeys = listOf(
                        OpenId4VpSessionEncryptionKey("k-pin", "pin-1", kHpkeInt, Algorithm.HPKE_0)
                    ),
                    requireApv = true,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.VERIFIED, noJwksValidRes.status, noJwksValidRes.errorMessage)
                assertTrue(noJwksValidRes.jweDecrypted)
                assertNull(noJwksValidRes.apvVerified)

                // (b) Candidate whose cand.alg conflicts with clientMetadata.jwks MUST NOT be
                //     silently rewritten to ECDH-ES (both DC API and Direct Post).
                val ecdhAdvertisedDraft = OpenId4VpRequestDraft(
                    credentials = listOf(mdlQuery),
                    transportMode = OpenId4VpTransportMode.W3C_DC_API,
                    authMode = OpenId4VpRequestAuthMode.UNSIGNED,
                    encryptResponse = true,
                    responseEncryptionKeys = listOf(
                        OpenId4VpResponseEncryptionKeyDraft("k1", EcCurve.P256, "conflict-kid", Algorithm.ECDH_ES)
                    ),
                )
                val ecdhAdvertisedReq = buildOpenId4VpAuthorizationRequest(
                    draft = ecdhAdvertisedDraft,
                    dcqlQuery = draftToDcqlQuery(ecdhAdvertisedDraft),
                    nonce = "nonce-alg-conflict",
                    state = null,
                    origin = origin,
                    responseUri = null,
                    responseEncryptionKeys = listOf(
                        OpenId4VpResponseEncryptionKeyMaterial(kEcdh.publicKey, "conflict-kid", Algorithm.ECDH_ES)
                    ),
                    signerIdentities = emptyList(),
                    creationTime = now,
                )
                val ecdhValidPayload = AuthorizationResponse.Success(
                    vpToken = buildVpToken { addDeviceResponse("mdl", devResp) },
                    state = null,
                ).toEncryptedDcApiData(authorizationRequest = ecdhAdvertisedReq)
                val conflictingCandDcFail = verifyOpenId4VpDcApiResponse(
                    protocol = ecdhAdvertisedReq.dcApiProtocol,
                    responseData = ecdhValidPayload,
                    authorizationRequest = ecdhAdvertisedReq,
                    origin = origin,
                    responseEncryptionKeys = listOf(
                        OpenId4VpSessionEncryptionKey("k1", "conflict-kid", kEcdh, Algorithm.HPKE_0)
                    ),
                    requireApv = false,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.FAILED, conflictingCandDcFail.status)
                assertFalse(conflictingCandDcFail.jweDecrypted)

                val dpConflictDraft = ecdhAdvertisedDraft.copy(
                    transportMode = OpenId4VpTransportMode.URI_SCHEME,
                    authMode = OpenId4VpRequestAuthMode.SIGNED,
                    includeState = false,
                )
                val dpConflictReq = buildOpenId4VpAuthorizationRequest(
                    draft = dpConflictDraft,
                    dcqlQuery = draftToDcqlQuery(dpConflictDraft),
                    nonce = "nonce-dp-conflict",
                    state = null,
                    origin = origin,
                    responseUri = responseUri,
                    responseEncryptionKeys = listOf(
                        OpenId4VpResponseEncryptionKeyMaterial(kEcdh.publicKey, "conflict-kid", Algorithm.ECDH_ES)
                    ),
                    signerIdentities = listOf(verifierIdentity),
                    creationTime = now,
                )
                val dpEcdhParams = AuthorizationResponse.Success(
                    vpToken = buildVpToken { addDeviceResponse("mdl", devResp) },
                    state = null,
                ).toEncryptedDirectPostParams(authorizationRequest = dpConflictReq)
                val conflictingCandDpFail = verifyOpenId4VpDirectPostResponse(
                    params = dpEcdhParams,
                    authorizationRequest = dpConflictReq,
                    responseEncryptionKeys = listOf(
                        OpenId4VpSessionEncryptionKey("k1", "conflict-kid", kEcdh, Algorithm.HPKE_0)
                    ),
                    requireApv = false,
                    trustManager = fix.trustManager,
                    documentTypeRepository = fix.docTypeRepo,
                    atTime = now,
                )
                assertEquals(OpenId4VpVerificationStatus.FAILED, conflictingCandDpFail.status)
                assertFalse(conflictingCandDpFail.jweDecrypted)
            } finally {
                kEcdh.close()
                kHpkeInt.close()
                kHpkeKe.close()
            }
        } finally {
            signer.privateKey.close()
        }
    }

    @Test
    fun joseHpkePreviewPanelUiSelection() = runTest {
        suspend fun awaitBrowserTick(ms: Int = 50) {
            Promise<Unit> { resolve, _ ->
                window.setTimeout({ resolve(Unit) }, ms)
            }.await()
        }
        val container = document.createElement("div")
        document.body!!.appendChild(container)
        val root = createRoot(container.unsafeCast<Element>())
        var latestDraft = OpenId4VpRequestDraft()

        val harness = FC<Props> {
            var currentDraft by useState { OpenId4VpRequestDraft() }
            OpenId4VpPreviewPanel {
                this.draft = currentDraft
                this.onChangeDraft = { next ->
                    latestDraft = next
                    currentDraft = next
                }
                this.previewRequest = null
                this.previewTranscriptHex = ""
                this.previewError = ""
                this.dcApiAvailable = false
                this.isInvoking = false
                this.invokeError = ""
                this.onInvokeDcApi = {}
                this.onStartUriScheme = {}
                this.onShareShortLink = {}
                this.onOpenTrustedIssuers = {}
                this.onVerifyManualResponse = {}
            }
        }

        try {
            root.render(harness.create())
            repeat(20) {
                awaitBrowserTick(40)
                if (container.querySelector("select[title='JWE response encryption algorithm (alg)']") != null) {
                    return@repeat
                }
            }
            val algSelect = container.querySelector("select[title='JWE response encryption algorithm (alg)']")
                as? org.w3c.dom.HTMLSelectElement
            assertNotNull(algSelect, "Expected JWE response encryption algorithm selector")
            assertNotNull(
                container.querySelector("select[title='ECDH-ES elliptic curve']"),
                "Expected curve selector when ECDH-ES is selected",
            )

            // Switch to HPKE-0 (Integrated Encryption)
            val selDyn: dynamic = algSelect
            val hpke0Value = "HPKE-0"
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');" +
                    "d.set.call(selDyn, hpke0Value);" +
                    "selDyn.dispatchEvent(new Event('change', { bubbles: true }));"
            )
            repeat(20) {
                awaitBrowserTick(40)
                if (latestDraft.responseEncryptionKeys.firstOrNull()?.alg == Algorithm.HPKE_0) return@repeat
            }
            assertEquals(Algorithm.HPKE_0, latestDraft.responseEncryptionKeys.single().alg)
            assertNull(
                container.querySelector("select[title='ECDH-ES elliptic curve']"),
                "Curve selector should be hidden for JOSE-HPKE",
            )
            val textAfterHpke0 = container.textContent.orEmpty()
            assertTrue(textAfterHpke0.contains("Integrated"), "Expected Integrated badge: $textAfterHpke0")
            assertTrue(textAfterHpke0.contains("session_info"), "Expected session_info note: $textAfterHpke0")
            assertTrue(
                textAfterHpke0.contains("enc: omitted (HPKE Integrated)"),
                "Expected omitted enc summary for HPKE Integrated: $textAfterHpke0",
            )

            // Switch to HPKE-0-KE (Key Encryption)
            val hpke0KeValue = "HPKE-0-KE"
            js(
                "var d = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value');" +
                    "d.set.call(selDyn, hpke0KeValue);" +
                    "selDyn.dispatchEvent(new Event('change', { bubbles: true }));"
            )
            repeat(20) {
                awaitBrowserTick(40)
                if (latestDraft.responseEncryptionKeys.firstOrNull()?.alg == Algorithm.HPKE_0_KE) return@repeat
            }
            assertEquals(Algorithm.HPKE_0_KE, latestDraft.responseEncryptionKeys.single().alg)
            val textAfterKe = container.textContent.orEmpty()
            assertTrue(textAfterKe.contains("Key Enc"), "Expected Key Enc badge: $textAfterKe")
            assertFalse(
                textAfterKe.contains("enc: omitted (HPKE Integrated)"),
                "HPKE Key Encryption must not show omitted enc summary",
            )
        } finally {
            root.unmount()
            container.remove()
        }
    }
}
