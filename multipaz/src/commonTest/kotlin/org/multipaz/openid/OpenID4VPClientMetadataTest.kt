package org.multipaz.openid

import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockEngineConfig
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.http.parseUrlEncodedParameters
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborInt
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPublicKeyOkp
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkDocumentData
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.presentment.PresentmentCannotSatisfyRequestException
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.digitalCredentialsPresentment
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.RequestedClaim
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.truncateToWholeSeconds
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.OpenID4VPDcResponse
import org.multipaz.verification.OpenID4VPPresentmentRecord
import org.multipaz.verification.QueryData
import org.multipaz.verification.VerificationSession
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifierIdentity
import org.multipaz.webtoken.buildJwt
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Instant

class OpenID4VPClientMetadataTest {
    companion object {
        private const val ORIGIN = "https://verifier.invalid"
        private const val RESPONSE_URI = "https://verifier.invalid/response"
        private const val DNS_NAME = "verifier.invalid"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
    }

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private suspend fun createEd25519PublicKey(): EcPublicKey =
        if (EcCurve.ED25519 in Crypto.supportedCurves) {
            Crypto.createEcPrivateKey(EcCurve.ED25519).publicKey
        } else {
            EcPublicKeyOkp(EcCurve.ED25519, ByteString(ByteArray(32) { 1 }))
        }

    private suspend fun createVerifierIdentity(harness: DocumentStoreTestHarness): VerifierIdentity {
        harness.initialize()
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCerts = harness.readerRootKey.certChain.certificates
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = key.publicKey,
            subject = X500Name.fromName("CN=OpenID4VP Test Reader"),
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

    private suspend fun createP384DsKey(harness: DocumentStoreTestHarness): AsymmetricKey.X509Certified {
        harness.initialize()
        val dsPrivateKey = Crypto.createEcPrivateKey(EcCurve.P384)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = harness.iacaKey,
            dsKey = dsPrivateKey.publicKey,
            subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST DS P384"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        )
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(dsCert)),
            privateKey = dsPrivateKey,
        )
    }

    private suspend fun createMlDsa44DsKey(harness: DocumentStoreTestHarness): AsymmetricKey.X509Certified {
        harness.initialize()
        val iacaRoot = AsymmetricKey.ephemeral(Algorithm.ML_DSA_44) as AsymmetricKey.AnonymousExplicit
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = iacaRoot,
            subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST IACA ML-DSA-44"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            issuerAltNameUrl = "https://github.com/openwallet-foundation-labs/identity-credential",
            crlUrl = "https://github.com/openwallet-foundation-labs/identity-credential/crl",
        )
        val dsKeyRaw = AsymmetricKey.ephemeral(Algorithm.ML_DSA_44) as AsymmetricKey.AnonymousExplicit
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(listOf(iacaCert)),
                privateKey = iacaRoot.privateKey,
                algorithm = Algorithm.ML_DSA_44,
            ),
            dsKey = dsKeyRaw.publicKey,
            subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST DS ML-DSA-44"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        )
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(dsCert, iacaCert)),
            privateKey = dsKeyRaw.privateKey,
            algorithm = Algorithm.ML_DSA_44,
        )
    }

    private fun mdlDcql(format: String = "mso_mdoc", id: String = "mdl"): JsonObject =
        Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "$id",
                    "format": "$format",
                    "meta": {
                      "doctype_value": "${DrivingLicense.MDL_DOCTYPE}"${
                if (format == "mso_mdoc_zk") {
                    """,
                      "zk_system_type": [{
                        "system": "mock_zk",
                        "id": "mock_1_attr",
                        "num_attributes": 1
                      }]"""
                } else {
                    ""
                }
            }
                    },
                    "claims": [
                      { "path": ["${DrivingLicense.MDL_NAMESPACE}", "family_name"] }
                    ]
                  }]
                }
            """.trimIndent()
        ).jsonObject

    private fun pidSdJwtDcql(id: String = "pid"): JsonObject =
        Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "$id",
                    "format": "dc+sd-jwt",
                    "meta": {
                      "vct_values": ["${EUPersonalID.EUPID_VCT}"]
                    },
                    "claims": [
                      { "path": ["family_name"] }
                    ]
                  }]
                }
            """.trimIndent()
        ).jsonObject

    private fun signedRequestClaims(requestObj: JsonObject): JsonObject {
        val jws = requestObj["request"]!!.jsonPrimitive.content
        return Json.decodeFromString<JsonObject>(jws.split('.')[1].fromBase64Url().decodeToString())
    }

    private fun requesterIdentitiesFromRequest(requestObj: JsonObject): List<OpenID4VPRequesterIdentity> {
        val jws = requestObj["request"]!!.jsonPrimitive.content
        val info = JsonWebSignature.getInfo(jws)
        return listOf(OpenID4VPRequesterIdentity(info.x5c!!, CLIENT_ID))
    }

    private fun replaceClientMetadata(
        baseClaims: JsonObject,
        clientMetadata: JsonObject?,
    ): JsonObject = buildJsonObject {
        for ((k, v) in baseClaims) {
            if (k != "client_metadata") {
                put(k, v)
            }
        }
        if (clientMetadata != null) {
            put("client_metadata", clientMetadata)
        }
    }

    @Test
    fun clientMetadataParsingAndValidation() = runTest {
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val jwk = OpenID4VPClientMetadata.createEncryptionJwk(encKey, kid = "k1")
        val metadata = OpenID4VPClientMetadata(
            vpFormatsSupported = OpenID4VPVpFormatsSupported.default(),
            jwks = listOf(jwk),
            encryptedResponseEncValuesSupported = listOf("A256GCM", "A128CBC-HS256"),
        )
        val roundTripped = OpenID4VPClientMetadata.fromJson(metadata.toJson())
        assertEquals(metadata, roundTripped)

        // Constructor guards
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPVpFormatsSupported()
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPVpFormatsSupported.MsoMdocFormat(issuerAuthAlgValues = emptyList())
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPVpFormatsSupported.MsoMdocFormat(deviceAuthAlgValues = emptyList())
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPVpFormatsSupported.SdJwtVcFormat(sdJwtAlgValues = emptyList())
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPVpFormatsSupported.SdJwtVcFormat(kbJwtAlgValues = listOf(" "))
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPClientMetadata(encryptedResponseEncValuesSupported = emptyList())
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPClientMetadata(encryptedResponseEncValuesSupported = listOf(""))
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.defaultMsoMdocFormat(),
                otherFormats = mapOf("mso_mdoc" to buildJsonObject { }),
            )
        }

        // Strict JSON parsing rejections
        val badVpFormatsJsons = listOf(
            buildJsonObject { },
            buildJsonObject { put("mso_mdoc", "not-an-object") },
            buildJsonObject {
                putJsonObject("mso_mdoc") {
                    putJsonArray("issuerauth_alg_values") { }
                }
            },
            buildJsonObject {
                putJsonObject("mso_mdoc") {
                    put("issuerauth_alg_values", JsonPrimitive("not-array"))
                }
            },
            buildJsonObject {
                putJsonObject("mso_mdoc") {
                    putJsonArray("issuerauth_alg_values") { add("-7") }
                }
            },
            buildJsonObject {
                putJsonObject("mso_mdoc") {
                    putJsonArray("deviceauth_alg_values") { add(1.5) }
                }
            },
            buildJsonObject {
                putJsonObject("mso_mdoc") {
                    putJsonArray("deviceauth_alg_values") { add(true) }
                }
            },
            buildJsonObject {
                putJsonObject("dc+sd-jwt") {
                    putJsonArray("sd-jwt_alg_values") { }
                }
            },
            buildJsonObject {
                putJsonObject("dc+sd-jwt") {
                    putJsonArray("kb-jwt_alg_values") { add(123) }
                }
            },
            buildJsonObject {
                putJsonObject("dc+sd-jwt") {
                    putJsonArray("kb-jwt_alg_values") { add("  ") }
                }
            },
        )
        for (bad in badVpFormatsJsons) {
            assertFailsWith<IllegalArgumentException> {
                OpenID4VPVpFormatsSupported.fromJson(bad)
            }
        }

        val badClientMetadataJsons = listOf(
            buildJsonObject { put("vp_formats_supported", "not-object") },
            buildJsonObject { put("jwks", "not-object") },
            buildJsonObject { putJsonObject("jwks") { put("keys", "not-array") } },
            buildJsonObject {
                putJsonObject("jwks") {
                    putJsonArray("keys") { add("not-object") }
                }
            },
            buildJsonObject { put("encrypted_response_enc_values_supported", "A128GCM") },
            buildJsonObject { putJsonArray("encrypted_response_enc_values_supported") { } },
            buildJsonObject {
                putJsonArray("encrypted_response_enc_values_supported") { add(" ") }
            },
            buildJsonObject {
                putJsonArray("encrypted_response_enc_values_supported") { add(42) }
            },
        )
        for (bad in badClientMetadataJsons) {
            assertFailsWith<IllegalArgumentException> {
                OpenID4VPClientMetadata.fromJson(bad)
            }
        }

        // createEncryptionJwk guards
        val edKey = createEd25519PublicKey()
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPClientMetadata.createEncryptionJwk(edKey)
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPClientMetadata.createEncryptionJwk(encKey, kid = " ")
        }
    }

    @Test
    fun generateRequestFormatScopingDefaultsAndMismatches() = runTest {
        val harness = DocumentStoreTestHarness()
        val verifierId = createVerifierIdentity(harness)
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val expectedThumbprintKid = encKey.toJwkThumbprint(Algorithm.SHA256).toBase64Url()

        // 1. mdoc-only DCQL emits only mso_mdoc
        val mdocReq = signedRequestClaims(
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "nonce-1",
                responseEncryptionKey = encKey,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql("mso_mdoc"),
            )
        )
        val mdocMeta = OpenID4VPClientMetadata.fromJson(mdocReq["client_metadata"]!!.jsonObject)
        assertNotNull(mdocMeta.vpFormatsSupported?.msoMdoc)
        assertNull(mdocMeta.vpFormatsSupported?.msoMdocZk)
        assertNull(mdocMeta.vpFormatsSupported?.sdJwtVc)
        assertEquals(
            OpenID4VPClientMetadata.DEFAULT_ENCRYPTED_RESPONSE_ENC_VALUES,
            mdocMeta.encryptedResponseEncValuesSupported,
        )
        assertEquals(expectedThumbprintKid, mdocMeta.jwks.single()["kid"]!!.jsonPrimitive.content)

        // 2. mso_mdoc_zk-only DCQL emits only mso_mdoc_zk
        val zkReq = signedRequestClaims(
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "nonce-2",
                responseEncryptionKey = encKey,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql("mso_mdoc_zk"),
            )
        )
        val zkMeta = OpenID4VPClientMetadata.fromJson(zkReq["client_metadata"]!!.jsonObject)
        assertNull(zkMeta.vpFormatsSupported?.msoMdoc)
        assertNotNull(zkMeta.vpFormatsSupported?.msoMdocZk)
        assertNull(zkMeta.vpFormatsSupported?.sdJwtVc)

        // 3. dc+sd-jwt-only DCQL emits only dc+sd-jwt
        val sdJwtReq = signedRequestClaims(
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "nonce-3",
                responseEncryptionKey = encKey,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = pidSdJwtDcql(),
            )
        )
        val sdJwtMeta = OpenID4VPClientMetadata.fromJson(sdJwtReq["client_metadata"]!!.jsonObject)
        assertNull(sdJwtMeta.vpFormatsSupported?.msoMdoc)
        assertNull(sdJwtMeta.vpFormatsSupported?.msoMdocZk)
        assertNotNull(sdJwtMeta.vpFormatsSupported?.sdJwtVc)

        // 4. Combined mdoc + sd-jwt DCQL emits both
        val combinedDcql = Json.parseToJsonElement(
            """
                {
                  "credentials": [
                    ${mdlDcql("mso_mdoc")["credentials"]!!.jsonArray[0]},
                    ${pidSdJwtDcql()["credentials"]!!.jsonArray[0]}
                  ]
                }
            """.trimIndent()
        ).jsonObject
        val combinedReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-4",
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = combinedDcql,
        )
        val combinedMeta = OpenID4VPClientMetadata.fromJson(combinedReq["client_metadata"]!!.jsonObject)
        assertNotNull(combinedMeta.vpFormatsSupported?.msoMdoc)
        assertNotNull(combinedMeta.vpFormatsSupported?.sdJwtVc)
        assertTrue(combinedMeta.jwks.isEmpty())
        assertNull(combinedMeta.encryptedResponseEncValuesSupported)

        // 5. Custom clientMetadata + responseEncryptionKeyId
        val customJwk = OpenID4VPClientMetadata.createEncryptionJwk(encKey, kid = "custom-kid")
        val customMetaInput = OpenID4VPClientMetadata(
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat.fromAlgorithms(
                    issuerAuthAlgorithms = listOf(Algorithm.ESP256),
                    deviceAuthAlgorithms = listOf(Algorithm.ESP256),
                )
            ),
            jwks = listOf(customJwk),
            encryptedResponseEncValuesSupported = listOf("A128CBC-HS256"),
        )
        val customReq = signedRequestClaims(
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "nonce-5",
                responseEncryptionKey = encKey,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                responseUri = RESPONSE_URI,
                dcqlQuery = mdlDcql(),
                clientMetadata = customMetaInput,
                responseEncryptionKeyId = "custom-kid",
            )
        )
        assertEquals(customMetaInput, OpenID4VPClientMetadata.fromJson(customReq["client_metadata"]!!.jsonObject))

        // 6. Consistency rejections
        val otherKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val edKey = createEd25519PublicKey()

        // Blank kid
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n",
                responseEncryptionKey = encKey,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                responseEncryptionKeyId = " ",
            )
        }
        // kid without responseEncryptionKey
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n",
                responseEncryptionKey = null,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                responseEncryptionKeyId = "k1",
            )
        }
        // jwks without responseEncryptionKey
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n",
                responseEncryptionKey = null,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                clientMetadata = OpenID4VPClientMetadata(jwks = listOf(customJwk)),
            )
        }
        // encryptedResponseEncValuesSupported without responseEncryptionKey
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n",
                responseEncryptionKey = null,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                clientMetadata = OpenID4VPClientMetadata(
                    encryptedResponseEncValuesSupported = listOf("A128GCM"),
                ),
            )
        }
        // Non-key-agreement encryption key
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n",
                responseEncryptionKey = edKey,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
            )
        }
        // responseEncryptionKey absent from clientMetadata.jwks
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n",
                responseEncryptionKey = otherKey,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                clientMetadata = OpenID4VPClientMetadata(jwks = listOf(customJwk)),
            )
        }
        // responseEncryptionKeyId mismatches kid in clientMetadata.jwks
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n",
                responseEncryptionKey = encKey,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                clientMetadata = OpenID4VPClientMetadata(jwks = listOf(customJwk)),
                responseEncryptionKeyId = "wrong-kid",
            )
        }
        // Unsupported encrypted_response_enc_values_supported
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n",
                responseEncryptionKey = encKey,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                clientMetadata = OpenID4VPClientMetadata(
                    encryptedResponseEncValuesSupported = listOf("A999GCM"),
                ),
            )
        }
        // generateVerificationSessionForDcql validation guards
        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.generateVerificationSessionForDcql(
                requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
                dcql = mdlDcql().toString(),
                origin = ORIGIN,
                clientMetadata = OpenID4VPClientMetadata(jwks = listOf(customJwk)),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.generateVerificationSessionForDcql(
                requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
                dcql = mdlDcql().toString(),
                origin = ORIGIN,
                responseEncryptionKeyCurve = EcCurve.ED25519,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.generateVerificationSessionForDcql(
                requestTypes = setOf(
                    VerificationSession.RequestType.DC_OPENID4VP,
                    VerificationSession.RequestType.DC_ISO_18013,
                ),
                dcql = mdlDcql().toString(),
                origin = ORIGIN,
                responseEncryptionKeyCurve = EcCurve.P384,
            )
        }
    }

    @Test
    fun walletJwksKeySelectionAndThumbprint() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val verifierId = createVerifierIdentity(harness)

        val sigKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val otherEcKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val encP384Key = Crypto.createEcPrivateKey(EcCurve.P384)
        val nonce = "nonce-jwks-select"

        val sigJwk = sigKey.toJwk(
            additionalClaims = buildJsonObject {
                put("kid", "sig-1")
                put("use", "sig")
                put("alg", "ES256")
            }
        )
        val rsaSigJwk = buildJsonObject {
            put("kty", "RSA")
            put("use", "enc")
            put("kid", "rsa-1")
            put("n", "AQAB")
            put("e", "AQAB")
        }
        val wrongAlgJwk = otherEcKey.toJwk(
            additionalClaims = buildJsonObject {
                put("kid", "wrong-alg")
                put("use", "enc")
                put("alg", "ECDH-ES+A128KW")
            }
        )
        val missingAlgJwk = otherEcKey.toJwk(
            additionalClaims = buildJsonObject {
                put("kid", "missing-alg")
                put("use", "enc")
            }
        )
        val validP384Jwk = OpenID4VPClientMetadata.createEncryptionJwk(
            publicKey = encP384Key.publicKey,
            kid = "enc-p384",
        )

        val baseReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = nonce,
            responseEncryptionKey = encP384Key.publicKey,
            verifierIdentities = listOf(verifierId),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = RESPONSE_URI,
            dcqlQuery = mdlDcql(),
        )
        val baseClaims = signedRequestClaims(baseReq)
        val identities = requesterIdentitiesFromRequest(baseReq)

        val multiKeyClaims = replaceClientMetadata(
            baseClaims,
            buildJsonObject {
                put("vp_formats_supported", baseClaims["client_metadata"]!!.jsonObject["vp_formats_supported"]!!)
                putJsonObject("jwks") {
                    putJsonArray("keys") {
                        add(sigJwk)
                        add(rsaSigJwk)
                        add(wrongAlgJwk)
                        add(missingAlgJwk)
                        add(validP384Jwk)
                    }
                }
            },
        )
        val response = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
            appId = null,
            origin = ORIGIN,
            request = multiKeyClaims,
            requesterIdentities = identities,
            expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
        )
        val jwe = response.response["response"]!!.jsonPrimitive.content
        val header = Json.decodeFromString<JsonObject>(jwe.split('.')[0].fromBase64Url().decodeToString())
        assertEquals("enc-p384", header["kid"]!!.jsonPrimitive.content)

        // Decrypt with P-384 key and verify SessionTranscript handover bound the selected P-384 thumbprint
        val decrypted = JsonWebEncryption.decrypt(
            encryptedJwt = jwe,
            recipientKey = AsymmetricKey.AnonymousExplicit(encP384Key),
        )
        val mdocB64 = decrypted["vp_token"]!!.jsonObject["mdl"]!!.jsonArray[0].jsonPrimitive.content
        val deviceResponse = DeviceResponse.fromDataItem(Cbor.decode(mdocB64.fromBase64Url()))
        val expectedTranscript = VerificationUtil.vpSessionTranscript(
            encryptionPrivateKey = encP384Key,
            requestorId = CLIENT_ID,
            nonce = nonce,
            responseUri = RESPONSE_URI,
        )
        // Verifies SessionTranscript + MSO + DeviceAuth
        deviceResponse.verify(sessionTranscript = expectedTranscript)

        // JWK without kid omits 'kid' header in JWE
        val p384NoKidJwk = OpenID4VPClientMetadata.createEncryptionJwk(
            publicKey = encP384Key.publicKey,
            kid = null,
        )
        val noKidClaims = replaceClientMetadata(
            baseClaims,
            buildJsonObject {
                put("vp_formats_supported", baseClaims["client_metadata"]!!.jsonObject["vp_formats_supported"]!!)
                putJsonObject("jwks") {
                    putJsonArray("keys") { add(p384NoKidJwk) }
                }
            },
        )
        val noKidResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
            appId = null,
            origin = ORIGIN,
            request = noKidClaims,
            requesterIdentities = identities,
            expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
        )
        val noKidJwe = noKidResp.response["response"]!!.jsonPrimitive.content
        val noKidHeader = Json.decodeFromString<JsonObject>(noKidJwe.split('.')[0].fromBase64Url().decodeToString())
        assertFalse(noKidHeader.containsKey("kid"))

        // Fallback to omitted 'use' when no 'use=enc' key is present
        val omittedUseJwk = encP384Key.publicKey.toJwk(
            additionalClaims = buildJsonObject {
                put("kid", "omitted-use")
                put("alg", "ECDH-ES")
            }
        )
        val omittedUseClaims = replaceClientMetadata(
            baseClaims,
            buildJsonObject {
                put("vp_formats_supported", baseClaims["client_metadata"]!!.jsonObject["vp_formats_supported"]!!)
                putJsonObject("jwks") {
                    putJsonArray("keys") {
                        add(sigJwk)
                        add(omittedUseJwk)
                    }
                }
            },
        )
        val omittedUseResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
            appId = null,
            origin = ORIGIN,
            request = omittedUseClaims,
            requesterIdentities = identities,
            expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
        )
        val omittedUseHdr = Json.decodeFromString<JsonObject>(
            omittedUseResp.response["response"]!!.jsonPrimitive.content.split('.')[0].fromBase64Url().decodeToString()
        )
        assertEquals("omitted-use", omittedUseHdr["kid"]!!.jsonPrimitive.content)

        // Reject jwks containing only invalid/non-encryption keys or missing client_metadata
        for (badMeta in listOf(
            null,
            buildJsonObject { },
            buildJsonObject { putJsonObject("jwks") { putJsonArray("keys") { } } },
            buildJsonObject { putJsonObject("jwks") { putJsonArray("keys") { add(sigJwk) } } },
            buildJsonObject { putJsonObject("jwks") { putJsonArray("keys") { add(wrongAlgJwk) } } },
            buildJsonObject { putJsonObject("jwks") { putJsonArray("keys") { add(missingAlgJwk) } } },
            buildJsonObject { putJsonObject("jwks") { putJsonArray("keys") { add(rsaSigJwk) } } },
        )) {
            assertFailsWith<IllegalArgumentException> {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = harness.presentmentSource,
                    appId = null,
                    origin = ORIGIN,
                    request = replaceClientMetadata(baseClaims, badMeta),
                    requesterIdentities = identities,
                    expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                )
            }
        }
    }

    @Test
    fun walletEncNegotiationAndZkCompression() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val verifierId = createVerifierIdentity(harness)
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)

        val spec1 = ZkSystemSpec(id = "mock_1_attr", system = "mock_zk").apply {
            addParam("num_attributes", 1)
        }
        val mockZkSystem = object : ZkSystem {
            override val name = "mock_zk"
            override val systemSpecs = listOf(spec1)
            override fun generateProof(
                zkSystemSpec: ZkSystemSpec,
                document: MdocDocument,
                sessionTranscript: DataItem,
                timestamp: Instant,
            ): ZkDocument = ZkDocument(
                documentData = ZkDocumentData(
                    zkSystemSpecId = zkSystemSpec.id,
                    docType = document.docType,
                    timestamp = timestamp.truncateToWholeSeconds(),
                    issuerSigned = document.issuerNamespaces.data.mapValues { (_, items) ->
                        items.mapValues { (_, item) -> item.dataElementValue }
                    },
                    deviceSigned = emptyMap(),
                    msoX5chain = document.issuerCertChain,
                ),
                proof = ByteString(1, 2, 3),
            )

            override fun verifyProof(
                zkDocument: ZkDocument,
                zkSystemSpec: ZkSystemSpec,
                sessionTranscript: DataItem,
                atTime: Instant,
                maxTimestampDrift: Duration,
            ) {}

            override fun getMatchingSystemSpec(
                zkSystemSpecs: List<ZkSystemSpec>,
                requestedClaims: List<RequestedClaim>,
            ): ZkSystemSpec? = zkSystemSpecs.firstOrNull { it.system == name }
        }
        val zkSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = ZkSystemRepository().add(mockZkSystem),
            showConsentPromptFn = ::promptModelSilentConsent,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
        )

        val encJwk = OpenID4VPClientMetadata.createEncryptionJwk(encKey.publicKey, kid = "k1")
        val baseReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-enc",
            responseEncryptionKey = encKey.publicKey,
            verifierIdentities = listOf(verifierId),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = RESPONSE_URI,
            dcqlQuery = mdlDcql("mso_mdoc"),
        )
        val baseClaims = signedRequestClaims(baseReq)
        val identities = requesterIdentitiesFromRequest(baseReq)

        suspend fun headerEncFor(encSupported: List<String>?): JsonObject {
            val req = replaceClientMetadata(
                baseClaims,
                OpenID4VPClientMetadata(
                    vpFormatsSupported = OpenID4VPVpFormatsSupported.defaultFor(mdlDcql()),
                    jwks = listOf(encJwk),
                    encryptedResponseEncValuesSupported = encSupported,
                ).toJson(),
            )
            val resp = OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = harness.presentmentSource,
                appId = null,
                origin = ORIGIN,
                request = req,
                requesterIdentities = identities,
                expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            )
            val jwe = resp.response["response"]!!.jsonPrimitive.content
            return Json.decodeFromString(jwe.split('.')[0].fromBase64Url().decodeToString())
        }

        // 1. Omitted -> A128GCM
        assertEquals("A128GCM", headerEncFor(null)["enc"]!!.jsonPrimitive.content)
        // 2. ["A128GCM", "A256GCM"] -> selects preferred A256GCM
        assertEquals("A256GCM", headerEncFor(listOf("A128GCM", "A256GCM"))["enc"]!!.jsonPrimitive.content)
        // 3. ["A128CBC-HS256"] -> selects A128CBC-HS256
        assertEquals("A128CBC-HS256", headerEncFor(listOf("A128CBC-HS256"))["enc"]!!.jsonPrimitive.content)
        // 4. Unsupported enc -> rejected
        assertFailsWith<IllegalArgumentException> {
            headerEncFor(listOf("A999GCM"))
        }

        // 5. ZK compression: default omits zip, explicit jweCompressionLevel emits zip=DEF
        val zkReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-zk",
            responseEncryptionKey = encKey.publicKey,
            verifierIdentities = listOf(verifierId),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = RESPONSE_URI,
            dcqlQuery = mdlDcql("mso_mdoc_zk"),
        )
        val zkClaims = signedRequestClaims(zkReq)
        val zkIdentities = requesterIdentitiesFromRequest(zkReq)

        val zkDefaultResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = zkSource,
            appId = null,
            origin = ORIGIN,
            request = zkClaims,
            requesterIdentities = zkIdentities,
            expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
        )
        val zkDefaultHdr = Json.decodeFromString<JsonObject>(
            zkDefaultResp.response["response"]!!.jsonPrimitive.content.split('.')[0].fromBase64Url().decodeToString()
        )
        assertNull(zkDefaultHdr["zip"], "zip must not be emitted unnegotiated for ZK response")

        val zkCompressedResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = zkSource,
            appId = null,
            origin = ORIGIN,
            request = zkClaims,
            requesterIdentities = zkIdentities,
            expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            jweCompressionLevel = 6,
        )
        val zkCompressedJwe = zkCompressedResp.response["response"]!!.jsonPrimitive.content
        val zkCompressedHdr = Json.decodeFromString<JsonObject>(
            zkCompressedJwe.split('.')[0].fromBase64Url().decodeToString()
        )
        assertEquals("DEF", zkCompressedHdr["zip"]!!.jsonPrimitive.content)
        JsonWebEncryption.decrypt(
            encryptedJwt = zkCompressedJwe,
            recipientKey = AsymmetricKey.AnonymousExplicit(encKey),
        )

        // Invalid compression levels rejected
        for (badLevel in listOf(0, 10)) {
            assertFailsWith<IllegalArgumentException> {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = zkSource,
                    appId = null,
                    origin = ORIGIN,
                    request = zkClaims,
                    requesterIdentities = zkIdentities,
                    expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                    jweCompressionLevel = badLevel,
                )
            }
        }
    }

    @Test
    fun walletVpFormatsFilteringAndSigning() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        val verifierId = createVerifierIdentity(harness)
        val p384DsKey = createP384DsKey(harness)

        // Provision P-256 and P-384 mDL documents
        val mdlData = mapOf(
            DrivingLicense.MDL_NAMESPACE to listOf(
                "family_name" to Tstr("P256Family")
            )
        )
        val mdlP384Data = mapOf(
            DrivingLicense.MDL_NAMESPACE to listOf(
                "family_name" to Tstr("P384Family")
            )
        )
        harness.provisionMdoc(
            displayName = "mDL P256",
            docType = DrivingLicense.MDL_DOCTYPE,
            data = mdlData,
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP256).build(),
        )
        harness.provisionMdoc(
            displayName = "mDL P384",
            docType = DrivingLicense.MDL_DOCTYPE,
            data = mdlP384Data,
            dsKey = p384DsKey,
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP384).build(),
        )
        // Also provision a keyless photo ID mdoc and keyless PID SD-JWT
        val keylessDoc = harness.documentStore.createDocument("Keyless PhotoID")
        harness.addKeylessMdocCredentialWithData(
            document = keylessDoc,
            docType = "org.example.keyless.doc",
            issuerNamespaces = buildIssuerNamespaces {
                addNamespace("org.example.ns") {
                    addDataElement("family_name", Tstr("KeylessMdoc"))
                }
            },
        )
        // Provision P-256 and P-384 SD-JWT VC + keyless SD-JWT VC
        harness.provisionSdJwtVc(
            displayName = "PID P256",
            vct = EUPersonalID.EUPID_VCT,
            data = listOf("family_name" to JsonPrimitive("SdJwtP256")),
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP256).build(),
        )
        harness.provisionSdJwtVc(
            displayName = "PID P384",
            vct = EUPersonalID.EUPID_VCT,
            data = listOf("family_name" to JsonPrimitive("SdJwtP384")),
            dsKey = p384DsKey,
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP384).build(),
        )
        val keylessSdJwtDoc = harness.documentStore.createDocument("Keyless PID")
        harness.addKeylessSdJwtVcCredentialWithData(
            document = keylessSdJwtDoc,
            vct = "urn:example:keyless:pid",
            identityAttributes = buildJsonObject { put("family_name", "KeylessSdJwt") },
        )

        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
            domainsKeylessMdoc = listOf("mdoc_keyless"),
            domainsKeyBoundSdJwt = listOf("sdjwt"),
            domainsKeylessSdJwt = listOf("sdjwt_keyless"),
        )

        // 1. mdoc filtered to P-384 (-35) selects P-384 doc and signs DeviceSignature with -35
        suspend fun runMdocQuery(
            dcql: JsonObject,
            vpFormats: OpenID4VPVpFormatsSupported,
            allowKeyless: Boolean = false,
        ): DeviceResponse {
            val req = OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "nonce-filter",
                responseEncryptionKey = null,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcql,
                clientMetadata = OpenID4VPClientMetadata(vpFormatsSupported = vpFormats),
            )
            val claims = signedRequestClaims(req)
            val resp = OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = source,
                appId = null,
                origin = ORIGIN,
                request = claims,
                requesterIdentities = requesterIdentitiesFromRequest(req),
                expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
            )
            val mdocB64 = resp.vpToken["vp_token"]!!.jsonObject.values.first()
                .jsonArray[0].jsonPrimitive.content
            val dr = DeviceResponse.fromDataItem(Cbor.decode(mdocB64.fromBase64Url()))
            val transcript = VerificationUtil.vpSessionTranscript(
                encryptionPrivateKey = null,
                requestorId = ORIGIN,
                nonce = "nonce-filter",
                responseUri = null,
            )
            dr.verifySingleDoc(
                sessionTranscript = transcript,
                transactionData = emptyList(),
                keyBindingRequired = !allowKeyless,
                atTime = Clock.System.now(),
            )
            return dr
        }

        val p384Dr = runMdocQuery(
            mdlDcql(),
            OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                    deviceAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                )
            ),
        )
        val p384Doc = p384Dr.documents.single()
        assertEquals(
            Algorithm.ES384.coseAlgorithmIdentifier!!.toLong(),
            (p384Doc.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
        )
        val p384DevSig = (p384Doc.deviceAuth as DeviceAuth.Signature).signature
        assertEquals(
            Algorithm.ES384.coseAlgorithmIdentifier!!.toLong(),
            (p384DevSig.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
        )

        // 2. Requesting fully-specified ESP256 (-9) matches P-256 doc's IssuerAuth (-7) via Appendix B.2.2
        //    AND signs DeviceSignature with -9!
        val p256EspDr = runMdocQuery(
            mdlDcql(),
            OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                    deviceAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                )
            ),
        )
        val p256Doc = p256EspDr.documents.single()
        val p256DevSig = (p256Doc.deviceAuth as DeviceAuth.Signature).signature
        assertEquals(
            Algorithm.ESP256.coseAlgorithmIdentifier!!.toLong(),
            (p256DevSig.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
        )

        // 3. Impossible mdoc algorithm (EdDSA -8) fails wallet selection cleanly
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            runMdocQuery(
                mdlDcql(),
                OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        deviceAuthAlgValues = listOf(Algorithm.EDDSA.coseAlgorithmIdentifier!!),
                    )
                ),
            )
        }

        // 4. Keyless mdoc succeeds even when deviceauth_alg_values specifies -35 (since it has no device key)
        val keylessMdocDcql = Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "k_mdoc",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": "org.example.keyless.doc" },
                    "claims": [{ "path": ["org.example.ns", "family_name"] }],
                    "require_cryptographic_holder_binding": false
                  }]
                }
            """.trimIndent()
        ).jsonObject
        val keylessDr = runMdocQuery(
            keylessMdocDcql,
            OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                    deviceAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                )
            ),
            allowKeyless = true,
        )
        assertNull(keylessDr.documents.single().deviceAuth)

        // 5. SD-JWT filtered to ES384 selects P-384 SD-JWT
        suspend fun runSdJwtQuery(
            dcql: JsonObject,
            vpFormats: OpenID4VPVpFormatsSupported,
        ): String {
            val req = OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "nonce-sdjwt",
                responseEncryptionKey = null,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcql,
                clientMetadata = OpenID4VPClientMetadata(vpFormatsSupported = vpFormats),
            )
            val claims = signedRequestClaims(req)
            val resp = OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = source,
                appId = null,
                origin = ORIGIN,
                request = claims,
                requesterIdentities = requesterIdentitiesFromRequest(req),
                expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
            )
            return resp.vpToken["vp_token"]!!.jsonObject.values.first()
                .jsonArray[0].jsonPrimitive.content
        }

        val sdJwtP384Serialized = runSdJwtQuery(
            pidSdJwtDcql(),
            OpenID4VPVpFormatsSupported(
                sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                    sdJwtAlgValues = listOf("ES384"),
                    kbJwtAlgValues = listOf("ES384"),
                )
            ),
        )
        val sdJwtP384Kb = SdJwtKb.fromCompactSerialization(sdJwtP384Serialized)
        assertEquals("ES384", sdJwtP384Kb.sdJwt.jwtHeader["alg"]!!.jsonPrimitive.content)
        assertEquals("ES384", sdJwtP384Kb.jwtHeader["alg"]!!.jsonPrimitive.content)

        // Keyless SD-JWT allowed when kb-jwt_alg_values restricts KB algs
        val keylessSdJwtDcql = Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "k_sd",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["urn:example:keyless:pid"] },
                    "claims": [{ "path": ["family_name"] }],
                    "require_cryptographic_holder_binding": false
                  }]
                }
            """.trimIndent()
        ).jsonObject
        val keylessSdJwtSerialized = runSdJwtQuery(
            keylessSdJwtDcql,
            OpenID4VPVpFormatsSupported(
                sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                    sdJwtAlgValues = listOf("ES256"),
                    kbJwtAlgValues = listOf("ES384"),
                )
            ),
        )
        assertTrue(keylessSdJwtSerialized.endsWith("~"))

        // 6. credential_sets fallback: mso_mdoc omitted from vp_formats_supported -> falls back to dc+sd-jwt
        val setsDcql = Json.parseToJsonElement(
            """
                {
                  "credentials": [
                    ${mdlDcql("mso_mdoc")["credentials"]!!.jsonArray[0]},
                    ${pidSdJwtDcql()["credentials"]!!.jsonArray[0]}
                  ],
                  "credential_sets": [{
                    "options": [["mdl"], ["pid"]]
                  }]
                }
            """.trimIndent()
        ).jsonObject
        val setsReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-sets",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifierId),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = setsDcql,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                )
            ),
        )
        val setsResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = source,
            appId = null,
            origin = ORIGIN,
            request = signedRequestClaims(setsReq),
            requesterIdentities = requesterIdentitiesFromRequest(setsReq),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )
        val setsVpToken = setsResp.vpToken["vp_token"]!!.jsonObject
        assertFalse(setsVpToken.containsKey("mdl"))
        assertTrue(setsVpToken.containsKey("pid"))

        // 7. Unsupported format only (no fallback) rejects
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            runMdocQuery(
                mdlDcql("mso_mdoc"),
                OpenID4VPVpFormatsSupported(
                    sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                ),
            )
        }
    }

    @Test
    fun walletVpFormatsFilteringAndSigningSameDocumentMultiDomain() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        val verifierId = createVerifierIdentity(harness)
        val p384DsKey = createP384DsKey(harness)
        val hasMlDsa44 = Algorithm.ML_DSA_44 in Crypto.supportedMlDsaAlgorithms
        val mlDsa44DsKey = if (hasMlDsa44) createMlDsa44DsKey(harness) else null

        // Single mDL Document containing key-bound credentials in distinct domains
        val sharedMdlDoc = harness.documentStore.createDocument("Shared Multi-Domain mDL")
        val mdlNamespaces = buildIssuerNamespaces {
            addNamespace(DrivingLicense.MDL_NAMESPACE) {
                addDataElement("family_name", Tstr("MultiDomainFamily"))
            }
        }
        harness.addMdocCredentialWithData(
            document = sharedMdlDoc,
            docType = DrivingLicense.MDL_DOCTYPE,
            issuerNamespaces = mdlNamespaces,
            domain = "mdoc_p256",
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP256).build(),
        )
        harness.addMdocCredentialWithData(
            document = sharedMdlDoc,
            docType = DrivingLicense.MDL_DOCTYPE,
            issuerNamespaces = mdlNamespaces,
            dsKey = p384DsKey,
            domain = "mdoc_p384",
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP384).build(),
        )
        if (mlDsa44DsKey != null) {
            harness.addMdocCredentialWithData(
                document = sharedMdlDoc,
                docType = DrivingLicense.MDL_DOCTYPE,
                issuerNamespaces = mdlNamespaces,
                dsKey = mlDsa44DsKey,
                domain = "mdoc_mldsa44",
                createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ML_DSA_44).build(),
            )
        }

        // Single non-mDL Document containing both key-bound and keyless mdoc credentials
        val sharedKeylessDoc = harness.documentStore.createDocument("Shared Key-Bound+Keyless Doc")
        val keylessNamespaces = buildIssuerNamespaces {
            addNamespace("org.example.ns") {
                addDataElement("family_name", Tstr("SameDocKeylessMdoc"))
            }
        }
        harness.addMdocCredentialWithData(
            document = sharedKeylessDoc,
            docType = "org.example.keyless.doc",
            issuerNamespaces = keylessNamespaces,
            domain = "mdoc_p256",
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP256).build(),
        )
        harness.addKeylessMdocCredentialWithData(
            document = sharedKeylessDoc,
            docType = "org.example.keyless.doc",
            issuerNamespaces = keylessNamespaces,
            domain = "mdoc_keyless",
        )

        // Single EU PID Document containing P-256, P-384, optional ML-DSA-44, and keyless SD-JWT VC credentials
        val sharedPidDoc = harness.documentStore.createDocument("Shared Multi-Domain PID")
        val pidAttributes = buildJsonObject { put("family_name", "MultiDomainSdJwt") }
        harness.addSdJwtVcCredentialWithData(
            document = sharedPidDoc,
            vct = EUPersonalID.EUPID_VCT,
            identityAttributes = pidAttributes,
            domain = "sdjwt_p256",
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP256).build(),
        )
        harness.addSdJwtVcCredentialWithData(
            document = sharedPidDoc,
            vct = EUPersonalID.EUPID_VCT,
            identityAttributes = pidAttributes,
            dsKey = p384DsKey,
            domain = "sdjwt_p384",
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP384).build(),
        )
        if (mlDsa44DsKey != null) {
            harness.addSdJwtVcCredentialWithData(
                document = sharedPidDoc,
                vct = EUPersonalID.EUPID_VCT,
                identityAttributes = pidAttributes,
                dsKey = mlDsa44DsKey,
                domain = "sdjwt_mldsa44",
                createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ML_DSA_44).build(),
            )
        }
        harness.addKeylessSdJwtVcCredentialWithData(
            document = sharedPidDoc,
            vct = EUPersonalID.EUPID_VCT,
            identityAttributes = pidAttributes,
            domain = "sdjwt_keyless",
        )

        val mdocDomains = listOfNotNull("mdoc_p256", "mdoc_p384", if (hasMlDsa44) "mdoc_mldsa44" else null)
        val sdJwtDomains = listOfNotNull("sdjwt_p256", "sdjwt_p384", if (hasMlDsa44) "sdjwt_mldsa44" else null)
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = mdocDomains,
            domainsKeylessMdoc = listOf("mdoc_keyless"),
            domainsKeyBoundSdJwt = sdJwtDomains,
            domainsKeylessSdJwt = listOf("sdjwt_keyless"),
        )
        val reversedMdocSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = mdocDomains.reversed(),
            domainsKeylessMdoc = listOf("mdoc_keyless"),
            domainsKeyBoundSdJwt = sdJwtDomains.reversed(),
            domainsKeylessSdJwt = listOf("sdjwt_keyless"),
        )

        suspend fun runMdocQuery(
            dcql: JsonObject,
            vpFormats: OpenID4VPVpFormatsSupported,
            allowKeyless: Boolean = false,
            presentmentSource: PresentmentSource = source,
        ): DeviceResponse {
            val req = OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "nonce-multi-mdoc",
                responseEncryptionKey = null,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcql,
                clientMetadata = OpenID4VPClientMetadata(vpFormatsSupported = vpFormats),
            )
            val resp = OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = presentmentSource,
                appId = null,
                origin = ORIGIN,
                request = signedRequestClaims(req),
                requesterIdentities = requesterIdentitiesFromRequest(req),
                expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
            )
            val mdocB64 = resp.vpToken["vp_token"]!!.jsonObject.values.first()
                .jsonArray[0].jsonPrimitive.content
            val dr = DeviceResponse.fromDataItem(Cbor.decode(mdocB64.fromBase64Url()))
            val transcript = VerificationUtil.vpSessionTranscript(
                encryptionPrivateKey = null,
                requestorId = ORIGIN,
                nonce = "nonce-multi-mdoc",
                responseUri = null,
            )
            dr.verifySingleDoc(
                sessionTranscript = transcript,
                transactionData = emptyList(),
                keyBindingRequired = !allowKeyless,
                atTime = Clock.System.now(),
            )
            return dr
        }

        suspend fun runSdJwtQuery(
            dcql: JsonObject,
            vpFormats: OpenID4VPVpFormatsSupported,
            presentmentSource: PresentmentSource = source,
        ): String {
            val req = OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "nonce-multi-sdjwt",
                responseEncryptionKey = null,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcql,
                clientMetadata = OpenID4VPClientMetadata(vpFormatsSupported = vpFormats),
            )
            val resp = OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = presentmentSource,
                appId = null,
                origin = ORIGIN,
                request = signedRequestClaims(req),
                requesterIdentities = requesterIdentitiesFromRequest(req),
                expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
            )
            return resp.vpToken["vp_token"]!!.jsonObject.values.first()
                .jsonArray[0].jsonPrimitive.content
        }

        // 1. mdoc filtered to ES384 (-35) skips mdoc_p256 and selects mdoc_p384 on the same Document
        val p384Dr = runMdocQuery(
            mdlDcql(),
            OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                    deviceAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                )
            ),
        )
        val p384Doc = p384Dr.documents.single()
        assertEquals(
            Algorithm.ES384.coseAlgorithmIdentifier!!.toLong(),
            (p384Doc.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
        )
        val p384DevSig = (p384Doc.deviceAuth as DeviceAuth.Signature).signature
        assertEquals(
            Algorithm.ES384.coseAlgorithmIdentifier!!.toLong(),
            (p384DevSig.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
        )

        // 2. If supported, mdoc filtered to ML-DSA-44 (-48) selects mdoc_mldsa44 on the same Document
        if (mlDsa44DsKey != null) {
            val mlDsaDr = runMdocQuery(
                mdlDcql(),
                OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(Algorithm.ML_DSA_44.coseAlgorithmIdentifier!!),
                        deviceAuthAlgValues = listOf(Algorithm.ML_DSA_44.coseAlgorithmIdentifier!!),
                    )
                ),
            )
            val mlDsaDoc = mlDsaDr.documents.single()
            assertEquals(
                Algorithm.ML_DSA_44.coseAlgorithmIdentifier!!.toLong(),
                (mlDsaDoc.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
            )
            val mlDsaDevSig = (mlDsaDoc.deviceAuth as DeviceAuth.Signature).signature
            assertEquals(
                Algorithm.ML_DSA_44.coseAlgorithmIdentifier!!.toLong(),
                (mlDsaDevSig.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
            )
        }

        // 3. Fully-specified ESP256 (-9) selects mdoc_p256 (matching IssuerAuth -7) and signs DeviceSignature -9
        val p256EspDr = runMdocQuery(
            mdlDcql(),
            OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                    deviceAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                )
            ),
        )
        val p256DevSig = (p256EspDr.documents.single().deviceAuth as DeviceAuth.Signature).signature
        assertEquals(
            Algorithm.ESP256.coseAlgorithmIdentifier!!.toLong(),
            (p256DevSig.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
        )

        // 4. Domain priority determines winner when verifier allows multiple variants on the same Document
        val multiAllowedFormat = OpenID4VPVpFormatsSupported(
            msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                issuerAuthAlgValues = listOfNotNull(
                    Algorithm.ES256.coseAlgorithmIdentifier!!,
                    Algorithm.ES384.coseAlgorithmIdentifier!!,
                    if (hasMlDsa44) Algorithm.ML_DSA_44.coseAlgorithmIdentifier!! else null,
                ),
                deviceAuthAlgValues = listOfNotNull(
                    Algorithm.ES256.coseAlgorithmIdentifier!!,
                    Algorithm.ES384.coseAlgorithmIdentifier!!,
                    if (hasMlDsa44) Algorithm.ML_DSA_44.coseAlgorithmIdentifier!! else null,
                ),
            )
        )
        val defaultWinnerDr = runMdocQuery(mdlDcql(), multiAllowedFormat, presentmentSource = source)
        assertEquals(
            Algorithm.ES256.coseAlgorithmIdentifier!!.toLong(),
            (defaultWinnerDr.documents.single().issuerAuth.protectedHeaders[
                CoseNumberLabel(Cose.COSE_LABEL_ALG)
            ] as CborInt).asNumber,
        )
        val reversedWinnerDr = runMdocQuery(mdlDcql(), multiAllowedFormat, presentmentSource = reversedMdocSource)
        val expectedReversedAlg = if (hasMlDsa44) Algorithm.ML_DSA_44 else Algorithm.ES384
        assertEquals(
            expectedReversedAlg.coseAlgorithmIdentifier!!.toLong(),
            (reversedWinnerDr.documents.single().issuerAuth.protectedHeaders[
                CoseNumberLabel(Cose.COSE_LABEL_ALG)
            ] as CborInt).asNumber,
        )

        // 5. Mixed constraints (IssuerAuth P-256 + DeviceAuth P-384/ML-DSA-44) cannot combine across credentials
        val secondCredAlg = if (hasMlDsa44) Algorithm.ML_DSA_44 else Algorithm.ES384
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            runMdocQuery(
                mdlDcql(),
                OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                        deviceAuthAlgValues = listOf(secondCredAlg.coseAlgorithmIdentifier!!),
                    )
                ),
            )
        }

        // 6. Impossible mdoc algorithm (EdDSA -8) fails wallet selection cleanly
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            runMdocQuery(
                mdlDcql(),
                OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        deviceAuthAlgValues = listOf(Algorithm.EDDSA.coseAlgorithmIdentifier!!),
                    )
                ),
            )
        }

        // 7. Same-Document key-bound vs keyless fallback on sharedKeylessDoc
        fun keylessMdocDcql(requireHolderBinding: Boolean): JsonObject = Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "k_mdoc",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": "org.example.keyless.doc" },
                    "claims": [{ "path": ["org.example.ns", "family_name"] }],
                    "require_cryptographic_holder_binding": $requireHolderBinding
                  }]
                }
            """.trimIndent()
        ).jsonObject
        val keylessFallbackFormat = OpenID4VPVpFormatsSupported(
            msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                issuerAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                deviceAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
            )
        )
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            runMdocQuery(keylessMdocDcql(requireHolderBinding = true), keylessFallbackFormat)
        }
        val keylessFallbackDr = runMdocQuery(
            keylessMdocDcql(requireHolderBinding = false),
            keylessFallbackFormat,
            allowKeyless = true,
        )
        assertNull(keylessFallbackDr.documents.single().deviceAuth)

        // 8. trusted_authorities AKI selects mdoc_mldsa44 on the same Document even with P-256 first in domains
        if (mlDsa44DsKey != null) {
            val mlDsaAki = mlDsa44DsKey.certChain.certificates.first().authorityKeyIdentifier!!.toBase64Url()
            val akiMdlDcql = Json.parseToJsonElement(
                """
                    {
                      "credentials": [{
                        "id": "mdl_aki",
                        "format": "mso_mdoc",
                        "meta": { "doctype_value": "${DrivingLicense.MDL_DOCTYPE}" },
                        "trusted_authorities": [{ "type": "aki", "values": ["$mlDsaAki"] }],
                        "claims": [{ "path": ["${DrivingLicense.MDL_NAMESPACE}", "family_name"] }]
                      }]
                    }
                """.trimIndent()
            ).jsonObject
            val akiWinnerDr = runMdocQuery(akiMdlDcql, OpenID4VPVpFormatsSupported.default())
            assertEquals(
                Algorithm.ML_DSA_44.coseAlgorithmIdentifier!!.toLong(),
                (akiWinnerDr.documents.single().issuerAuth.protectedHeaders[
                    CoseNumberLabel(Cose.COSE_LABEL_ALG)
                ] as CborInt).asNumber,
            )
        }

        // 9. Same-Document SD-JWT VC variants on sharedPidDoc: P-384, ML-DSA-44, ES256, and keyless fallback
        val sdJwtP384Serialized = runSdJwtQuery(
            pidSdJwtDcql(),
            OpenID4VPVpFormatsSupported(
                sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                    sdJwtAlgValues = listOf("ES384"),
                    kbJwtAlgValues = listOf("ES384"),
                )
            ),
        )
        val sdJwtP384Kb = SdJwtKb.fromCompactSerialization(sdJwtP384Serialized)
        assertEquals("ES384", sdJwtP384Kb.sdJwt.jwtHeader["alg"]!!.jsonPrimitive.content)
        assertEquals("ES384", sdJwtP384Kb.jwtHeader["alg"]!!.jsonPrimitive.content)
        sdJwtP384Kb.verify(
            issuerKey = p384DsKey.publicKey,
            checkNonce = { it == "nonce-multi-sdjwt" },
            checkAudience = { it == "origin:$ORIGIN" },
            checkCreationTime = { true },
        )

        if (mlDsa44DsKey != null) {
            val sdJwtMlDsaSerialized = runSdJwtQuery(
                pidSdJwtDcql(),
                OpenID4VPVpFormatsSupported(
                    sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                        sdJwtAlgValues = listOf("ML-DSA-44"),
                        kbJwtAlgValues = listOf("ML-DSA-44"),
                    )
                ),
            )
            val sdJwtMlDsaKb = SdJwtKb.fromCompactSerialization(sdJwtMlDsaSerialized)
            assertEquals("ML-DSA-44", sdJwtMlDsaKb.sdJwt.jwtHeader["alg"]!!.jsonPrimitive.content)
            assertEquals("ML-DSA-44", sdJwtMlDsaKb.jwtHeader["alg"]!!.jsonPrimitive.content)
            sdJwtMlDsaKb.verify(
                issuerKey = mlDsa44DsKey.publicKey,
                checkNonce = { it == "nonce-multi-sdjwt" },
                checkAudience = { it == "origin:$ORIGIN" },
                checkCreationTime = { true },
            )
        }

        val sdJwtP256Serialized = runSdJwtQuery(
            pidSdJwtDcql(),
            OpenID4VPVpFormatsSupported(
                sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                    sdJwtAlgValues = listOf("ES256"),
                    kbJwtAlgValues = listOf("ES256"),
                )
            ),
        )
        val sdJwtP256Kb = SdJwtKb.fromCompactSerialization(sdJwtP256Serialized)
        assertEquals("ES256", sdJwtP256Kb.sdJwt.jwtHeader["alg"]!!.jsonPrimitive.content)
        assertEquals("ES256", sdJwtP256Kb.jwtHeader["alg"]!!.jsonPrimitive.content)
        sdJwtP256Kb.verify(
            issuerKey = harness.dsKey.publicKey,
            checkNonce = { it == "nonce-multi-sdjwt" },
            checkAudience = { it == "origin:$ORIGIN" },
            checkCreationTime = { true },
        )

        fun pidHolderBindingDcql(requireHolderBinding: Boolean): JsonObject = Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "pid_hb",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["${EUPersonalID.EUPID_VCT}"] },
                    "claims": [{ "path": ["family_name"] }],
                    "require_cryptographic_holder_binding": $requireHolderBinding
                  }]
                }
            """.trimIndent()
        ).jsonObject
        val sdJwtMixedFormat = OpenID4VPVpFormatsSupported(
            sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                sdJwtAlgValues = listOf("ES256"),
                kbJwtAlgValues = listOf("ES384"),
            )
        )
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            runSdJwtQuery(pidHolderBindingDcql(requireHolderBinding = true), sdJwtMixedFormat)
        }
        val keylessSameDocPid = runSdJwtQuery(
            pidHolderBindingDcql(requireHolderBinding = false),
            sdJwtMixedFormat,
        )
        assertTrue(keylessSameDocPid.endsWith("~"))

        // 10. credential_sets fallback and unsupported-format rejection
        val setsDcql = Json.parseToJsonElement(
            """
                {
                  "credentials": [
                    ${mdlDcql("mso_mdoc")["credentials"]!!.jsonArray[0]},
                    ${pidSdJwtDcql()["credentials"]!!.jsonArray[0]}
                  ],
                  "credential_sets": [{
                    "options": [["mdl"], ["pid"]]
                  }]
                }
            """.trimIndent()
        ).jsonObject
        val fallbackSdJwtFormat = if (mlDsa44DsKey != null) {
            OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                sdJwtAlgValues = listOf("ML-DSA-44"),
                kbJwtAlgValues = listOf("ML-DSA-44"),
            )
        } else {
            OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                sdJwtAlgValues = listOf("ES384"),
                kbJwtAlgValues = listOf("ES384"),
            )
        }
        val setsReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-multi-sets",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifierId),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = setsDcql,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    sdJwtVc = fallbackSdJwtFormat,
                )
            ),
        )
        val setsResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = source,
            appId = null,
            origin = ORIGIN,
            request = signedRequestClaims(setsReq),
            requesterIdentities = requesterIdentitiesFromRequest(setsReq),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )
        val setsVpToken = setsResp.vpToken["vp_token"]!!.jsonObject
        assertFalse(setsVpToken.containsKey("mdl"))
        val expectedSetPidAlg = if (mlDsa44DsKey != null) "ML-DSA-44" else "ES384"
        val selectedSetPid = SdJwtKb.fromCompactSerialization(setsVpToken["pid"]!!.jsonArray[0].jsonPrimitive.content)
        assertEquals(expectedSetPidAlg, selectedSetPid.jwtHeader["alg"]!!.jsonPrimitive.content)

        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            runMdocQuery(
                mdlDcql("mso_mdoc"),
                OpenID4VPVpFormatsSupported(
                    sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                ),
            )
        }
    }

    @Test
    fun verifierEnforcementSessionAndUtilAndEndToEnd() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val p384DsKey = createP384DsKey(harness)
        harness.provisionMdoc(
            displayName = "mDL P384",
            docType = DrivingLicense.MDL_DOCTYPE,
            data = mapOf(
                DrivingLicense.MDL_NAMESPACE to listOf("family_name" to Tstr("P384Verifier"))
            ),
            dsKey = p384DsKey,
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP384).build(),
        )
        harness.provisionSdJwtVc(
            displayName = "PID P384",
            vct = EUPersonalID.EUPID_VCT,
            data = listOf("family_name" to JsonPrimitive("P384SdJwt")),
            dsKey = p384DsKey,
            createKeySettings = SoftwareCreateKeySettings.Builder().setAlgorithm(Algorithm.ESP384).build(),
        )
        val verifierId = createVerifierIdentity(harness)

        // End-to-end roundtrip helper across DC API and URI scheme
        suspend fun assertEndToEnd(
            dcql: JsonObject,
            requestType: VerificationSession.RequestType,
            clientMetadata: OpenID4VPClientMetadata?,
            keyCurve: EcCurve = EcCurve.P256,
            keyId: String? = null,
            expectedEncAlg: String,
        ) {
            val nonce = ByteString(Random.nextBytes(16))
            val session = VerificationUtil.generateVerificationSessionForDcql(
                requestTypes = setOf(requestType),
                dcql = dcql.toString(),
                verifierIdentities = listOf(verifierId),
                origin = ORIGIN,
                nonce = nonce,
                encryptResponse = true,
                responseUri = if (requestType == VerificationSession.RequestType.OPENID4VP_URI_SCHEME) {
                    RESPONSE_URI
                } else {
                    null
                },
                documentTypeRepository = harness.documentTypeRepository,
                clientMetadata = clientMetadata,
                responseEncryptionKeyId = keyId,
                responseEncryptionKeyCurve = keyCurve,
            )

            val (reqString, responseMode) = when (requestType) {
                VerificationSession.RequestType.DC_OPENID4VP -> Pair(
                    session.find<VerificationSession.DcOpenID4VPRequest>().openID4VPRequest,
                    OpenID4VP.ResponseMode.DC_API,
                )
                VerificationSession.RequestType.OPENID4VP_URI_SCHEME -> Pair(
                    session.find<VerificationSession.OpenID4VPUriSchemeRequest>().openID4VPRequest,
                    OpenID4VP.ResponseMode.DIRECT_POST,
                )
                else -> error("unexpected requestType")
            }
            val reqObj = Json.parseToJsonElement(reqString).jsonObject
            val resp = OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = harness.presentmentSource,
                appId = null,
                origin = ORIGIN,
                request = signedRequestClaims(reqObj),
                requesterIdentities = requesterIdentitiesFromRequest(reqObj),
                expectedResponseMode = responseMode,
            )
            val jwe = resp.response["response"]!!.jsonPrimitive.content
            val header = Json.decodeFromString<JsonObject>(jwe.split('.')[0].fromBase64Url().decodeToString())
            assertEquals(expectedEncAlg, header["enc"]!!.jsonPrimitive.content)

            val record = when (requestType) {
                VerificationSession.RequestType.DC_OPENID4VP -> session.processDcResponse(
                    buildJsonObject {
                        put("protocol", "openid4vp-v1-signed")
                        put("data", resp.response)
                    },
                    requireApv = true,
                )
                VerificationSession.RequestType.OPENID4VP_URI_SCHEME -> session.processOpenID4VPUriSchemeResponse(
                    postedData = mapOf("response" to jwe),
                    requireApv = true,
                )
                else -> error("unexpected")
            }
            record.verifyNonce(nonce)
            val presentations = record.verify(
                atTime = Clock.System.now(),
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
            )
            assertEquals(1, presentations.size)
        }

        // E2E 1: P-256 + default A256GCM (mdoc + DC_API)
        assertEndToEnd(
            dcql = mdlDcql(),
            requestType = VerificationSession.RequestType.DC_OPENID4VP,
            clientMetadata = null,
            expectedEncAlg = "A256GCM",
        )
        // E2E 2: P-384 + A256GCM (sd-jwt + DC_API)
        assertEndToEnd(
            dcql = pidSdJwtDcql(),
            requestType = VerificationSession.RequestType.DC_OPENID4VP,
            clientMetadata = null,
            keyCurve = EcCurve.P384,
            expectedEncAlg = "A256GCM",
        )
        // E2E 3: Explicit A128GCM + custom kid (mdoc + URI scheme)
        assertEndToEnd(
            dcql = mdlDcql(),
            requestType = VerificationSession.RequestType.OPENID4VP_URI_SCHEME,
            clientMetadata = OpenID4VPClientMetadata(
                encryptedResponseEncValuesSupported = listOf("A128GCM"),
            ),
            keyId = "uri-kid-1",
            expectedEncAlg = "A128GCM",
        )
        // E2E 4: A128CBC-HS256 (sd-jwt + URI scheme & DC_API)
        assertEndToEnd(
            dcql = pidSdJwtDcql(),
            requestType = VerificationSession.RequestType.OPENID4VP_URI_SCHEME,
            clientMetadata = OpenID4VPClientMetadata(
                encryptedResponseEncValuesSupported = listOf("A128CBC-HS256"),
            ),
            keyId = "cbc-kid",
            expectedEncAlg = "A128CBC-HS256",
        )

        // Verifier negative JWE policy tests (VerificationUtil.decryptDcResponse AND VerificationSession)
        val nonce = ByteString(Random.nextBytes(16))
        val nonceStr = nonce.toBase64Url()
        val session = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(
                VerificationSession.RequestType.DC_OPENID4VP,
                VerificationSession.RequestType.OPENID4VP_URI_SCHEME,
            ),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            nonce = nonce,
            encryptResponse = true,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                        deviceAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                    )
                ),
                encryptedResponseEncValuesSupported = listOf("A256GCM"),
            ),
            responseEncryptionKeyId = "expected-kid",
        )
        val dcSessionReq = session.find<VerificationSession.DcOpenID4VPRequest>()
        val uriSessionReq = session.find<VerificationSession.OpenID4VPUriSchemeRequest>()
        val dcKey = AsymmetricKey.AnonymousExplicit(dcSessionReq.responseEncryptionKey!!)
        val uriKey = AsymmetricKey.AnonymousExplicit(uriSessionReq.responseEncryptionKey!!)
        val dcEncPubKey = dcSessionReq.responseEncryptionKey!!.publicKey as EcPublicKey
        val uriEncPubKey = uriSessionReq.responseEncryptionKey!!.publicKey as EcPublicKey
        val reqClientMeta = OpenID4VPClientMetadata.fromJson(
            signedRequestClaims(Json.parseToJsonElement(dcSessionReq.openID4VPRequest).jsonObject)["client_metadata"]!!
                .jsonObject
        )

        val validVpToken = buildJsonObject {
            putJsonObject("vp_token") {
                putJsonArray("mdl") { add("placeholder") }
            }
        }

        // Wrong enc (A128CBC-HS256 when request advertised A256GCM)
        val wrongEncJwe = JsonWebEncryption.encrypt(
            claimsSet = validVpToken,
            recipientPublicKey = dcEncPubKey,
            encAlg = Algorithm.A128CBC_HS256,
            apu = null,
            apv = nonceStr.encodeToByteString(),
            kid = "expected-kid",
        )
        assertFailsWith<IllegalArgumentException> {
            session.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", wrongEncJwe) }
                }
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.decryptDcResponse(
                response = buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", wrongEncJwe) }
                },
                nonce = nonce,
                origin = ORIGIN,
                responseEncryptionKey = dcKey,
                clientMetadata = reqClientMeta,
            )
        }

        // Wrong kid / missing kid
        for (badKid in listOf("wrong-kid", null)) {
            val badKidDcJwe = JsonWebEncryption.encrypt(
                claimsSet = validVpToken,
                recipientPublicKey = dcEncPubKey,
                encAlg = Algorithm.A256GCM,
                apu = null,
                apv = nonceStr.encodeToByteString(),
                kid = badKid,
            )
            assertFailsWith<IllegalArgumentException> {
                session.processDcResponse(
                    buildJsonObject {
                        put("protocol", "openid4vp-v1-signed")
                        putJsonObject("data") { put("response", badKidDcJwe) }
                    }
                )
            }
            assertFailsWith<IllegalArgumentException> {
                VerificationUtil.decryptDcResponse(
                    response = buildJsonObject {
                        put("protocol", "openid4vp-v1-signed")
                        putJsonObject("data") { put("response", badKidDcJwe) }
                    },
                    nonce = nonce,
                    origin = ORIGIN,
                    responseEncryptionKey = dcKey,
                    clientMetadata = reqClientMeta,
                )
            }
            val badKidUriJwe = JsonWebEncryption.encrypt(
                claimsSet = validVpToken,
                recipientPublicKey = uriEncPubKey,
                encAlg = Algorithm.A256GCM,
                apu = null,
                apv = nonceStr.encodeToByteString(),
                kid = badKid,
            )
            assertFailsWith<IllegalArgumentException> {
                session.processOpenID4VPUriSchemeResponse(mapOf("response" to badKidUriJwe))
            }
        }

        // Wrong apv / missing apv with requireApv=true
        val wrongApvJwe = JsonWebEncryption.encrypt(
            claimsSet = validVpToken,
            recipientPublicKey = dcEncPubKey,
            encAlg = Algorithm.A256GCM,
            apu = null,
            apv = "wrong-nonce".encodeToByteString(),
            kid = "expected-kid",
        )
        assertFailsWith<IllegalArgumentException> {
            session.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", wrongApvJwe) }
                }
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.decryptDcResponse(
                response = buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", wrongApvJwe) }
                },
                nonce = nonce,
                origin = ORIGIN,
                responseEncryptionKey = dcKey,
                clientMetadata = reqClientMeta,
            )
        }

        val noApvJwe = JsonWebEncryption.encrypt(
            claimsSet = validVpToken,
            recipientPublicKey = dcEncPubKey,
            encAlg = Algorithm.A256GCM,
            apu = null,
            apv = null,
            kid = "expected-kid",
        )
        assertFailsWith<IllegalArgumentException> {
            session.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", noApvJwe) }
                },
                requireApv = true,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.decryptDcResponse(
                response = buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", noApvJwe) }
                },
                nonce = nonce,
                origin = ORIGIN,
                responseEncryptionKey = dcKey,
                clientMetadata = reqClientMeta,
                requireApv = true,
            )
        }
        // requireApv=false allows omitted apv
        val noApvDcResp = VerificationUtil.decryptDcResponse(
            response = buildJsonObject {
                put("protocol", "openid4vp-v1-signed")
                putJsonObject("data") { put("response", noApvJwe) }
            },
            nonce = nonce,
            origin = ORIGIN,
            responseEncryptionKey = dcKey,
            clientMetadata = reqClientMeta,
            requireApv = false,
        )
        assertEquals(validVpToken["vp_token"], (noApvDcResp as OpenID4VPDcResponse).vpToken)

        // Verifier vp_formats_supported algorithm & format checks on OpenID4VPPresentmentRecord + VerificationUtil
        val p256MdocResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
            appId = null,
            origin = ORIGIN,
            request = replaceClientMetadata(
                signedRequestClaims(Json.parseToJsonElement(dcSessionReq.openID4VPRequest).jsonObject),
                OpenID4VPClientMetadata(
                    vpFormatsSupported = OpenID4VPVpFormatsSupported(
                        msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                            issuerAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                            deviceAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                        )
                    ),
                    jwks = listOf(
                        OpenID4VPClientMetadata.createEncryptionJwk(dcEncPubKey, kid = "expected-kid")
                    ),
                    encryptedResponseEncValuesSupported = listOf("A256GCM"),
                ).toJson(),
            ),
            requesterIdentities = listOf(
                OpenID4VPRequesterIdentity(verifierId.key.let { (it as AsymmetricKey.X509Certified).certChain }, CLIENT_ID)
            ),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )
        // session expected ES384 (-35), but wallet sent P-256 (-7) -> OpenID4VPPresentmentRecord.verify rejects
        val mismatchedRecord = session.processDcResponse(
            buildJsonObject {
                put("protocol", "openid4vp-v1-signed")
                put("data", p256MdocResp.response)
            }
        )
        assertFailsWith<IllegalStateException> {
            mismatchedRecord.verify(
                atTime = Clock.System.now(),
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
            )
        }

        // VerificationUtil.verifyOpenID4VPResponse direct checks for mdoc device alg, missing format, SD-JWT algs
        val dcqlP256Query = DcqlQuery.fromJson(mdlDcql())
        val queryDataMdoc = QueryData.fromDcql(mdlDcql()).associateBy { it.id!! }
        val expectedTranscript = VerificationUtil.vpSessionTranscript(
            encryptionPrivateKey = dcSessionReq.responseEncryptionKey,
            requestorId = ORIGIN,
            nonce = nonceStr,
            responseUri = null,
        )
        // Missing mso_mdoc in vp_formats_supported -> rejects
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = Clock.System.now(),
                vpToken = p256MdocResp.vpToken["vp_token"]!!.jsonObject,
                sessionTranscript = expectedTranscript,
                nonce = nonceStr,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = queryDataMdoc,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = dcqlP256Query,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                ),
            )
        }
        // Polymorphic -7 on P-256 satisfies fully-specified -9 (ESP256) per Appendix B.2.2
        val polySatisfiesEsp = VerificationUtil.verifyOpenID4VPResponse(
            now = Clock.System.now(),
            vpToken = p256MdocResp.vpToken["vp_token"]!!.jsonObject,
            sessionTranscript = expectedTranscript,
            nonce = nonceStr,
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = null,
            queryData = queryDataMdoc,
            expectedAudience = "origin:$ORIGIN",
            dcqlQuery = dcqlP256Query,
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                    deviceAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                )
            ),
        )
        assertTrue(polySatisfiesEsp.single() is MdocVerifiedPresentation)

        // DeviceSignature -7 is rejected when only ES384 (-35) is allowed
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = Clock.System.now(),
                vpToken = p256MdocResp.vpToken["vp_token"]!!.jsonObject,
                sessionTranscript = expectedTranscript,
                nonce = nonceStr,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = queryDataMdoc,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = dcqlP256Query,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                        deviceAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                    )
                ),
            )
        }

        // Fully-specified DeviceSignature -9 (ESP256) does NOT match polymorphic-only [-7] (ES256)
        val esp256MdocResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
            appId = null,
            origin = ORIGIN,
            request = replaceClientMetadata(
                signedRequestClaims(Json.parseToJsonElement(dcSessionReq.openID4VPRequest).jsonObject),
                OpenID4VPClientMetadata(
                    vpFormatsSupported = OpenID4VPVpFormatsSupported(
                        msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                            issuerAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                            deviceAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                        )
                    ),
                    jwks = listOf(
                        OpenID4VPClientMetadata.createEncryptionJwk(dcEncPubKey, kid = "expected-kid")
                    ),
                    encryptedResponseEncValuesSupported = listOf("A256GCM"),
                ).toJson(),
            ),
            requesterIdentities = listOf(
                OpenID4VPRequesterIdentity(
                    verifierId.key.let { (it as AsymmetricKey.X509Certified).certChain },
                    CLIENT_ID,
                )
            ),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = Clock.System.now(),
                vpToken = esp256MdocResp.vpToken["vp_token"]!!.jsonObject,
                sessionTranscript = expectedTranscript,
                nonce = nonceStr,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = queryDataMdoc,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = dcqlP256Query,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                        deviceAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                    )
                ),
            )
        }

        // Direct SD-JWT issuer & KB alg checks in VerificationUtil.verifyOpenID4VPResponse
        val sdJwtSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
            dcql = pidSdJwtDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            nonce = nonce,
            encryptResponse = true,
            documentTypeRepository = harness.documentTypeRepository,
        )
        val sdJwtReqObj = Json.parseToJsonElement(
            sdJwtSession.find<VerificationSession.DcOpenID4VPRequest>().openID4VPRequest
        ).jsonObject
        val p256SdJwtResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
            appId = null,
            origin = ORIGIN,
            request = replaceClientMetadata(
                signedRequestClaims(sdJwtReqObj),
                buildJsonObject {
                    put("jwks", signedRequestClaims(sdJwtReqObj)["client_metadata"]!!.jsonObject["jwks"]!!)
                    put(
                        "vp_formats_supported",
                        OpenID4VPVpFormatsSupported(
                            sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                                sdJwtAlgValues = listOf("ES256"),
                                kbJwtAlgValues = listOf("ES256"),
                            )
                        ).toJson(),
                    )
                },
            ),
            requesterIdentities = requesterIdentitiesFromRequest(sdJwtReqObj),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )
        val sdJwtVpToken = p256SdJwtResp.vpToken["vp_token"]!!.jsonObject
        val sdJwtDcqlQuery = DcqlQuery.fromJson(pidSdJwtDcql())
        val sdJwtQueryData = QueryData.fromDcql(pidSdJwtDcql()).associateBy { it.id!! }

        // Disallowed issuer alg (only ES384 allowed, response has ES256)
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = Clock.System.now(),
                vpToken = sdJwtVpToken,
                sessionTranscript = null,
                nonce = nonceStr,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = sdJwtQueryData,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = sdJwtDcqlQuery,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                        sdJwtAlgValues = listOf("ES384"),
                    )
                ),
            )
        }
        // Disallowed KB-JWT alg (issuer ES256 allowed, kb-jwt only ES384)
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = Clock.System.now(),
                vpToken = sdJwtVpToken,
                sessionTranscript = null,
                nonce = nonceStr,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = sdJwtQueryData,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = sdJwtDcqlQuery,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                        sdJwtAlgValues = listOf("ES256"),
                        kbJwtAlgValues = listOf("ES384"),
                    )
                ),
            )
        }
        // Missing dc+sd-jwt format in vp_formats_supported -> rejects
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = Clock.System.now(),
                vpToken = sdJwtVpToken,
                sessionTranscript = null,
                nonce = nonceStr,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = sdJwtQueryData,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = sdJwtDcqlQuery,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.defaultMsoMdocFormat(),
                ),
            )
        }
        // Matching format succeeds
        val verifiedSdJwt = VerificationUtil.verifyOpenID4VPResponse(
            now = Clock.System.now(),
            vpToken = sdJwtVpToken,
            sessionTranscript = null,
            nonce = nonceStr,
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = null,
            queryData = sdJwtQueryData,
            expectedAudience = "origin:$ORIGIN",
            dcqlQuery = sdJwtDcqlQuery,
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                    sdJwtAlgValues = listOf("ES256"),
                    kbJwtAlgValues = listOf("ES256"),
                )
            ),
        )
        assertEquals(1, verifiedSdJwt.size)
        assertTrue(verifiedSdJwt.single() is JsonVerifiedPresentation)

        // OpenID4VPPresentmentRecord direct rejection on bad SD-JWT format/alg
        val badSdJwtRecord = OpenID4VPPresentmentRecord(
            vpToken = sdJwtVpToken.toString(),
            vpRequest = replaceClientMetadata(
                signedRequestClaims(sdJwtReqObj),
                OpenID4VPClientMetadata(
                    vpFormatsSupported = OpenID4VPVpFormatsSupported(
                        sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                            sdJwtAlgValues = listOf("ES384"),
                        )
                    )
                ).toJson(),
            ).toString(),
            mdocSessionTranscript = null,
            expectedAudience = "origin:$ORIGIN",
        )
        assertFailsWith<IllegalStateException> {
            badSdJwtRecord.verify(
                atTime = Clock.System.now(),
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
            )
        }
        val mdocVerified = VerificationUtil.verifyOpenID4VPResponse(
            now = Clock.System.now(),
            vpToken = p256MdocResp.vpToken["vp_token"]!!.jsonObject,
            sessionTranscript = expectedTranscript,
            nonce = nonceStr,
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = null,
            queryData = queryDataMdoc,
            expectedAudience = "origin:$ORIGIN",
            dcqlQuery = dcqlP256Query,
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                    deviceAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                )
            ),
        )
        assertTrue(mdocVerified.single() is MdocVerifiedPresentation)
    }

    @Test
    fun algorithmMatchingAndSelectionGuards() = runTest {
        val p256Key = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val p384Key = Crypto.createEcPrivateKey(EcCurve.P384).publicKey
        val p521Key = Crypto.createEcPrivateKey(EcCurve.P521).publicKey

        // F1: "EdDSA" must NOT match non-EdDSA EC curves (P-256/P-384/P-521/Brainpool)
        assertFalse(OpenID4VPVpFormatsSupported.matchesJoseAlgorithm("EdDSA", p256Key, listOf("ES256")))
        assertFalse(OpenID4VPVpFormatsSupported.matchesJoseAlgorithm("EdDSA", p384Key, listOf("ES384")))
        assertFalse(OpenID4VPVpFormatsSupported.matchesJoseAlgorithm("EdDSA", p521Key, listOf("ES512")))
        if (EcCurve.BRAINPOOLP256R1 in Crypto.supportedCurves) {
            val bpKey = Crypto.createEcPrivateKey(EcCurve.BRAINPOOLP256R1).publicKey
            assertFalse(OpenID4VPVpFormatsSupported.matchesJoseAlgorithm("EdDSA", bpKey, listOf("ESB256")))
        }
        if (EcCurve.ED25519 in Crypto.supportedCurves) {
            val ed25519Key = Crypto.createEcPrivateKey(EcCurve.ED25519).publicKey
            assertTrue(OpenID4VPVpFormatsSupported.matchesJoseAlgorithm("EdDSA", ed25519Key, listOf("Ed25519")))
            assertTrue(OpenID4VPVpFormatsSupported.matchesJoseAlgorithm("EdDSA", ed25519Key, listOf("EdDSA")))
            assertFalse(OpenID4VPVpFormatsSupported.matchesJoseAlgorithm("Ed25519", ed25519Key, listOf("EdDSA")))
        }

        // F4: Non-signing algorithms, key-agreement-only curves, and curve mismatches must return null
        if (EcCurve.X25519 in Crypto.supportedCurves) {
            val x25519Key = Crypto.createEcPrivateKey(EcCurve.X25519).publicKey
            assertNull(
                OpenID4VPVpFormatsSupported.selectMdocDeviceSignatureAlgorithm(
                    keyAlgorithm = Algorithm.ESP256,
                    publicKey = x25519Key,
                    allowedAlgIds = listOf(-9, -7),
                )
            )
            assertNull(
                OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                    keyAlgorithm = Algorithm.ESP256,
                    publicKey = x25519Key,
                    allowedAlgs = listOf("ES256"),
                )
            )
        }
        assertNull(
            OpenID4VPVpFormatsSupported.selectMdocDeviceSignatureAlgorithm(
                keyAlgorithm = Algorithm.ESP384,
                publicKey = p256Key,
                allowedAlgIds = listOf(-51, -35, -9, -7),
            )
        )
        assertNull(
            OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                keyAlgorithm = Algorithm.ESP384,
                publicKey = p256Key,
                allowedAlgs = listOf("ES384", "ES256"),
            )
        )
        val rsaPubKey = Crypto.createRsaPrivateKey(2048).publicKey
        for (nonSigningAlg in listOf(
            Algorithm.ECDH_P256,
            Algorithm.HMAC_SHA256,
            Algorithm.A128GCM,
            Algorithm.SHA256,
            Algorithm.ML_KEM_512,
        )) {
            assertNull(
                OpenID4VPVpFormatsSupported.selectMdocDeviceSignatureAlgorithm(
                    keyAlgorithm = nonSigningAlg,
                    publicKey = p256Key,
                    allowedAlgIds = null,
                )
            )
            assertNull(
                OpenID4VPVpFormatsSupported.selectMdocDeviceSignatureAlgorithm(
                    keyAlgorithm = nonSigningAlg,
                    publicKey = rsaPubKey,
                    allowedAlgIds = null,
                )
            )
            assertNull(
                OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                    keyAlgorithm = nonSigningAlg,
                    publicKey = p256Key,
                    allowedAlgs = null,
                )
            )
            assertNull(
                OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                    keyAlgorithm = nonSigningAlg,
                    publicKey = rsaPubKey,
                    allowedAlgs = null,
                )
            )
        }
        // EC signing alg paired with RSA key must also return null
        assertNull(
            OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                keyAlgorithm = Algorithm.ESP256,
                publicKey = rsaPubKey,
                allowedAlgs = listOf("ES256"),
            )
        )
        // Positive controls
        assertEquals(
            Algorithm.ES256,
            OpenID4VPVpFormatsSupported.selectMdocDeviceSignatureAlgorithm(
                keyAlgorithm = Algorithm.ESP256,
                publicKey = p256Key,
                allowedAlgIds = listOf(-7, -9),
            ),
        )
        assertEquals(
            "ES256",
            OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                keyAlgorithm = Algorithm.ESP256,
                publicKey = p256Key,
                allowedAlgs = listOf("ES256"),
            ),
        )
        assertEquals(
            Algorithm.RS256_2048,
            OpenID4VPVpFormatsSupported.selectMdocDeviceSignatureAlgorithm(
                keyAlgorithm = Algorithm.RS256_2048,
                publicKey = rsaPubKey,
                allowedAlgIds = listOf(-257),
            ),
        )
        assertEquals(
            "RS256",
            OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                keyAlgorithm = Algorithm.RS256_2048,
                publicKey = rsaPubKey,
                allowedAlgs = listOf("RS256"),
            ),
        )
    }

    @Test
    fun findKidForKeyEligibilityAndMalformedJwk() = runTest {
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val sigEntrySameKey = encKey.toJwk(
            additionalClaims = buildJsonObject {
                put("kid", "sig-kid")
                put("use", "sig")
                put("alg", "ES256")
            }
        )
        val encEntrySameKey = OpenID4VPClientMetadata.createEncryptionJwk(encKey, kid = "enc-kid")
        val malformedRsaJwk = buildJsonObject {
            put("kty", "RSA")
            put("use", "enc")
            put("kid", "broken-rsa")
        }

        // F3: Prefer use="enc" + alg="ECDH-ES" over earlier use="sig" entry with identical key material
        val mixedMetadata = OpenID4VPClientMetadata(
            jwks = listOf(sigEntrySameKey, malformedRsaJwk, encEntrySameKey),
        )
        assertEquals("enc-kid", mixedMetadata.selectEncryptionKey().kid)
        assertEquals("enc-kid", mixedMetadata.findKidForKey(encKey))

        // Only use="sig" entry -> findKidForKey rejects just like selectEncryptionKey
        val sigOnlyMetadata = OpenID4VPClientMetadata(jwks = listOf(sigEntrySameKey))
        assertFailsWith<IllegalArgumentException> {
            sigOnlyMetadata.selectEncryptionKey()
        }
        assertFailsWith<IllegalArgumentException> {
            sigOnlyMetadata.findKidForKey(encKey)
        }

        // Key-wrap alg instead of ECDH-ES -> rejected by findKidForKey
        val kwMetadata = OpenID4VPClientMetadata(
            jwks = listOf(
                encKey.toJwk(
                    additionalClaims = buildJsonObject {
                        put("kid", "kw-kid")
                        put("use", "enc")
                        put("alg", "ECDH-ES+A128KW")
                    }
                )
            )
        )
        assertFailsWith<IllegalArgumentException> {
            kwMetadata.findKidForKey(encKey)
        }
    }

    @Test
    fun verifierZkFormatAndAlgEnforcement() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        val now = Clock.System.now().truncateToWholeSeconds()

        val spec1 = ZkSystemSpec(id = "mock_1_attr", system = "mock_zk").apply {
            addParam("num_attributes", 1)
        }
        var verifyProofCalls = 0
        val mockZkSystem = object : ZkSystem {
            override val name = "mock_zk"
            override val systemSpecs = listOf(spec1)
            override fun generateProof(
                zkSystemSpec: ZkSystemSpec,
                document: MdocDocument,
                sessionTranscript: DataItem,
                timestamp: Instant,
            ): ZkDocument = error("unused")

            override fun verifyProof(
                zkDocument: ZkDocument,
                zkSystemSpec: ZkSystemSpec,
                sessionTranscript: DataItem,
                atTime: Instant,
                maxTimestampDrift: Duration,
            ) {
                verifyProofCalls++
            }

            override fun getMatchingSystemSpec(
                zkSystemSpecs: List<ZkSystemSpec>,
                requestedClaims: List<RequestedClaim>,
            ): ZkSystemSpec? = zkSystemSpecs.firstOrNull { it.system == name }
        }
        val zkRepo = ZkSystemRepository().add(mockZkSystem)

        val zkDoc = ZkDocument(
            documentData = ZkDocumentData(
                zkSystemSpecId = "mock_1_attr",
                docType = DrivingLicense.MDL_DOCTYPE,
                timestamp = now,
                issuerSigned = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to Tstr("Mustermann")),
                ),
                deviceSigned = emptyMap(),
                msoX5chain = harness.dsKey.certChain,
            ),
            proof = ByteString(1, 2, 3),
        )
        val zkDeviceResponse = buildDeviceResponse(
            sessionTranscript = buildCborArray { add(Simple.NULL) },
            status = DeviceResponse.STATUS_OK,
        ) {
            addZkDocument(zkDoc)
        }
        val zkVpToken = buildJsonObject {
            putJsonArray("mdl") {
                add(Cbor.encode(zkDeviceResponse.toDataItem()).toBase64Url())
            }
        }
        val zkDcql = mdlDcql("mso_mdoc_zk")
        val zkDcqlQuery = DcqlQuery.fromJson(zkDcql)
        val zkQueryData = QueryData.fromDcql(zkDcql).associateBy { it.id!! }
        val sessionTranscript = buildCborArray { add(Simple.NULL) }

        // Positive control 1: default empty mso_mdoc_zk succeeds
        verifyProofCalls = 0
        val defaultVerified = VerificationUtil.verifyOpenID4VPResponse(
            now = now,
            vpToken = zkVpToken,
            sessionTranscript = sessionTranscript,
            nonce = "n-zk",
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = zkRepo,
            queryData = zkQueryData,
            expectedAudience = "origin:$ORIGIN",
            dcqlQuery = zkDcqlQuery,
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                msoMdocZk = OpenID4VPVpFormatsSupported.MsoMdocFormat(),
            ),
        )
        assertEquals(1, defaultVerified.size)
        assertEquals(1, verifyProofCalls)

        // Positive control 2: compatible issuerauth_alg_values (P-256 -> -7 / -9) succeeds
        verifyProofCalls = 0
        val algVerified = VerificationUtil.verifyOpenID4VPResponse(
            now = now,
            vpToken = zkVpToken,
            sessionTranscript = sessionTranscript,
            nonce = "n-zk",
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = zkRepo,
            queryData = zkQueryData,
            expectedAudience = "origin:$ORIGIN",
            dcqlQuery = zkDcqlQuery,
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                msoMdocZk = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(Algorithm.ESP256.coseAlgorithmIdentifier!!),
                ),
            ),
        )
        assertEquals(1, algVerified.size)
        assertEquals(1, verifyProofCalls)

        // Negative 1: missing mso_mdoc_zk in vp_formats_supported -> rejects before verifyProof
        verifyProofCalls = 0
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = now,
                vpToken = zkVpToken,
                sessionTranscript = sessionTranscript,
                nonce = "n-zk",
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = zkRepo,
                queryData = zkQueryData,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = zkDcqlQuery,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.defaultMsoMdocFormat(),
                ),
            )
        }
        assertEquals(0, verifyProofCalls)

        // Negative 2: incompatible issuerauth_alg_values (only ES384 against P-256 DS key) -> rejects BEFORE verifyProof
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = now,
                vpToken = zkVpToken,
                sessionTranscript = sessionTranscript,
                nonce = "n-zk",
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = zkRepo,
                queryData = zkQueryData,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = zkDcqlQuery,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdocZk = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                    ),
                ),
            )
        }
        assertEquals(0, verifyProofCalls)

        // Negative 3: deviceauth_alg_values set on mso_mdoc_zk -> fails closed BEFORE verifyProof
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = now,
                vpToken = zkVpToken,
                sessionTranscript = sessionTranscript,
                nonce = "n-zk",
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = zkRepo,
                queryData = zkQueryData,
                expectedAudience = "origin:$ORIGIN",
                dcqlQuery = zkDcqlQuery,
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdocZk = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        deviceAuthAlgValues = listOf(Algorithm.ES256.coseAlgorithmIdentifier!!),
                    ),
                ),
            )
        }
        assertEquals(0, verifyProofCalls)

        // Same enforcement through OpenID4VPPresentmentRecord.verify
        val badZkRecord = OpenID4VPPresentmentRecord(
            vpToken = zkVpToken.toString(),
            vpRequest = buildJsonObject {
                put("nonce", "n-zk")
                put("dcql_query", zkDcql)
                put(
                    "client_metadata",
                    OpenID4VPClientMetadata(
                        vpFormatsSupported = OpenID4VPVpFormatsSupported(
                            msoMdocZk = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                                issuerAuthAlgValues = listOf(Algorithm.ES384.coseAlgorithmIdentifier!!),
                            ),
                        ),
                    ).toJson(),
                )
            }.toString(),
            mdocSessionTranscript = sessionTranscript,
            expectedAudience = "origin:$ORIGIN",
        )
        assertFailsWith<IllegalStateException> {
            badZkRecord.verify(
                atTime = now,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = zkRepo,
            )
        }
        assertEquals(0, verifyProofCalls)
    }

    @Test
    fun verificationSessionMissingClientMetadataFailsClosedToA128Gcm() = runTest {
        val dcKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val uriKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val nonce = "nonce-no-meta"
        val dcql = mdlDcql()

        val requestWithoutMeta = buildJsonObject {
            put("response_type", "vp_token")
            put("response_mode", "dc_api.jwt")
            put("dcql_query", dcql)
            put("nonce", nonce)
        }.toString()
        val uriRequestWithoutMeta = buildJsonObject {
            put("response_type", "vp_token")
            put("response_mode", "direct_post.jwt")
            put("response_uri", RESPONSE_URI)
            put("client_id", CLIENT_ID)
            put("dcql_query", dcql)
            put("nonce", nonce)
        }.toString()

        val session = VerificationSession(
            requests = listOf(
                VerificationSession.DcOpenID4VPRequest(
                    requestorId = ORIGIN,
                    responseEncryptionKey = dcKey,
                    openID4VPRequest = requestWithoutMeta,
                ),
                VerificationSession.OpenID4VPUriSchemeRequest(
                    requestorId = CLIENT_ID,
                    responseEncryptionKey = uriKey,
                    openID4VPRequest = uriRequestWithoutMeta,
                ),
            ),
        )

        val vpClaims = buildJsonObject {
            putJsonObject("vp_token") {
                putJsonArray("mdl") { add("placeholder") }
            }
        }

        // Non-A128GCM JWEs must be rejected when stored request omits client_metadata
        for (disallowedEnc in listOf(Algorithm.A256GCM, Algorithm.A128CBC_HS256)) {
            val dcJwe = JsonWebEncryption.encrypt(
                claimsSet = vpClaims,
                recipientPublicKey = dcKey.publicKey,
                encAlg = disallowedEnc,
                apu = null,
                apv = nonce.encodeToByteString(),
            )
            assertFailsWith<IllegalArgumentException> {
                session.processDcResponse(
                    buildJsonObject {
                        put("protocol", "openid4vp-v1-unsigned")
                        putJsonObject("data") { put("response", dcJwe) }
                    }
                )
            }
            val uriJwe = JsonWebEncryption.encrypt(
                claimsSet = vpClaims,
                recipientPublicKey = uriKey.publicKey,
                encAlg = disallowedEnc,
                apu = null,
                apv = nonce.encodeToByteString(),
            )
            assertFailsWith<IllegalArgumentException> {
                session.processOpenID4VPUriSchemeResponse(mapOf("response" to uriJwe))
            }
        }

        // Positive control: A128GCM succeeds
        val okDcJwe = JsonWebEncryption.encrypt(
            claimsSet = vpClaims,
            recipientPublicKey = dcKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = nonce.encodeToByteString(),
        )
        session.processDcResponse(
            buildJsonObject {
                put("protocol", "openid4vp-v1-unsigned")
                putJsonObject("data") { put("response", okDcJwe) }
            }
        )
        val okUriJwe = JsonWebEncryption.encrypt(
            claimsSet = vpClaims,
            recipientPublicKey = uriKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = nonce.encodeToByteString(),
        )
        session.processOpenID4VPUriSchemeResponse(mapOf("response" to okUriJwe))
    }

    @Test
    fun directApiAndTransportRegressionTests() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val verifierId = createVerifierIdentity(harness)

        // (a) MdocDocument.fromPresentment() & fromNamespaces() deviceSignatureAlgorithm checks
        val p256MdocCred = harness.docMdl.getCertifiedCredentials()
            .filterIsInstance<KeyBoundMdocCredential>()
            .first()
        val dummyTranscript = buildCborArray { add(Simple.NULL) }
        val mdlClaim = listOf(
            MdocRequestedClaim(
                docType = DrivingLicense.MDL_DOCTYPE,
                namespaceName = DrivingLicense.MDL_NAMESPACE,
                dataElementName = "family_name",
                intentToRetain = false,
            )
        )
        // Positive controls: ESP256 (-9) and ES256 (-7)
        val espDoc = MdocDocument.fromPresentment(
            sessionTranscript = dummyTranscript,
            credential = p256MdocCred,
            requestedClaims = mdlClaim,
            deviceNamespaces = buildDeviceNamespaces { },
            deviceSignatureAlgorithm = Algorithm.ESP256,
        )
        assertEquals(
            Algorithm.ESP256.coseAlgorithmIdentifier!!.toLong(),
            ((espDoc.deviceAuth as DeviceAuth.Signature).signature
                .protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
        )
        val esDoc = MdocDocument.fromPresentment(
            sessionTranscript = dummyTranscript,
            credential = p256MdocCred,
            requestedClaims = mdlClaim,
            deviceNamespaces = buildDeviceNamespaces { },
            deviceSignatureAlgorithm = Algorithm.ES256,
        )
        assertEquals(
            Algorithm.ES256.coseAlgorithmIdentifier!!.toLong(),
            ((esDoc.deviceAuth as DeviceAuth.Signature).signature
                .protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)] as CborInt).asNumber,
        )
        // Negative controls on fromPresentment() and fromNamespaces()
        for (badAlg in listOf(
            Algorithm.ESP384,
            Algorithm.ES384,
            Algorithm.UNSET,
            Algorithm.A128CBC_HS256,
            Algorithm.HMAC_SHA256,
        )) {
            assertFailsWith<IllegalArgumentException> {
                MdocDocument.fromPresentment(
                    sessionTranscript = dummyTranscript,
                    credential = p256MdocCred,
                    requestedClaims = mdlClaim,
                    deviceNamespaces = buildDeviceNamespaces { },
                    deviceSignatureAlgorithm = badAlg,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                MdocDocument.fromNamespaces(
                    sessionTranscript = dummyTranscript,
                    docType = DrivingLicense.MDL_DOCTYPE,
                    issuerAuth = p256MdocCred.issuerAuth,
                    issuerNamespaces = p256MdocCred.issuerNamespaces,
                    deviceNamespaces = buildDeviceNamespaces { },
                    deviceKey = AsymmetricKey.anonymous(
                        secureArea = p256MdocCred.secureArea,
                        alias = p256MdocCred.alias,
                    ),
                    deviceSignatureAlgorithm = badAlg,
                )
            }
        }

        // Non-EC device key mismatched algorithm in fromNamespaces()
        val rsaKey = Crypto.createRsaPrivateKey(2048)
        for (badRsaSigAlg in listOf(Algorithm.ESP256, Algorithm.PS256)) {
            assertFailsWith<IllegalArgumentException> {
                MdocDocument.fromNamespaces(
                    sessionTranscript = dummyTranscript,
                    docType = DrivingLicense.MDL_DOCTYPE,
                    issuerAuth = p256MdocCred.issuerAuth,
                    issuerNamespaces = p256MdocCred.issuerNamespaces,
                    deviceNamespaces = buildDeviceNamespaces { },
                    deviceKey = AsymmetricKey.AnonymousExplicit(
                        privateKey = rsaKey,
                        algorithm = Algorithm.RS256_2048,
                    ),
                    deviceSignatureAlgorithm = badRsaSigAlg,
                )
            }
        }

        // (b) SdJwt.present() kbJwtAlgorithmHeader checks (P-256 and Ed25519)
        val p256KbKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val p256SdJwt = SdJwt.create(
            issuerKey = harness.dsKey,
            kbKey = p256KbKey.publicKey,
            claims = buildJsonObject { put("given_name", "Alice") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://example-issuer.com")
                put("vct", EUPersonalID.EUPID_VCT)
            },
        )
        val okP256Kb = p256SdJwt.present(
            signingKey = AsymmetricKey.AnonymousExplicit(p256KbKey),
            nonce = "n-sd",
            audience = "origin:$ORIGIN",
            kbJwtAlgorithmHeader = "ES256",
        )
        assertEquals("ES256", okP256Kb.jwtHeader["alg"]!!.jsonPrimitive.content)

        for (badHeaderAlg in listOf("ES384", "none", "EdDSA", "Ed25519", "RS256")) {
            assertFailsWith<IllegalArgumentException> {
                p256SdJwt.present(
                    signingKey = AsymmetricKey.AnonymousExplicit(p256KbKey),
                    nonce = "n-sd",
                    audience = "origin:$ORIGIN",
                    kbJwtAlgorithmHeader = badHeaderAlg,
                )
            }
        }

        if (EcCurve.ED25519 in Crypto.supportedCurves) {
            val ed25519KbKey = Crypto.createEcPrivateKey(EcCurve.ED25519)
            val edSdJwt = SdJwt.create(
                issuerKey = harness.dsKey,
                kbKey = ed25519KbKey.publicKey,
                claims = buildJsonObject { put("given_name", "Bob") },
                nonSdClaims = buildJsonObject {
                    put("iss", "https://example-issuer.com")
                    put("vct", EUPersonalID.EUPID_VCT)
                },
            )
            val edDsaKb = edSdJwt.present(
                signingKey = AsymmetricKey.AnonymousExplicit(ed25519KbKey),
                nonce = "n-ed",
                audience = "origin:$ORIGIN",
                kbJwtAlgorithmHeader = "EdDSA",
            )
            assertEquals("EdDSA", edDsaKb.jwtHeader["alg"]!!.jsonPrimitive.content)

            val ed25519ExplicitKb = edSdJwt.present(
                signingKey = AsymmetricKey.AnonymousExplicit(ed25519KbKey),
                nonce = "n-ed2",
                audience = "origin:$ORIGIN",
                kbJwtAlgorithmHeader = "Ed25519",
            )
            assertEquals("Ed25519", ed25519ExplicitKb.jwtHeader["alg"]!!.jsonPrimitive.content)

            for (badEdAlg in listOf("ES256", "Ed448", "none")) {
                assertFailsWith<IllegalArgumentException> {
                    edSdJwt.present(
                        signingKey = AsymmetricKey.AnonymousExplicit(ed25519KbKey),
                        nonce = "n-ed-bad",
                        audience = "origin:$ORIGIN",
                        kbJwtAlgorithmHeader = badEdAlg,
                    )
                }
            }
        }

        // (c) Public transport entry points: digitalCredentialsPresentment() and uriSchemePresentment()
        val dcEncKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sigOnlyJwk = dcEncKey.publicKey.toJwk(
            additionalClaims = buildJsonObject {
                put("kid", "sig-only")
                put("use", "sig")
                put("alg", "ES256")
            }
        )
        val validEncJwk = OpenID4VPClientMetadata.createEncryptionJwk(dcEncKey.publicKey, kid = "enc-dc-1")
        val baseDcReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-dc-transport",
            responseEncryptionKey = dcEncKey.publicKey,
            verifierIdentities = listOf(verifierId),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = mdlDcql(),
        )
        val baseDcClaims = signedRequestClaims(baseDcReq)

        suspend fun signDcRequestWithMeta(clientMeta: JsonObject): JsonObject = buildJsonObject {
            val claimsWithMeta = replaceClientMetadata(baseDcClaims, clientMeta)
            put(
                "request",
                buildJwt(key = verifierId.key, type = "oauth-authz-req+jwt") {
                    for ((k, v) in claimsWithMeta) put(k, v)
                }
            )
        }

        // DC API negative cases
        assertFailsWith<IllegalArgumentException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-signed",
                data = signDcRequestWithMeta(
                    buildJsonObject {
                        putJsonObject("jwks") { putJsonArray("keys") { add(sigOnlyJwk) } }
                    }
                ),
                appId = null,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = harness.presentmentSource,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-signed",
                data = signDcRequestWithMeta(
                    buildJsonObject {
                        putJsonObject("jwks") { putJsonArray("keys") { add(validEncJwk) } }
                        putJsonArray("encrypted_response_enc_values_supported") { add("A999GCM") }
                    }
                ),
                appId = null,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = harness.presentmentSource,
            )
        }
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-signed",
                data = signDcRequestWithMeta(
                    buildJsonObject {
                        putJsonObject("jwks") { putJsonArray("keys") { add(validEncJwk) } }
                        put(
                            "vp_formats_supported",
                            OpenID4VPVpFormatsSupported(
                                sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                            ).toJson(),
                        )
                    }
                ),
                appId = null,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = harness.presentmentSource,
            )
        }
        // DC API positive control
        val dcSuccess = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-signed",
            data = baseDcReq,
            appId = null,
            origin = ORIGIN,
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
        )
        assertTrue(dcSuccess["data"]!!.jsonObject.containsKey("response"))

        // URI scheme presentment with MockEngine (verifying zero POSTs on invalid/unsupported metadata)
        val requestUri = "https://$DNS_NAME/oid4vp/req"
        fun mockFactory(
            reqJwt: String,
            onPost: (String) -> Unit,
        ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
            override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine { req ->
                when (req.url.toString()) {
                    requestUri -> respond(
                        content = reqJwt,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                    )
                    RESPONSE_URI -> {
                        val rawBody = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
                        onPost(rawBody)
                        respond(
                            content = """{"redirect_uri":"https://$DNS_NAME/done"}""",
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                        )
                    }
                    else -> error("Unexpected URL ${req.url}")
                }
            }
        }

        val uriSessionNonce = ByteString(Random.nextBytes(16))
        val uriSessionNonceStr = uriSessionNonce.toBase64Url()
        val uriSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            nonce = uriSessionNonce,
            encryptResponse = true,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
            clientMetadata = OpenID4VPClientMetadata(
                encryptedResponseEncValuesSupported = listOf("A128CBC-HS256"),
            ),
            responseEncryptionKeyId = "uri-enc-kid",
        )
        val uriSessionReq = uriSession.find<VerificationSession.OpenID4VPUriSchemeRequest>()
        val uriEncPubKey = uriSessionReq.responseEncryptionKey!!.publicKey as EcPublicKey
        val uriBaseClaims = signedRequestClaims(Json.parseToJsonElement(uriSessionReq.openID4VPRequest).jsonObject)

        suspend fun signUriRequestWithMeta(clientMeta: JsonObject): String {
            val claimsWithMeta = replaceClientMetadata(uriBaseClaims, clientMeta)
            return buildJwt(key = verifierId.key, type = "oauth-authz-req+jwt") {
                for ((k, v) in claimsWithMeta) put(k, v)
            }
        }

        val validUriEncJwk = OpenID4VPClientMetadata.createEncryptionJwk(uriEncPubKey, kid = "uri-enc-kid")
        val uriSigOnlyJwk = uriEncPubKey.toJwk(
            additionalClaims = buildJsonObject {
                put("kid", "sig-kid")
                put("use", "sig")
                put("alg", "ES256")
            }
        )
        for ((badMeta, expectedException, expectedErrorCode) in listOf(
            Triple(
                buildJsonObject {
                    putJsonObject("jwks") {
                        putJsonArray("keys") { add(uriSigOnlyJwk) }
                    }
                },
                IllegalArgumentException::class,
                OpenID4VPErrorCode.INVALID_REQUEST,
            ),
            Triple(
                buildJsonObject {
                    putJsonObject("jwks") { putJsonArray("keys") { add(validUriEncJwk) } }
                    putJsonArray("encrypted_response_enc_values_supported") { add("A999GCM") }
                },
                IllegalArgumentException::class,
                OpenID4VPErrorCode.INVALID_REQUEST,
            ),
            Triple(
                buildJsonObject {
                    putJsonObject("jwks") { putJsonArray("keys") { add(validUriEncJwk) } }
                    put(
                        "vp_formats_supported",
                        OpenID4VPVpFormatsSupported(
                            sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                        ).toJson(),
                    )
                },
                PresentmentCannotSatisfyRequestException::class,
                OpenID4VPErrorCode.VP_FORMATS_NOT_SUPPORTED,
            ),
        )) {
            val postedBodies = mutableListOf<String>()
            var beforeCallbackCalls = 0
            var postsAtCallback = -1
            val factory = mockFactory(signUriRequestWithMeta(badMeta)) { postedBodies.add(it) }
            try {
                uriSchemePresentment(
                    source = harness.presentmentSource,
                    uri = "openid4vp://?request_uri=https%3A%2F%2F$DNS_NAME%2Foid4vp%2Freq",
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = factory,
                    sendErrorResponse = true,
                    onBeforeSendErrorResponse = {
                        beforeCallbackCalls++
                        postsAtCallback = postedBodies.size
                    },
                )
                error("Expected uriSchemePresentment to fail")
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                assertTrue(
                    expectedException.isInstance(e),
                    "Expected $expectedException but got ${e::class}",
                )
            }
            assertEquals(1, beforeCallbackCalls)
            assertEquals(0, postsAtCallback, "No POST before onBeforeSendErrorResponse completes")
            assertEquals(1, postedBodies.size, "Rejected URI scheme request must POST Section 8.5 error")
            val postedErrorParams = postedBodies.single().parseUrlEncodedParameters()
            assertEquals(expectedErrorCode, postedErrorParams["error"])
            assertEquals(null, postedErrorParams["vp_token"])
            assertEquals(null, postedErrorParams["response"])

            var defaultPostCount = 0
            val defaultFactory = mockFactory(signUriRequestWithMeta(badMeta)) { defaultPostCount++ }
            try {
                uriSchemePresentment(
                    source = harness.presentmentSource,
                    uri = "openid4vp://?request_uri=https%3A%2F%2F$DNS_NAME%2Foid4vp%2Freq",
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = defaultFactory,
                )
                error("Expected uriSchemePresentment to fail")
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                assertTrue(
                    expectedException.isInstance(e),
                    "Expected $expectedException but got ${e::class}",
                )
            }
            assertEquals(0, defaultPostCount, "Default sendErrorResponse (false) must suppress error POSTs")

            var suppressedPostCount = 0
            val suppressedFactory = mockFactory(signUriRequestWithMeta(badMeta)) { suppressedPostCount++ }
            try {
                uriSchemePresentment(
                    source = harness.presentmentSource,
                    uri = "openid4vp://?request_uri=https%3A%2F%2F$DNS_NAME%2Foid4vp%2Freq",
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = suppressedFactory,
                    sendErrorResponse = false,
                )
                error("Expected uriSchemePresentment to fail")
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                assertTrue(
                    expectedException.isInstance(e),
                    "Expected $expectedException but got ${e::class}",
                )
            }
            assertEquals(0, suppressedPostCount, "sendErrorResponse=false must suppress error POSTs")
        }

        // URI scheme positive control -> VerificationSession.processOpenID4VPUriSchemeResponse(requireApv=true)
        var postedResponseForm = ""
        var positivePostCount = 0
        val validUriReqJwt = Json.parseToJsonElement(uriSessionReq.openID4VPRequest)
            .jsonObject["request"]!!.jsonPrimitive.content
        val positiveFactory = mockFactory(validUriReqJwt) { body ->
            positivePostCount++
            postedResponseForm = body
        }
        val redirectUrl = uriSchemePresentment(
            source = harness.presentmentSource,
            uri = "openid4vp://?request_uri=https%3A%2F%2F$DNS_NAME%2Foid4vp%2Freq",
            appId = null,
            origin = ORIGIN,
            httpClientEngineFactory = positiveFactory,
        )
        assertEquals("https://$DNS_NAME/done", redirectUrl)
        assertEquals(1, positivePostCount)
        val postedParams = postedResponseForm.parseUrlEncodedParameters()
        val uriRecord = uriSession.processOpenID4VPUriSchemeResponse(
            postedData = mapOf("response" to postedParams["response"]!!),
            requireApv = true,
        )
        uriRecord.verifyNonce(uriSessionNonce)
        assertEquals(
            1,
            uriRecord.verify(
                atTime = Clock.System.now(),
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
            ).size,
        )

        // (d) VerificationSession.processOpenID4VPUriSchemeResponse() negative JWE policy checks
        val uriVpClaims = buildJsonObject {
            putJsonObject("vp_token") { putJsonArray("mdl") { add("placeholder") } }
        }
        val disallowedEncUriJwe = JsonWebEncryption.encrypt(
            claimsSet = uriVpClaims,
            recipientPublicKey = uriEncPubKey,
            encAlg = Algorithm.A256GCM,
            apu = null,
            apv = uriSessionNonceStr.encodeToByteString(),
            kid = "uri-enc-kid",
        )
        assertFailsWith<IllegalArgumentException> {
            uriSession.processOpenID4VPUriSchemeResponse(mapOf("response" to disallowedEncUriJwe))
        }
        val wrongApvUriJwe = JsonWebEncryption.encrypt(
            claimsSet = uriVpClaims,
            recipientPublicKey = uriEncPubKey,
            encAlg = Algorithm.A128CBC_HS256,
            apu = null,
            apv = "wrong-apv".encodeToByteString(),
            kid = "uri-enc-kid",
        )
        assertFailsWith<IllegalArgumentException> {
            uriSession.processOpenID4VPUriSchemeResponse(
                postedData = mapOf("response" to wrongApvUriJwe),
                requireApv = true,
            )
        }
        val missingApvUriJwe = JsonWebEncryption.encrypt(
            claimsSet = uriVpClaims,
            recipientPublicKey = uriEncPubKey,
            encAlg = Algorithm.A128CBC_HS256,
            apu = null,
            apv = null,
            kid = "uri-enc-kid",
        )
        assertFailsWith<IllegalArgumentException> {
            uriSession.processOpenID4VPUriSchemeResponse(
                postedData = mapOf("response" to missingApvUriJwe),
                requireApv = true,
            )
        }
        // Positive control with requireApv=false
        uriSession.processOpenID4VPUriSchemeResponse(
            postedData = mapOf("response" to missingApvUriJwe),
            requireApv = false,
        )
    }
}
