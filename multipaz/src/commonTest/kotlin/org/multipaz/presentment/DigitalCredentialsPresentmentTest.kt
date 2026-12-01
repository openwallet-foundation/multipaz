package org.multipaz.presentment

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNamingStrategy
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.buildJsonArray
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.ByteStringFormat
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.DiagnosticOption
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.credential.Credential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.document.Document
import org.multipaz.document.DocumentBadge
import org.multipaz.document.DocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.SdJwtDelegation
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.eventlogger.Event
import org.multipaz.eventlogger.EventLogger
import org.multipaz.eventlogger.EventPresentmentDigitalCredentialsMdocApi
import org.multipaz.eventlogger.EventPresentmentDigitalCredentialsOpenID4VP
import org.multipaz.facematch.CameraFrame
import org.multipaz.facematch.FaceMatcher
import org.multipaz.facematch.FaceMatcherSession
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.TransactionsInfo
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocumentsPlaintext
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.prompt.FaceMatcherPromptDialogModel
import org.multipaz.prompt.PromptDialogModel
import org.multipaz.prompt.PromptModel
import org.multipaz.prompt.Reason
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.request.RequestedClaim
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.sdjwt.DelegatePayload
import org.multipaz.sdjwt.DelegatedSdJwt
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.sdjwt.VerifiedDelegatedSdJwt
import org.multipaz.securearea.KeyLockedException
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.KeyUnlockDataProvider
import org.multipaz.securearea.PassphraseConstraints
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareKeyUnlockData
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.trustmanagement.TrustPoint
import org.multipaz.util.Logger
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.truncateToWholeSeconds
import org.multipaz.util.toHex
import org.multipaz.util.zlibInflate
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifierIdentity
import kotlin.collections.iterator
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class DigitalCredentialsPresentmentTest {
    internal abstract class BooleanTransaction(
        displayName: String,
        identifier: String,
        kbJwtResponseClaimName: String = identifier,
        openId4VpMdocResponseNamespace: String = identifier,
    ): TransactionType<Boolean>(
        displayName = displayName,
        identifier = identifier,
        kbJwtResponseClaimName = kbJwtResponseClaimName,
        openId4VpMdocResponseNamespace = openId4VpMdocResponseNamespace,
    ) {
        @Serializable
        data class JsonData(
            val type: String,
            val credentialIds: List<String>,
            val transactionDataHashesAlg: List<String>?,
            val succeed: Boolean
        )

        override fun serializeIso18013Request(payload: Boolean): DataItem = buildCborMap {
            put("succeed", payload)
        }

        override fun parseIso18013Request(dataItem: DataItem): Boolean =
            dataItem["succeed"].asBoolean

        override fun serializeOpenId4VpRequest(
            payload: Boolean,
            credentialIds: List<String>,
            hashAlgorithms: List<Algorithm>?
        ): String = jsonFormat.encodeToString(
            value = JsonData(
                type = identifier,
                transactionDataHashesAlg = joseHashAlgorithms(hashAlgorithms),
                credentialIds = credentialIds,
                succeed = payload
            )
        )

        override fun parseOpenId4VpRequest(jsonString: String): Boolean =
            jsonFormat.decodeFromString<JsonData>(jsonString).succeed


        override fun parseJson(serialized: ByteString): TransactionData<Boolean> {
            val jsonString = serialized.decodeToString().fromBase64Url().decodeToString()
            val data = jsonFormat.decodeFromString<JsonData>(jsonString)
            return TransactionData(
                type = this,
                payload = data.succeed,
                protocol = TransactionProtocol.OPENID4VP,
                rawBytes = serialized,
                hashAlgorithms = parseJoseHashAlgorithms(data.transactionDataHashesAlg),
            )
        }


        override suspend fun isApplicable(
            transactionData: TransactionData<Boolean>,
            credential: Credential
        ): Boolean {
            return transactionData.payload && super.isApplicable(transactionData, credential)
        }

        companion object {
            @OptIn(ExperimentalSerializationApi::class)
            private val jsonFormat = Json {
                explicitNulls = false
                namingStrategy = JsonNamingStrategy.SnakeCase
            }
        }
    }

    private object FooTransactionType: BooleanTransaction(
        displayName = "Foo",
        identifier = "foo",
        kbJwtResponseClaimName = "kb_foo"
    ) {
        override suspend fun isApplicable(
            transactionData: TransactionData<Boolean>,
            credential: Credential
        ): Boolean {
            return transactionData.payload && super.isApplicable(transactionData, credential)
        }

        override suspend fun generateMdocResponseElements(
            transactionData: TransactionData<Boolean>,
            credential: Credential,
            userInput: TransactionUserInput?,
            docRequestId: Int?
        ): Map<String, DataItem> = buildMap {
            check(userInput == null)
            putAll(super.generateMdocResponseElements(transactionData, credential, userInput, docRequestId))
            put("result", Uint(42UL))
        }

        override suspend fun generateSdJwtResponseClaims(
            transactionData: TransactionData<Boolean>,
            credential: Credential,
            userInput: TransactionUserInput?,
            docRequestId: Int?
        ): Map<String, JsonElement> = buildMap {
            check(userInput == null)
            putAll(super.generateSdJwtResponseClaims(transactionData, credential, userInput, docRequestId))
            put("result", JsonPrimitive(42))
        }
    }

    private object BarTransactionType: BooleanTransaction(
        displayName = "Bar",
        identifier = "bar"
    ) {
        override suspend fun generateMdocResponseElements(
            transactionData: TransactionData<Boolean>,
            credential: Credential,
            userInput: TransactionUserInput?,
            docRequestId: Int?
        ): Map<String, DataItem> = buildMap {
            check(userInput == null)
            putAll(super.generateMdocResponseElements(transactionData, credential, userInput, docRequestId))
            put("result", Uint(57UL))
        }

        override suspend fun generateSdJwtResponseClaims(
            transactionData: TransactionData<Boolean>,
            credential: Credential,
            userInput: TransactionUserInput?,
            docRequestId: Int?
        ): Map<String, JsonElement> = buildMap {
            check(userInput == null)
            putAll(super.generateSdJwtResponseClaims(transactionData, credential, userInput, docRequestId))
            put("result", JsonPrimitive(57))
        }
    }

    // Unregistered transaction type, will cause an error
    private object BuzTransactionType: BooleanTransaction(
        displayName = "Buz",
        identifier = "buz",
    )

    companion object {
        private const val TAG = "DigitalCredentialsPresentmentTest"

        private const val CLIENT_ID = "x509_san_dns:verifier.multipaz.org"
        private const val DNS_NAME = "verifier.multipaz.org"
        private const val ORIGIN = "https://verifier.multipaz.org"
        private const val APP_ID = "org.multipaz.testApp"
    }

    val documentStoreTestHarness = DocumentStoreTestHarness()

    // On Kotlin/JS, @BeforeTest using runTest is broken. Work around.
    private fun runTestWithSetup(block: suspend TestScope.() -> Unit) = runTest { setup(); block() }

    private suspend fun setup() {
        documentStoreTestHarness.initialize()
        documentStoreTestHarness.provisionStandardDocuments(
            keyAuthorizedNamespaces = listOf(
                ISO_18013_TRANSACTION_DATA_NAMESPACE,
                "foo",
                "bar"
            )
        )
        documentStoreTestHarness.documentTypeRepository.addTransactionType(FooTransactionType)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(BarTransactionType)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(PaymentTransaction)
        documentStoreTestHarness.provisionMdoc(
            displayName = "Payment Card Mdoc",
            docType = "org.multipaz.payment.sca.1",
            data = mapOf(
                "org.multipaz.payment.sca.1" to listOf(
                    Pair("account_id", Tstr("acc-12345"))
                )
            ),
            keyAuthorizedNamespaces = listOf(
                ISO_18013_TRANSACTION_DATA_NAMESPACE,
                PaymentTransaction.openId4VpMdocResponseNamespace
            )
        )
        documentStoreTestHarness.provisionSdJwtVc(
            displayName = "Payment Card SD-JWT",
            vct = "org.multipaz.payment.sca.1",
            data = listOf(
                Pair("account_id", JsonPrimitive("acc-12345"))
            )
        )
    }

    private class TipPresentmentSource(
        documentStore: DocumentStore,
        documentTypeRepository: DocumentTypeRepository,
    ) : PresentmentSource(
        documentStore = documentStore,
        documentTypeRepository = documentTypeRepository
    ) {
        var tipPercent: Double? = null
        val tipPercentByCredential = mutableMapOf<Credential, Double>()

        fun insertTip(tipPercent: Double) {
            this.tipPercent = tipPercent
        }

        fun insertTipForCredential(credential: Credential, tipPercent: Double) {
            tipPercentByCredential[credential] = tipPercent
        }

        private val delegate = SimplePresentmentSource(
            documentStore = documentStore,
            documentTypeRepository = documentTypeRepository,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
            domainsKeyBoundSdJwt = listOf("sdjwt")
        )

        override suspend fun resolveTrust(requester: Requester): TrustedRequesterIdentity? =
            delegate.resolveTrust(requester)

        override suspend fun showConsentPrompt(
            requester: Requester,
            trustedRequesterIdentity: TrustedRequesterIdentity?,
            presentmentData: PresentmentData,
            preselectedDocuments: List<Document>,
            onDocumentsInFocus: (documents: List<Document>) -> Unit
        ): PresentmentSelection? {
            val selections = presentmentData.useCases.mapIndexed { useCaseIndex, useCase ->
                if (preselectedDocuments.isNotEmpty()) {
                    val targetDoc = preselectedDocuments.getOrNull(useCaseIndex)
                    if (targetDoc != null) {
                        val matchingIndex = useCase.solutions.indexOfFirst { solution ->
                            solution.matches.any { it.credential.document == targetDoc }
                        }
                        if (matchingIndex != -1) listOf(matchingIndex) else listOf(0)
                    } else {
                        listOf(0)
                    }
                } else {
                    when {
                        useCase.solutions.isEmpty() -> emptyList()
                        useCase.allowMultiple -> useCase.solutions.indices.toList()
                        else -> listOf(0)
                    }
                }
            }
            val userInput = mutableMapOf<PresentmentCredentialMatch, Map<String, TransactionUserInput>>()
            presentmentData.useCases.forEachIndexed { index, useCase ->
                for (selection in selections[index]) {
                    if (selection in useCase.solutions.indices) {
                        for (match in useCase.solutions[selection].matches) {
                            val tip = tipPercentByCredential[match.credential] ?: tipPercent
                            if (tip != null) {
                                userInput[match] = mapOf(
                                    PaymentTransaction.identifier to PaymentTransaction.UserInput(tipPercent = tip)
                                )
                            }
                        }
                    }
                }
            }
            val ret = presentmentData.toPresentmentSelection(selections, userInput)
            onDocumentsInFocus(ret.matches.map { it.credential.document })
            return ret
        }

        override suspend fun getBadges(document: Document): List<DocumentBadge> =
            delegate.getBadges(document)

        override suspend fun selectCredential(
            document: Document,
            requestedClaims: List<RequestedClaim>,
            keyAgreementPossible: List<EcCurve>,
            credential: Credential?,
            keyBindingRequired: Boolean,
        ): Credential? =
            delegate.selectCredential(
                document,
                requestedClaims,
                keyAgreementPossible,
                credential,
                keyBindingRequired,
            )
    }

    private data class ShownConsentPrompt(
        val presentmentData: PresentmentData,
        val preselectedDocuments: List<Document>,
        val requester: Requester,
        val trustPoint: TrustPoint?
    )

    private data class TestOpenID4VPResponse(
        val shownConsentPrompts: List<ShownConsentPrompt>,
        val vpToken: Map<String, List<String>>,
        val nonce: String,
        val origin: String,
        val clientId: String,
    )

    private suspend fun testOpenID4VP(
        version: OpenID4VP.Version,
        signRequest: Boolean,
        encryptionKey: EcPrivateKey?,
        dcql: JsonObject,
        transactionData: List<String>,
        signRequestWithRsa: Boolean = false,
    ): TestOpenID4VPResponse {
        val presentmentSource = SimplePresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )

        val nonce = Random.nextBytes(16).toBase64Url()

        val readerAuthKey = if (signRequest) {
            val key: PrivateKey = if (signRequestWithRsa) {
                Crypto.createRsaPrivateKey(2048)
            } else {
                Crypto.createEcPrivateKey(EcCurve.P256)
            }
            val readerRootCerts = documentStoreTestHarness.readerRootKey.certChain.certificates
            val cert = MdocUtil.generateReaderCertificate(
                readerRootKey = documentStoreTestHarness.readerRootKey,
                readerKey = key.publicKey,
                subject = X500Name.fromName("CN=Multipaz Reader Cert Single-Use key"),
                dnsName = DNS_NAME,
                serial = ASN1Integer.fromRandom(128),
                validFrom = readerRootCerts.first().validityNotBefore,
                validUntil = readerRootCerts.first().validityNotAfter
            )
            AsymmetricKey.X509CertifiedExplicit(
                privateKey = key,
                certChain = X509CertChain(listOf(cert) + readerRootCerts)
            )
        } else {
            null
        }

        val request = OpenID4VP.generateRequest(
            version = version,
            origin = ORIGIN,
            nonce = nonce,
            responseEncryptionKey = encryptionKey?.publicKey,
            verifierIdentities = buildList {
                readerAuthKey?.let {
                    add(VerifierIdentity(it, CLIENT_ID))
                }
            },
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcql,
            jsonTransactionData = transactionData
        )

        if (signRequest) {
            val reqJws = request["request"]!!.jsonPrimitive.content
            val reqHeader = Json.decodeFromString<JsonObject>(
                reqJws.split('.')[0].fromBase64Url().decodeToString()
            )
            if (signRequestWithRsa) {
                assertEquals("RS256", reqHeader["alg"]?.jsonPrimitive?.content)
            } else {
                assertEquals("ES256", reqHeader["alg"]?.jsonPrimitive?.content)
            }
        }

        val protocol = when (version) {
            OpenID4VP.Version.DRAFT_24 -> "openid4vp"
            OpenID4VP.Version.DRAFT_29 -> {
                if (signRequest) {
                    "openid4vp-v1-signed"
                } else {
                    "openid4vp-v1-unsigned"
                }
            }
        }

        val shownConsentPrompts = mutableListOf<ShownConsentPrompt>()
        var telemetry: PresentmentTelemetry? = null

        val dcResponseObject = digitalCredentialsPresentment(
            protocol = protocol,
            data = request,
            appId = APP_ID,
            origin = ORIGIN,
            preselectedDocuments = emptyList(),
            source = presentmentSource,
            onTelemetry = { telemetry = it },
        )
        assertEquals(PresentmentOutcome.SUCCESS, telemetry?.outcome)
        assertEquals(PresentmentProtocol.W3C_DC_OPENID4VP, telemetry?.protocol)
        val decryptedDcResponse = if (encryptionKey != null) {
            val jweCompactSerialization = dcResponseObject["data"]!!.jsonObject["response"]!!.jsonPrimitive.content
            if (version == OpenID4VP.Version.DRAFT_29) {
                // From Section 8.3: If the selected public key contains a kid parameter, the JWE MUST
                // include the same value in the kid JWE Header Parameter (as defined in Section 4.1.6)
                // of the encrypted response.
                val protectedHeader = Json.decodeFromString(
                    JsonObject.serializer(),
                    jweCompactSerialization.split('.')[0].fromBase64Url().decodeToString()
                )
                assertEquals(
                    "response-encryption-key",
                    protectedHeader["kid"]!!.jsonPrimitive.content
                )
            }

            JsonWebEncryption.decrypt(
                jweCompactSerialization,
                AsymmetricKey.anonymous(
                    privateKey = encryptionKey,
                    algorithm = encryptionKey.curve.defaultKeyAgreementAlgorithm
                )
            )
        } else {
            dcResponseObject["data"]!!.jsonObject
        }

        // In OpenID4VP 1.0 this is a response of the form.
        //
        //  {
        //    "vp_token": {
        //      "<cred1>": ["<cred1response1>", "<cred1response2>", ...],
        //      "<cred2>": ["<cred2response1>", "<cred2response2">, ...],
        //      [...]
        //    }
        // }
        //
        // and in OpenID4VP Draft 24 it's of the form
        //
        //  {
        //    "vp_token": {
        //      "<cred1>": "<cred1response>",
        //      "<cred2>": "<cred2response>",
        //      [...]
        //    }
        //  }
        //
        val vpToken = mutableMapOf<String, List<String>>()
        for ((credId, result) in decryptedDcResponse["vp_token"]!!.jsonObject) {
            vpToken[credId] = when (version) {
                OpenID4VP.Version.DRAFT_24 -> listOf(result.jsonPrimitive.content)
                OpenID4VP.Version.DRAFT_29 -> result.jsonArray.toList().map { it.jsonPrimitive.content }
            }
        }

        return TestOpenID4VPResponse(
            shownConsentPrompts = shownConsentPrompts,
            vpToken = vpToken,
            nonce = nonce,
            origin = ORIGIN,
            clientId = if (version == OpenID4VP.Version.DRAFT_29) {
                if (signRequest) {
                    CLIENT_ID
                } else {
                    "web-origin:$ORIGIN"
                }
            } else {
                CLIENT_ID
            }
        )
    }

    suspend fun test_OpenID4VP_mdoc(
        version: OpenID4VP.Version,
        signRequest: Boolean,
        encryptionKey: EcPrivateKey?,
        dcql: String,
        transactionData: List<String>,
        expectedMdocResponse: String
    ) {
        val response = testOpenID4VP(
            version = version,
            signRequest = signRequest,
            encryptionKey = encryptionKey,
            dcql = Json.decodeFromString(JsonObject.serializer(), dcql),
            transactionData = transactionData
        )
        assertEquals(1, response.vpToken.keys.size)
        val credId = response.vpToken.keys.first()
        val encodedDeviceResponse = response.vpToken[credId]!![0].fromBase64Url()

        val encryptionKeyJwkThumbprint = encryptionKey?.publicKey?.toJwkThumbprint(Algorithm.SHA256)?.toByteArray()
        val handoverInfo = if (version == OpenID4VP.Version.DRAFT_29) {
            Cbor.encode(
                buildCborArray {
                    add(response.origin)
                    add(response.nonce)
                    if (encryptionKeyJwkThumbprint != null) {
                        add(encryptionKeyJwkThumbprint)
                    } else {
                        add(Simple.NULL)
                    }
                }
            )
        } else {
            Cbor.encode(
                buildCborArray {
                    add(response.origin)
                    if (signRequest) {
                        add(response.clientId)
                    } else {
                        add("web-origin:${response.origin}")
                    }
                    add(response.nonce)
                }
            )
        }
        Logger.iCbor(TAG, "handoverInfo", handoverInfo)
        val handoverInfoDigest = Crypto.digest(Algorithm.SHA256, handoverInfo)
        val sessionTranscript = buildCborArray {
            add(Simple.NULL) // DeviceEngagementBytes
            add(Simple.NULL) // EReaderKeyBytes
            addCborArray {
                add("OpenID4VPDCAPIHandover")
                add(handoverInfoDigest)
            }
        }

        val deviceResponse = DeviceResponse.fromDataItem(Cbor.decode(encodedDeviceResponse))
        deviceResponse.verifySingleDoc(
            sessionTranscript = sessionTranscript,
            transactionData = if (transactionData.isEmpty()) {
                emptyList()
            } else {
                documentStoreTestHarness.documentTypeRepository.parseJsonTransactions(
                    base64UrlEncodedJson = transactionData.map {
                        it.encodeToByteArray().toBase64Url()
                    }
                ).values.first()
            }
        )
        assertEquals(DeviceResponse.STATUS_OK, deviceResponse.status)
        assertEquals(1, deviceResponse.documents.size)
        val doc = deviceResponse.documents[0]
        assertEquals(
            expectedMdocResponse,
            deviceResponse.prettyPrint().trim()
        )
    }

    @OptIn(ExperimentalSerializationApi::class)
    suspend fun test_OpenID4VP_sdJwt(
        version: OpenID4VP.Version,
        signRequest: Boolean,
        encryptionKey: EcPrivateKey?,
        dcql: String,
        transactionData: List<String>,
        expectedSdJwtResponse: String,
        expectedKbJwtResponse: String?,
        signRequestWithRsa: Boolean = false,
        issuerKey: PublicKey = documentStoreTestHarness.dsKey.publicKey,
    ): SdJwtKb {
        val response = testOpenID4VP(
            version = version,
            signRequest = signRequest,
            encryptionKey = encryptionKey,
            dcql = Json.decodeFromString(JsonObject.serializer(), dcql),
            transactionData = transactionData,
            signRequestWithRsa = signRequestWithRsa,
        )
        assertEquals(1, response.vpToken.keys.size)
        val credId = response.vpToken.keys.first()
        val compactSerialization = response.vpToken[credId]!![0]
        val sdJwtKb = SdJwtKb.fromCompactSerialization(compactSerialization)
        val expectedAudience = if (version == OpenID4VP.Version.DRAFT_29) {
            "origin:$ORIGIN"
        } else {
            if (signRequest) CLIENT_ID else "web-origin:$ORIGIN"
        }
        val processedJwt = sdJwtKb.verify(
            issuerKey = issuerKey,
            checkNonce = { nonce -> nonce == response.nonce },
            checkAudience = { audience ->
                    expectedAudience == audience
            },
            checkCreationTime = { creationTime -> true },
            transactionData = if (transactionData.isEmpty()) {
                emptyList()
            } else {
                documentStoreTestHarness.documentTypeRepository.parseJsonTransactions(
                    base64UrlEncodedJson = transactionData.map {
                        it.encodeToByteArray().toBase64Url()
                    }
                ).values.first()
            }
        ).filterKeys { key -> !setOf("iat", "nbf", "exp", "cnf").contains(key) }  // filter out variable claims
        assertEquals(
            expectedSdJwtResponse,
            Json {
                prettyPrint = true
                prettyPrintIndent = "  "
            }.encodeToString(processedJwt)
        )
        if (expectedKbJwtResponse != null) {
            val filterOut = setOf("iat", "nonce", "aud", "sd_hash")
            val kbJwt = sdJwtKb.jwtBody.filterKeys { key -> !filterOut.contains(key) }
            assertEquals(
                expectedKbJwtResponse,
                Json {
                    prettyPrint = true
                    prettyPrintIndent = "  "
                }.encodeToString(kbJwt)
            )
        }
        return sdJwtKb
    }

    suspend fun test_OID4VP_mDL(
        versionDraftNumber: Int,
        signRequest: Boolean,
        encryptResponse: Boolean,
    ) {
        val version = when (versionDraftNumber) {
            24 -> OpenID4VP.Version.DRAFT_24
            29 -> OpenID4VP.Version.DRAFT_29
            else -> throw IllegalArgumentException("Unknown draft number")
        }
        val encryptionKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
        test_OpenID4VP_mdoc(
            version = version,
            signRequest = signRequest,
            encryptionKey = encryptionKey,
            dcql =
                """
                    {
                      "credentials": [{
                          "id": "mDL",
                          "format": "mso_mdoc",
                          "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                          "claims": [
                            { "path": ["org.iso.18013.5.1", "age_over_21"] },
                            { "path": ["org.iso.18013.5.1", "portrait"] }
                    ]}]}
                """.trimIndent().trim(),
            transactionData = listOf(),
            expectedMdocResponse =
                """
                    Document 0:
                      DocType: org.iso.18013.5.1.mDL
                      IssuerSigned:
                        org.iso.18013.5.1:
                          age_over_21: true
                          portrait: 5318 bytes
                """.trimIndent().trim(),
        )
    }

    suspend fun test_OID4VP_mDL_noClaims(
        versionDraftNumber: Int,
        signRequest: Boolean,
        encryptResponse: Boolean,
    ) {
        val version = when (versionDraftNumber) {
            24 -> OpenID4VP.Version.DRAFT_24
            29 -> OpenID4VP.Version.DRAFT_29
            else -> throw IllegalArgumentException("Unknown draft number")
        }
        val encryptionKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
        test_OpenID4VP_mdoc(
            version = version,
            signRequest = signRequest,
            encryptionKey = encryptionKey,
            dcql =
                """
                    {
                      "credentials": [{
                          "id": "mDL",
                          "format": "mso_mdoc",
                          "meta": { "doctype_value": "org.iso.18013.5.1.mDL" }
                    }]}
                """.trimIndent().trim(),
            transactionData = listOf(),
            expectedMdocResponse =
                """
                    Document 0:
                      DocType: org.iso.18013.5.1.mDL
                      IssuerSigned:
                """.trimIndent().trim(),
        )
    }

    suspend fun test_OID4VP_mDL_withTransaction(
        versionDraftNumber: Int,
        signRequest: Boolean,
        encryptResponse: Boolean,
    ) {
        val version = when (versionDraftNumber) {
            24 -> OpenID4VP.Version.DRAFT_24
            29 -> OpenID4VP.Version.DRAFT_29
            else -> throw IllegalArgumentException("Unknown draft number")
        }
        val encryptionKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
        test_OpenID4VP_mdoc(
            version = version,
            signRequest = signRequest,
            encryptionKey = encryptionKey,
            dcql =
                """
                    {
                      "credentials": [{
                          "id": "mDL",
                          "format": "mso_mdoc",
                          "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                          "claims": [
                            { "path": ["org.iso.18013.5.1", "age_over_21"] },
                            { "path": ["org.iso.18013.5.1", "portrait"] }
                    ]}]}
                """.trimIndent().trim(),
            transactionData = listOf(
                makeTransactionData(FooTransactionType, "mDL"),
                makeTransactionData(BarTransactionType, "mDL",
                    algorithms = listOf(Algorithm.SHA384, Algorithm.SHA512))
            ),
            expectedMdocResponse =
                """
                    Document 0:
                      DocType: org.iso.18013.5.1.mDL
                      IssuerSigned:
                        org.iso.18013.5.1:
                          age_over_21: true
                          portrait: 5318 bytes
                      DeviceNamespaces:
                        foo:
                          transactionDataHash: 32 bytes
                          result: 42
                        bar:
                          transactionDataHashAlg: -43
                          transactionDataHash: 48 bytes
                          result: 57
                """.trimIndent().trim(),
        )
    }

    suspend fun test_OID4VP_SDJWT(
        versionDraftNumber: Int,
        signRequest: Boolean,
        encryptResponse: Boolean,
    ) {
        val version = when (versionDraftNumber) {
            24 -> OpenID4VP.Version.DRAFT_24
            29 -> OpenID4VP.Version.DRAFT_29
            else -> throw IllegalArgumentException("Unknown draft number")
        }
        val encryptionKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
        test_OpenID4VP_sdJwt(
            version = version,
            signRequest = signRequest,
            encryptionKey = encryptionKey,
            dcql =
                """
                    {
                      "credentials": [{
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": { "vct_values": [ "urn:eudi:pid:1" ] },
                          "claims": [
                            { "path": ["place_of_birth", "country"] },
                            { "path": ["given_name"] },
                            { "path": ["family_name"] }
                    ]}]}                
                """.trimIndent().trim(),
            transactionData = listOf(),
            expectedSdJwtResponse =
                """
                    {
                      "iss": "https://example-issuer.com",
                      "vct": "urn:eudi:pid:1",
                      "family_name": "Mustermann",
                      "given_name": "Erika",
                      "place_of_birth": {
                        "country": "ZZ"
                      }
                    }
                """.trimIndent().trim(),
            expectedKbJwtResponse = null
        )
    }

    suspend fun test_OID4VP_SDJWT_RSA(
        versionDraftNumber: Int,
    ) {
        val version = when (versionDraftNumber) {
            24 -> OpenID4VP.Version.DRAFT_24
            29 -> OpenID4VP.Version.DRAFT_29
            else -> throw IllegalArgumentException("Unknown draft number")
        }

        // 1. Create an RSA Document Signing (DS) key pair and certificate
        val rsaDsPrivateKey = Crypto.createRsaPrivateKey(2048)
        val rsaDsCert = MdocUtil.generateDsCertificate(
            iacaKey = documentStoreTestHarness.iacaKey,
            dsKey = rsaDsPrivateKey.publicKey,
            subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST RSA DS"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = documentStoreTestHarness.validFrom,
            validUntil = documentStoreTestHarness.validUntil
        )
        val rsaDsKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(rsaDsCert)),
            privateKey = rsaDsPrivateKey,
            algorithm = Algorithm.RS256
        )

        // 2. Provision an SD-JWT VC credential with RSA device key binding and RSA issuer signing
        val vct = "urn:eudi:pid:rsa:1"
        documentStoreTestHarness.provisionSdJwtVc(
            displayName = "EU PID (RSA)",
            vct = vct,
            data = listOf(
                Pair("age_over_18", JsonPrimitive(true)),
                Pair("family_name", JsonPrimitive("Mustermann")),
                Pair("given_name", JsonPrimitive("Erika")),
            ),
            dsKey = rsaDsKey,
            createKeySettings = SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.RS256_2048)
                .build()
        )

        // 3. Present over OpenID4VP with RSA-signed request (verifier authentication)
        val sdJwtKb = test_OpenID4VP_sdJwt(
            version = version,
            signRequest = true,
            signRequestWithRsa = true,
            issuerKey = rsaDsPrivateKey.publicKey,
            encryptionKey = null,
            dcql =
                """
                    {
                      "credentials": [{
                          "id": "pid_rsa",
                          "format": "dc+sd-jwt",
                          "meta": { "vct_values": [ "$vct" ] },
                          "claims": [
                            { "path": ["age_over_18"] },
                            { "path": ["given_name"] },
                            { "path": ["family_name"] }
                    ]}]}                
                """.trimIndent().trim(),
            transactionData = listOf(),
            expectedSdJwtResponse =
                """
                    {
                      "iss": "https://example-issuer.com",
                      "vct": "$vct",
                      "age_over_18": true,
                      "family_name": "Mustermann",
                      "given_name": "Erika"
                    }
                """.trimIndent().trim(),
            expectedKbJwtResponse = null
        )

        // 4. Assert RSA specifics:
        // Device key in SD-JWT cnf claim is RSA
        val kbKey = sdJwtKb.sdJwt.kbKey
        assertNotNull(kbKey)
        assertTrue(kbKey is RsaPublicKey)

        // Issuer key is RSA
        assertTrue(rsaDsPrivateKey.publicKey is RsaPublicKey)

        // Verify SD-JWT JWS header used RS256
        val sdJwtCompact = sdJwtKb.compactSerialization.substringBefore('~')
        val sdJwtHeader = Json.decodeFromString<JsonObject>(
            sdJwtCompact.split('.')[0].fromBase64Url().decodeToString()
        )
        assertEquals("RS256", sdJwtHeader["alg"]?.jsonPrimitive?.content)

        // Verify KB-JWT header used RS256 and typ kb+jwt
        val kbJwtCompact = sdJwtKb.compactSerialization.substringAfterLast('~')
        val kbJwtHeader = Json.decodeFromString<JsonObject>(
            kbJwtCompact.split('.')[0].fromBase64Url().decodeToString()
        )
        assertEquals("RS256", kbJwtHeader["alg"]?.jsonPrimitive?.content)
        assertEquals("kb+jwt", kbJwtHeader["typ"]?.jsonPrimitive?.content)
    }

    suspend fun test_OID4VP_SDJWT_withTransaction(
        versionDraftNumber: Int,
        signRequest: Boolean,
        encryptResponse: Boolean,
    ) {
        val version = when (versionDraftNumber) {
            24 -> OpenID4VP.Version.DRAFT_24
            29 -> OpenID4VP.Version.DRAFT_29
            else -> throw IllegalArgumentException("Unknown draft number")
        }
        val encryptionKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
        test_OpenID4VP_sdJwt(
            version = version,
            signRequest = signRequest,
            encryptionKey = encryptionKey,
            dcql =
                """
                    {
                      "credentials": [{
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": { "vct_values": [ "urn:eudi:pid:1" ] },
                          "claims": [
                            { "path": ["place_of_birth", "country"] },
                            { "path": ["given_name"] },
                            { "path": ["family_name"] }
                    ]}]}                
                """.trimIndent().trim(),
            transactionData = listOf(
                makeTransactionData(FooTransactionType, "pid",
                    algorithms = listOf(Algorithm.SHA384, Algorithm.SHA512)),
                makeTransactionData(BarTransactionType, "pid",
                    algorithms = listOf(Algorithm.SHA384, Algorithm.SHA512))
            ),
            expectedSdJwtResponse =
                """
                    {
                      "iss": "https://example-issuer.com",
                      "vct": "urn:eudi:pid:1",
                      "family_name": "Mustermann",
                      "given_name": "Erika",
                      "place_of_birth": {
                        "country": "ZZ"
                      }
                    }
                """.trimIndent().trim(),
            expectedKbJwtResponse = """
                {
                  "kb_foo": {
                    "result": 42
                  },
                  "bar": {
                    "result": 57
                  },
                  "transaction_data_hashes_alg": "sha-384",
                  "transaction_data_hashes": [
                    "u7YpNRo4AwUtcGu5pvec-utbtMgp-9igj_mDLK2mm5juySa9b6ORQIQco1Jowz77",
                    "qY4IVRKWfa4jaq8MEJNc3a-Zsf6hXmo5cEPZ_GzN5ytDtHvg94nwPjN_rg7SlRuE"
                  ]
                }
            """.trimIndent().trim()
        )
    }

    suspend fun test_OID4VP_SDJWT_unknownTransaction(
        versionDraftNumber: Int,
        signRequest: Boolean,
        encryptResponse: Boolean,
    ) {
        val version = when (versionDraftNumber) {
            24 -> OpenID4VP.Version.DRAFT_24
            29 -> OpenID4VP.Version.DRAFT_29
            else -> throw IllegalArgumentException("Unknown draft number")
        }
        val encryptionKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
        assertFailsWith(IllegalStateException::class) {
            test_OpenID4VP_sdJwt(
                version = version,
                signRequest = signRequest,
                encryptionKey = encryptionKey,
                dcql =
                    """
                    {
                      "credentials": [{
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": { "vct_values": [ "urn:eudi:pid:1" ] },
                          "claims": [
                            { "path": ["place_of_birth", "country"] },
                            { "path": ["given_name"] },
                            { "path": ["family_name"] }
                    ]}]}                
                """.trimIndent().trim(),
                transactionData = listOf(makeTransactionData(BuzTransactionType, "pid")),
                expectedSdJwtResponse = "",
                expectedKbJwtResponse = null
            )
        }
    }

    suspend fun test_OID4VP_SDJWT_failingTransaction(
        versionDraftNumber: Int,
        signRequest: Boolean,
        encryptResponse: Boolean,
    ) {
        val version = when (versionDraftNumber) {
            24 -> OpenID4VP.Version.DRAFT_24
            29 -> OpenID4VP.Version.DRAFT_29
            else -> throw IllegalArgumentException("Unknown draft number")
        }
        val encryptionKey = if (encryptResponse) Crypto.createEcPrivateKey(EcCurve.P256) else null
        assertFailsWith(PresentmentCannotSatisfyRequestException::class) {
            test_OpenID4VP_sdJwt(
                version = version,
                signRequest = signRequest,
                encryptionKey = encryptionKey,
                dcql =
                    """
                    {
                      "credentials": [{
                          "id": "pid",
                          "format": "dc+sd-jwt",
                          "meta": { "vct_values": [ "urn:eudi:pid:1" ] },
                          "claims": [
                            { "path": ["place_of_birth", "country"] },
                            { "path": ["given_name"] },
                            { "path": ["family_name"] }
                    ]}]}                
                """.trimIndent().trim(),
                transactionData = listOf(
                    makeTransactionData(FooTransactionType, "pid", succeed = false)
                ),
                expectedSdJwtResponse = "",
                expectedKbJwtResponse = null
            )
        }
    }

    private fun makeTransactionData(
        transactionType: TransactionType<Boolean>,
        credentialId: String,
        succeed: Boolean = true,
        algorithms: List<Algorithm>? = null
    ) = buildJsonObject {
            put("type", transactionType.identifier)
            putJsonArray("credential_ids") {
                add(credentialId)
            }
            put("succeed", succeed)
            algorithms?.let {
                putJsonArray("transaction_data_hashes_alg") {
                    for (alg in it) {
                        add(alg.hashAlgorithmName)
                    }
                }
            }
        }.toString()

    /**
     * A transaction type which asks for the given mandate to be delegated.
     *
     * @param declared whether the type declares that it delegates, see [TransactionType.delegates]
     */
    private class DelegatingTransactionType(
        identifier: String,
        private val mandate: JsonObject,
        declared: Boolean = true,
        private val digestAlgorithm: Algorithm = Algorithm.SHA256,
    ) : BooleanTransaction(displayName = "Delegating $identifier", identifier = identifier) {
        override val delegates: Boolean = declared

        override suspend fun generateSdJwtDelegation(
            transactionData: TransactionData<Boolean>,
            credential: Credential,
            userInput: TransactionUserInput?
        ): SdJwtDelegation = SdJwtDelegation(
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate)),
            digestAlgorithm = digestAlgorithm
        )
    }

    private class DelegationResponse(
        val compactSerialization: String,
        val nonce: String,
        val jsonTransactionData: List<String>,
    )

    /** Presents the payment card SD-JWT over OpenID4VP with the given transaction types. */
    private suspend fun presentWithTransactions(
        transactionTypes: List<TransactionType<Boolean>>
    ): DelegationResponse {
        val transactionData = transactionTypes.map { makeTransactionData(it, "card") }
        val response = testOpenID4VP(
            version = OpenID4VP.Version.DRAFT_29,
            signRequest = false,
            encryptionKey = null,
            dcql = Json.decodeFromString(
                JsonObject.serializer(),
                """
                    {
                      "credentials": [{
                          "id": "card",
                          "format": "dc+sd-jwt",
                          "meta": { "vct_values": [ "org.multipaz.payment.sca.1" ] },
                          "claims": [ { "path": ["account_id"] } ]
                      }]
                    }
                """.trimIndent()
            ),
            transactionData = transactionData
        )
        assertEquals(setOf("card"), response.vpToken.keys)
        return DelegationResponse(
            compactSerialization = response.vpToken["card"]!!.single(),
            nonce = response.nonce,
            jsonTransactionData = transactionData
        )
    }

    private suspend fun verifyDelegation(
        response: DelegationResponse,
        allowOpenDelegation: Boolean = false,
        allowMultipleDelegatePayloads: Boolean = false,
    ): VerifiedDelegatedSdJwt = DelegatedSdJwt.fromCompactSerialization(
        response.compactSerialization
    ).verify(
        issuerKey = documentStoreTestHarness.dsKey.publicKey,
        checkNonce = { nonce -> nonce == response.nonce },
        checkAudience = { audience -> audience == "origin:$ORIGIN" },
        checkCreationTime = { true },
        transactionData = documentStoreTestHarness.documentTypeRepository.parseJsonTransactions(
            base64UrlEncodedJson = response.jsonTransactionData.map {
                it.encodeToByteArray().toBase64Url()
            }
        ).values.first(),
        allowOpenDelegation = allowOpenDelegation,
        allowMultipleDelegatePayloads = allowMultipleDelegatePayloads
    )

    private fun closedMandate() = buildJsonObject {
        put("vct", "mandate.payment.closed.1")
        put("amount", 15000)
    }

    @Test
    fun OID4VP_SDJWT_delegation_closedMandate() = runTestWithSetup {
        val mandate = closedMandate()
        val type = DelegatingTransactionType("delegate_closed", mandate)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val response = presentWithTransactions(listOf(type))

        // A Delegated SD-JWT, not an ordinary SD-JWT+KB.
        assertTrue(response.compactSerialization.contains("~~"))
        val verified = verifyDelegation(response)
        assertEquals(1, verified.delegations.size)
        assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT, verified.delegations[0].type)
        assertEquals(listOf(mandate), verified.finalDelegatePayloads)
        assertNull(verified.keyBindingBody)
        // The hop is bound to the transaction data the verifier asked for.
        assertTrue(verified.delegations[0].kbSdJwt.jwtBody.containsKey("transaction_data_hashes"))
        // SHA-256 unless the type asks for another algorithm.
        assertEquals(
            JsonPrimitive(Algorithm.SHA256.hashAlgorithmName),
            verified.delegations[0].kbSdJwt.jwtBody["_sd_alg"]
        )
    }

    @Test
    fun OID4VP_SDJWT_delegation_digestAlgorithmIsUsed() = runTestWithSetup {
        val mandate = closedMandate()
        val type = DelegatingTransactionType(
            "delegate_sha384", mandate, digestAlgorithm = Algorithm.SHA384
        )
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val response = presentWithTransactions(listOf(type))

        val verified = verifyDelegation(response)
        assertEquals(
            JsonPrimitive(Algorithm.SHA384.hashAlgorithmName),
            verified.delegations[0].kbSdJwt.jwtBody["_sd_alg"]
        )
        assertEquals(listOf(mandate), verified.finalDelegatePayloads)
    }

    @Test
    fun OID4VP_SDJWT_delegation_openMandate() = runTestWithSetup {
        val agentKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val mandate = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            put("cnf", buildJsonObject {
                put("jwk", agentKey.publicKey.toJwk(additionalClaims = null))
            })
        }
        val type = DelegatingTransactionType("delegate_open", mandate)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val response = presentWithTransactions(listOf(type))

        // An open mandate delegates further, so the verifier has to opt in to accepting it.
        assertFailsWith<IllegalStateException> { verifyDelegation(response) }
        val verified = verifyDelegation(response, allowOpenDelegation = true)
        assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT_KB, verified.delegations.single().type)
        assertEquals(agentKey.publicKey,
            PublicKey.fromJwk(
                verified.finalDelegatePayloads.single()["cnf"]!!.jsonObject["jwk"]!!.jsonObject
            )
        )
    }

    @Test
    fun OID4VP_SDJWT_delegation_atMostOneDelegatingTransaction() = runTestWithSetup {
        val first = DelegatingTransactionType("delegate_first", closedMandate())
        val second = DelegatingTransactionType("delegate_second", closedMandate())
        documentStoreTestHarness.documentTypeRepository.addTransactionType(first)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(second)

        // Both declare that they delegate, so the request is refused before any consent.
        val error = assertFailsWith<IllegalStateException> {
            presentWithTransactions(listOf(first, second))
        }
        assertTrue(error.message!!.contains("Problem processing transaction(s)"))
        assertEquals(
            "At most one transaction type may request a delegation",
            assertIs<IllegalArgumentException>(error.cause).message
        )
    }

    // Delegate SD-JWT §7.1 sends one item per mandate, so a request for several mandates holds
    // several items of the one type, answered by one Delegated SD-JWT.
    @Test
    fun OID4VP_SDJWT_delegation_itemsOfOneTypeAreAnsweredTogether() = runTestWithSetup {
        val type = DelegatingTransactionType("delegate_same", closedMandate())
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val response = presentWithTransactions(listOf(type, type))

        val verified = verifyDelegation(response, allowMultipleDelegatePayloads = true)
        assertEquals(1, verified.delegations.size)
        assertEquals(2, verified.finalDelegatePayloads.size)
        assertEquals(1, paymentCardSdJwtUsageCount())
    }

    /** A type whose items ask for different digest algorithms, which one hop cannot carry. */
    private class MixedDigestTransactionType :
        BooleanTransaction(displayName = "Mixed digests", identifier = "delegate_mixed") {
        private var calls = 0

        override val delegates: Boolean
            get() = true

        override suspend fun generateSdJwtDelegation(
            transactionData: TransactionData<Boolean>,
            credential: Credential,
            userInput: TransactionUserInput?
        ): SdJwtDelegation = SdJwtDelegation(
            delegatePayloads = listOf(
                DelegatePayload.fromJsonObject(buildJsonObject {
                    put("vct", "mandate.payment.closed.1")
                    put("n", calls)
                })
            ),
            digestAlgorithm = if (calls++ == 0) Algorithm.SHA256 else Algorithm.SHA384
        )
    }

    @Test
    fun OID4VP_SDJWT_delegation_itemsWithDifferentDigestAlgorithmsAreRefused() = runTestWithSetup {
        val type = MixedDigestTransactionType()
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val error = assertFailsWith<IllegalStateException> {
            presentWithTransactions(listOf(type, type))
        }
        assertTrue(error.message!!.contains("different digest algorithms"))
        // Refused before the credential was used up.
        assertEquals(0, paymentCardSdJwtUsageCount())
    }

    @Test
    fun OID4VP_SDJWT_delegation_undeclaredDelegationsCaughtWhenResponding() = runTestWithSetup {
        // These return a delegation without declaring it, so only the check made when the
        // response is generated can catch them.
        val first = DelegatingTransactionType("delegate_first", closedMandate(), declared = false)
        val second = DelegatingTransactionType("delegate_second", closedMandate(), declared = false)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(first)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(second)

        val error = assertFailsWith<IllegalStateException> {
            presentWithTransactions(listOf(first, second))
        }
        assertTrue(error.message!!.contains("At most one transaction type may request a delegation"))
    }

    /** A transaction type which refuses every request it is asked to validate. */
    private class RejectingTransactionType(
        identifier: String
    ) : BooleanTransaction(displayName = "Rejecting $identifier", identifier = identifier) {
        override suspend fun validateTransactionRequest(
            items: List<TransactionData<Boolean>>
        ): List<TransactionData<Boolean>> {
            throw IllegalArgumentException("Rejected by test")
        }
    }

    /** A transaction type which records how many items each validation call received. */
    private class RecordingTransactionType(
        identifier: String
    ) : BooleanTransaction(displayName = "Recording $identifier", identifier = identifier) {
        val itemCountPerCall = mutableListOf<Int>()

        override suspend fun validateTransactionRequest(
            items: List<TransactionData<Boolean>>
        ): List<TransactionData<Boolean>> {
            itemCountPerCall.add(items.size)
            return items
        }
    }

    @Test
    fun OID4VP_validateTransactionRequest_rejectionAbortsRequest() = runTestWithSetup {
        val type = RejectingTransactionType("rejecting")
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val error = assertFailsWith<IllegalStateException> {
            presentWithTransactions(listOf(type))
        }
        assertTrue(error.message!!.contains("Problem processing transaction(s)"))
        val cause = assertIs<IllegalArgumentException>(error.cause)
        assertEquals("Rejected by test", cause.message)
    }

    /** A type which returns copies of its items from validation, as one that resolved something would. */
    private class ReplacingTransactionType(
        private val returnTooFew: Boolean = false,
    ) : BooleanTransaction(displayName = "Replacing", identifier = "delegate_replacing") {
        private val returned = mutableListOf<TransactionData<Boolean>>()
        var delegationSawReturnedItem = false

        override val delegates: Boolean
            get() = true

        override suspend fun validateTransactionRequest(
            items: List<TransactionData<Boolean>>
        ): List<TransactionData<Boolean>> {
            val copies = items.map {
                TransactionData(
                    type = it.type,
                    payload = it.payload,
                    protocol = it.protocol,
                    rawBytes = it.rawBytes,
                    hashAlgorithms = it.hashAlgorithms
                )
            }
            returned.addAll(copies)
            return if (returnTooFew) copies.drop(1) else copies
        }

        override suspend fun generateSdJwtDelegation(
            transactionData: TransactionData<Boolean>,
            credential: Credential,
            userInput: TransactionUserInput?
        ): SdJwtDelegation {
            delegationSawReturnedItem = returned.any { it === transactionData }
            return SdJwtDelegation(
                delegatePayloads = listOf(
                    DelegatePayload.fromJsonObject(buildJsonObject { put("vct", "mandate.payment.closed.1") })
                )
            )
        }
    }

    @Test
    fun OID4VP_validateTransactionRequest_returnedItemsAreTheOnesUsed() = runTestWithSetup {
        val type = ReplacingTransactionType()
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val response = presentWithTransactions(listOf(type))

        assertTrue(type.delegationSawReturnedItem)
        // Same raw bytes, so the hash the response carries is still the one the verifier expects.
        verifyDelegation(response)
    }

    @Test
    fun OID4VP_validateTransactionRequest_wrongNumberOfItemsIsRefused() = runTestWithSetup {
        val type = ReplacingTransactionType(returnTooFew = true)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val error = assertFailsWith<IllegalStateException> {
            presentWithTransactions(listOf(type))
        }
        assertTrue(error.message!!.contains("Problem processing transaction(s)"))
        assertEquals(0, paymentCardSdJwtUsageCount())
    }

    @Test
    fun OID4VP_validateTransactionRequest_calledOncePerCredentialAndType() = runTestWithSetup {
        val first = RecordingTransactionType("recording_first")
        val second = RecordingTransactionType("recording_second")
        documentStoreTestHarness.documentTypeRepository.addTransactionType(first)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(second)

        // Two items of the first type and one of the second, all for the same credential.
        presentWithTransactions(listOf(first, first, second))

        // Each type is validated once and only sees the items of its own type.
        assertEquals(listOf(2), first.itemCountPerCall)
        assertEquals(listOf(1), second.itemCountPerCall)
    }

    private suspend fun verifyPresentation(
        response: DelegationResponse,
        allowDelegation: Boolean,
        nonce: String = response.nonce,
        allowOpenDelegation: Boolean = false,
        allowMultipleDelegatePayloads: Boolean = false,
    ): JsonVerifiedPresentation = VerificationUtil.verifySdJwtPresentation(
        compactSerialization = response.compactSerialization,
        nonce = nonce,
        documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        transactionData = documentStoreTestHarness.documentTypeRepository.parseJsonTransactions(
            base64UrlEncodedJson = response.jsonTransactionData.map {
                it.encodeToByteArray().toBase64Url()
            }
        ).values.first(),
        expectedAudience = "origin:$ORIGIN",
        allowDelegation = allowDelegation,
        allowOpenDelegation = allowOpenDelegation,
        allowMultipleDelegatePayloads = allowMultipleDelegatePayloads
    ) as JsonVerifiedPresentation

    @Test
    fun verifier_delegatedSdJwt_refusedUnlessExpected() = runTestWithSetup {
        val type = DelegatingTransactionType("delegate_closed", closedMandate())
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        val response = presentWithTransactions(listOf(type))

        val error = assertFailsWith<IllegalStateException> {
            verifyPresentation(response, allowDelegation = false)
        }
        assertTrue(error.message!!.contains("Delegated SD-JWT presentation was not expected"))
    }

    @Test
    fun verifier_delegatedSdJwt_closedMandate() = runTestWithSetup {
        val mandate = closedMandate()
        val type = DelegatingTransactionType("delegate_closed", mandate)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        val response = presentWithTransactions(listOf(type))

        val presentation = verifyPresentation(response, allowDelegation = true)

        val delegation = assertNotNull(presentation.delegation)
        assertEquals(listOf(mandate), delegation.finalDelegatePayloads)
        assertEquals("org.multipaz.payment.sca.1", presentation.vct)
        assertTrue(presentation.keyBound)
        // The issuer's claims come from the initial SD-JWT, the holder's from the final hop.
        assertEquals(
            JsonPrimitive("acc-12345"),
            presentation.issuerSignedClaims.first { it.claimPath[0] == JsonPrimitive("account_id") }.value
        )
        assertTrue(presentation.deviceSignedClaims.any {
            it.claimPath[0] == JsonPrimitive("transaction_data_hashes")
        })
    }

    @Test
    fun verifier_delegatedSdJwt_openMandate() = runTestWithSetup {
        val agentKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val mandate = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            put("cnf", buildJsonObject {
                put("jwk", agentKey.publicKey.toJwk(additionalClaims = null))
            })
        }
        val type = DelegatingTransactionType("delegate_open", mandate)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        val response = presentWithTransactions(listOf(type))

        // A verifier which expects the chain to end with a key binding does not accept one that ends open,
        // even when it accepts delegation and the nonce is its own.
        val refused = assertFailsWith<IllegalStateException> {
            verifyPresentation(response, allowDelegation = true)
        }
        assertTrue(refused.message!!.contains("open delegation"))

        val presentation = verifyPresentation(response, allowDelegation = true, allowOpenDelegation = true)

        val delegation = assertNotNull(presentation.delegation)
        assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT_KB, delegation.delegations.single().type)
    }

    @Test
    fun verifier_delegatedSdJwt_severalMandatesNeedTheirOwnFlag() = runTestWithSetup {
        val type = DelegatingTransactionType("delegate_same", closedMandate())
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        // Two items of the one type: one hop carrying two mandates.
        val response = presentWithTransactions(listOf(type, type))

        assertFailsWith<IllegalStateException> {
            verifyPresentation(response, allowDelegation = true)
        }
        // Accepting open delegation is not accepting several mandates.
        assertFailsWith<IllegalStateException> {
            verifyPresentation(response, allowDelegation = true, allowOpenDelegation = true)
        }
        val presentation = verifyPresentation(
            response, allowDelegation = true, allowMultipleDelegatePayloads = true
        )
        assertEquals(2, assertNotNull(presentation.delegation).finalDelegatePayloads.size)
    }

    @Test
    fun verifier_delegatedSdJwt_wrongNonceIsRefused() = runTestWithSetup {
        val type = DelegatingTransactionType("delegate_closed", closedMandate())
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        val response = presentWithTransactions(listOf(type))

        assertFailsWith<IllegalStateException> {
            verifyPresentation(response, allowDelegation = true, nonce = "not-the-nonce")
        }
    }

    @Test
    fun verifier_ordinarySdJwt_hasNoDelegation() = runTestWithSetup {
        // A transaction type which doesn't delegate gives an ordinary SD-JWT+KB.
        val type = RecordingTransactionType("recording")
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        val response = presentWithTransactions(listOf(type))

        val presentation = verifyPresentation(response, allowDelegation = false)

        assertNull(presentation.delegation)
    }

    private suspend fun paymentCardSdJwtUsageCount(): Int = documentStoreTestHarness.documentStore
        .listDocuments()
        .first { it.displayName == "Payment Card SD-JWT" }
        .getCredentials()
        .single()
        .usageCount

    @Test
    fun OID4VP_SDJWT_refusedTransactionDoesNotUseUpCredential() = runTestWithSetup {
        // Undeclared, so the refusal happens when the response is generated, the case where the
        // credential could be wrongly used up.
        val first = DelegatingTransactionType("delegate_first", closedMandate(), declared = false)
        val second = DelegatingTransactionType("delegate_second", closedMandate(), declared = false)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(first)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(second)
        assertEquals(0, paymentCardSdJwtUsageCount())

        assertFailsWith<IllegalStateException> {
            presentWithTransactions(listOf(first, second))
        }

        // The request was refused, so the credential must not have been used up.
        assertEquals(0, paymentCardSdJwtUsageCount())
    }

    @Test
    fun OID4VP_SDJWT_delegationUsesUpCredentialOnce() = runTestWithSetup {
        val type = DelegatingTransactionType("delegate_once", closedMandate())
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        assertEquals(0, paymentCardSdJwtUsageCount())

        presentWithTransactions(listOf(type))

        assertEquals(1, paymentCardSdJwtUsageCount())
    }

    private class IsoDelegationResponse(
        val deviceRequest: DeviceRequest,
        val sessionTranscript: DataItem,
        val deviceResponse: DeviceResponse,
        val creationTime: Instant,
        val encryptionKey: EcPrivateKey? = null,
        val encryptionParameters: EncryptionParameters? = null,
    )

    /** Presents the payment card SD-JWT over ISO/IEC 18013-5 with the given transaction types. */
    private suspend fun presentOverIso(
        transactionTypes: List<TransactionType<Boolean>>,
        encrypted: Boolean = false,
    ): IsoDelegationResponse {
        val encryptionKey = if (encrypted) Crypto.createEcPrivateKey(EcCurve.P256) else null
        val encryptionParameters = encryptionKey?.let {
            val now = Clock.System.now()
            val certificate = buildX509Cert(
                publicKey = it.publicKey,
                signingKey = AsymmetricKey.anonymous(it, it.curve.defaultSigningAlgorithm),
                serialNumber = ASN1Integer(1L),
                subject = X500Name.fromName("CN=Encrypted Document Receiver"),
                issuer = X500Name.fromName("CN=Encrypted Document Receiver"),
                validFrom = (now - 1.hours).truncateToWholeSeconds(),
                validUntil = (now + 1.hours).truncateToWholeSeconds()
            ) {
                includeSubjectKeyIdentifier()
                setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
                setBasicConstraints(true, null)
            }
            EncryptionParameters.fromValues(
                recipientPublicKey = it.publicKey,
                recipientCertificates = listOf(certificate)
            )
        }
        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }
        val source = TipPresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        )
        val deviceRequest = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(listOf(0))),
                        purposeHints = emptyMap()
                    )
                )
            )
        ) {
            addDocRequest(
                docType = "org.multipaz.payment.sca.1",
                nameSpaces = mapOf(
                    "_" to mapOf("sdjwtvc_account_id" to false),
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to transactionTypes.associate { it.identifier to true }
                ),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = mapOf(
                        "sdjwtvc_account_id" to buildJsonArray { add("account_id") }
                    ),
                    transactionData = TransactionsInfo(
                        data = transactionTypes.associate { it.identifier to it.serializeIso18013Request(true) }
                    ),
                    docResponseEncryption = encryptionParameters
                )
            )
        }
        val creationTime = Clock.System.now()
        val isoResponse = mdocPresentment(
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = source,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = ORIGIN,
            creationTime = creationTime,
            preselectedDocuments = emptyList(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {}
        )
        return IsoDelegationResponse(
            deviceRequest, sessionTranscript, isoResponse.deviceResponse, creationTime,
            encryptionKey, encryptionParameters
        )
    }

    private suspend fun IsoDelegationResponse.verifyDeviceResponse(
        allowDelegation: Boolean = false,
        allowOpenDelegation: Boolean = false,
        allowMultipleDelegatePayloads: Boolean = false,
    ) = deviceResponse.verify(
        sessionTranscript = sessionTranscript,
        eReaderKey = null,
        deviceRequest = deviceRequest,
        documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        atTime = creationTime,
        allowDelegation = allowDelegation,
        allowOpenDelegation = allowOpenDelegation,
        allowMultipleDelegatePayloads = allowMultipleDelegatePayloads,
    )

    private suspend fun OtherDocument.delegatedSdJwt(): DelegatedSdJwt = DelegatedSdJwt.fromCompactSerialization(
        data.toByteArray().zlibInflate().decodeToString()
    )

    private suspend fun IsoDelegationResponse.delegatedSdJwt(): DelegatedSdJwt =
        deviceResponse.otherDocuments.single().delegatedSdJwt()

    private suspend fun IsoDelegationResponse.decryptDocuments(
        allowDelegation: Boolean = false,
        allowOpenDelegation: Boolean = false,
        allowMultipleDelegatePayloads: Boolean = false,
    ): EncryptedDocumentsPlaintext = deviceResponse.encryptedDocuments.single().decrypt(
        recipientPrivateKey = AsymmetricKey.AnonymousExplicit(encryptionKey!!, Algorithm.ECDH_P256),
        encryptionParameters = encryptionParameters!!,
        sessionTranscript = sessionTranscript,
        atTime = creationTime,
        deviceRequest = deviceRequest,
        documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        allowDelegation = allowDelegation,
        allowOpenDelegation = allowOpenDelegation,
        allowMultipleDelegatePayloads = allowMultipleDelegatePayloads,
    )

    @Test
    fun Iso18013_SdJwtVc_delegation_closedMandate() = runTestWithSetup {
        val mandate = closedMandate()
        val type = DelegatingTransactionType("delegate_iso", mandate)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val response = presentOverIso(listOf(type))

        response.verifyDeviceResponse(allowDelegation = true)
        val otherDocument = response.deviceResponse.otherDocuments.single()
        assertEquals("dc+sd-jwt", otherDocument.docFormat)
        assertEquals(listOf(0), otherDocument.docRequestIds)
        assertEquals(type, otherDocument.transactionData.single().type)
        // A Delegated SD-JWT, with the transaction's response, naming its DocRequest, in the signed hop.
        val delegated = response.delegatedSdJwt()
        assertEquals(1, delegated.delegations.size)
        assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT, delegated.delegations[0].jwtHeader["typ"]?.jsonPrimitive?.content)
        val transactionResponse = delegated.delegations[0].jwtBody[type.kbJwtResponseClaimName]?.jsonObject
        assertEquals(JsonPrimitive(0), transactionResponse?.get("doc_request_id"))
        // ISO/IEC 18013-5 carries no transaction_data_hashes.
        assertNull(delegated.delegations[0].jwtBody["transaction_data_hashes"])
    }

    @Test
    fun Iso18013_SdJwtVc_delegation_encryptedDocuments() = runTestWithSetup {
        val mandate = closedMandate()
        val type = DelegatingTransactionType("delegate_iso_enc", mandate)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)

        val response = presentOverIso(listOf(type), encrypted = true)

        // The Delegated SD-JWT is in the encrypted documents, not in the clear ones.
        assertEquals(0, response.deviceResponse.otherDocuments.size)
        val reasons = generateSequence<Throwable>(
            assertFailsWith<IllegalStateException> { response.decryptDocuments() }
        ) { it.cause }.mapNotNull { it.message }.toList()
        assertTrue(reasons.any { it.contains("Delegated SD-JWT presentation was not expected") }, reasons.toString())

        val plaintext = response.decryptDocuments(allowDelegation = true)
        val otherDocument = plaintext.otherDocuments.single()
        assertEquals(type, otherDocument.transactionData.single().type)
        val delegated = otherDocument.delegatedSdJwt()
        assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT, delegated.delegations.single().jwtHeader["typ"]?.jsonPrimitive?.content)
        assertEquals(
            JsonPrimitive(0),
            delegated.delegations.single().jwtBody[type.kbJwtResponseClaimName]?.jsonObject?.get("doc_request_id")
        )
    }

    @Test
    fun Iso18013_SdJwtVc_delegation_refusedUnlessExpected() = runTestWithSetup {
        val type = DelegatingTransactionType("delegate_iso", closedMandate())
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        val response = presentOverIso(listOf(type))

        val error = assertFailsWith<IllegalStateException> { response.verifyDeviceResponse() }
        // Wrapped by the verification of the document, so the cause carries the reason.
        val reasons = generateSequence<Throwable>(error) { it.cause }.mapNotNull { it.message }.toList()
        assertTrue(reasons.any { it.contains("Delegated SD-JWT presentation was not expected") }, reasons.toString())
    }

    @Test
    fun Iso18013_SdJwtVc_delegation_openMandateNeedsItsOwnFlag() = runTestWithSetup {
        val agentKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val mandate = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            put("cnf", buildJsonObject {
                put("jwk", agentKey.publicKey.toJwk(additionalClaims = null))
            })
        }
        val type = DelegatingTransactionType("delegate_iso_open", mandate)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        val response = presentOverIso(listOf(type))

        assertFailsWith<IllegalStateException> { response.verifyDeviceResponse(allowDelegation = true) }
        response.verifyDeviceResponse(allowDelegation = true, allowOpenDelegation = true)
        assertEquals(
            DelegatedSdJwt.TYPE_KB_SD_JWT_KB,
            response.delegatedSdJwt().delegations.single().jwtHeader["typ"]?.jsonPrimitive?.content
        )
    }

    @Test
    fun Iso18013_SdJwtVc_delegation_verifiedPresentation() = runTestWithSetup {
        val mandate = closedMandate()
        val type = DelegatingTransactionType("delegate_iso", mandate)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(type)
        val response = presentOverIso(listOf(type))

        val presentations = VerificationUtil.verifyMdocDeviceResponse(
            now = response.creationTime,
            deviceResponse = response.deviceResponse.toDataItem(),
            sessionTranscript = response.sessionTranscript,
            eReaderKey = null,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
            zkSystemRepository = null,
            request = response.deviceRequest,
            allowDelegation = true,
        )

        val presentation = assertIs<JsonVerifiedPresentation>(presentations.single())
        assertEquals(listOf(mandate), assertNotNull(presentation.delegation).finalDelegatePayloads)
        assertEquals("org.multipaz.payment.sca.1", presentation.vct)
        assertTrue(presentation.keyBound)
        assertEquals(listOf(0), presentation.docRequestIds)
    }

    @Test
    fun Iso18013_SdJwtVc_delegation_twoDelegatingTypesAreRefusedBeforeConsent() = runTestWithSetup {
        val first = DelegatingTransactionType("delegate_iso_first", closedMandate())
        val second = DelegatingTransactionType("delegate_iso_second", closedMandate())
        documentStoreTestHarness.documentTypeRepository.addTransactionType(first)
        documentStoreTestHarness.documentTypeRepository.addTransactionType(second)

        // Refused while the request is matched, before the consent prompt, not when answering it.
        val error = assertFailsWith<IllegalStateException> { presentOverIso(listOf(first, second)) }
        assertEquals("Error satisfying request", error.message)
        assertEquals(
            "At most one transaction type may request a delegation",
            assertIs<IllegalArgumentException>(error.cause).message
        )
        assertEquals(0, paymentCardSdJwtUsageCount())
    }

    @Test fun OID4VP_24_NoSignedRequest_NoEncryptedResponse_mDL() = runTestWithSetup { test_OID4VP_mDL(24, false, false) }
    @Test fun OID4VP_24_NoSignedRequest_EncryptedResponse_mDL() = runTestWithSetup { test_OID4VP_mDL(24, false, true) }
    @Test fun OID4VP_24_SignedRequest_NoEncryptedResponse_mDL() = runTestWithSetup { test_OID4VP_mDL(24, true, false) }
    @Test fun OID4VP_24_SignedRequest_EncryptedResponse_mDL() = runTestWithSetup { test_OID4VP_mDL(24, true, true) }

    @Test fun OID4VP_24_NoSignedRequest_NoEncryptedResponse_SDJWT() = runTestWithSetup { test_OID4VP_SDJWT(24, false, false) }
    @Test fun OID4VP_24_NoSignedRequest_EncryptedResponse_SDJWT() = runTestWithSetup { test_OID4VP_SDJWT(24, false, true) }
    @Test fun OID4VP_24_SignedRequest_NoEncryptedResponse_SDJWT() = runTestWithSetup { test_OID4VP_SDJWT(24, true, false) }
    @Test fun OID4VP_24_SignedRequest_EncryptedResponse_SDJWT() = runTestWithSetup { test_OID4VP_SDJWT(24, true, true) }

    @Test fun OID4VP_29_NoSignedRequest_NoEncryptedResponse_mDL() = runTestWithSetup { test_OID4VP_mDL(29, false, false) }
    @Test fun OID4VP_29_NoSignedRequest_EncryptedResponse_mDL() = runTestWithSetup { test_OID4VP_mDL(29, false, true) }
    @Test fun OID4VP_29_SignedRequest_NoEncryptedResponse_mDL() = runTestWithSetup { test_OID4VP_mDL(29, true, false) }
    @Test fun OID4VP_29_SignedRequest_EncryptedResponse_mDL() = runTestWithSetup { test_OID4VP_mDL(29, true, true) }
    @Test fun OID4VP_29_NoSignedRequest_NoEncryptedResponse_mDL_noClaims() = runTestWithSetup { test_OID4VP_mDL_noClaims(29, false, false) }

    @Test fun OID4VP_29_NoSignedRequest_NoEncryptedResponse_mDL_withTransaction() = runTestWithSetup { test_OID4VP_mDL_withTransaction(29, false, false) }
    @Test fun OID4VP_29_NoSignedRequest_EncryptedResponse_mDL_withTransaction() = runTestWithSetup { test_OID4VP_mDL_withTransaction(29, false, true ) }
    @Test fun OID4VP_29_SignedRequest_NoEncryptedResponse_mDL_withTransaction() = runTestWithSetup { test_OID4VP_mDL_withTransaction(29, true, false) }
    @Test fun OID4VP_29_SignedRequest_EncryptedResponse_mDL_withTransaction() = runTestWithSetup { test_OID4VP_mDL_withTransaction(29, true, true) }

    @Test fun OID4VP_29_NoSignedRequest_NoEncryptedResponse_SDJWT() = runTestWithSetup { test_OID4VP_SDJWT(29, false, false) }
    @Test fun OID4VP_29_NoSignedRequest_EncryptedResponse_SDJWT() = runTestWithSetup { test_OID4VP_SDJWT(29, false, true) }
    @Test fun OID4VP_29_SignedRequest_NoEncryptedResponse_SDJWT() = runTestWithSetup { test_OID4VP_SDJWT(29, true, false) }
    @Test fun OID4VP_29_SignedRequest_EncryptedResponse_SDJWT() = runTestWithSetup { test_OID4VP_SDJWT(29, true, true) }
    @Test fun OID4VP_29_SignedRequest_NoEncryptedResponse_SDJWT_RSA() = runTestWithSetup { test_OID4VP_SDJWT_RSA(29) }

    @Test fun OID4VP_29_NoSignedRequest_NoEncryptedResponse_SDJWT_withTransaction() = runTestWithSetup { test_OID4VP_SDJWT_withTransaction(29, false, false) }
    @Test fun OID4VP_29_NoSignedRequest_EncryptedResponse_SDJWT_withTransaction() = runTestWithSetup { test_OID4VP_SDJWT_withTransaction(29, false, true) }
    @Test fun OID4VP_29_SignedRequest_NoEncryptedResponse_SDJWT_withTransaction() = runTestWithSetup { test_OID4VP_SDJWT_withTransaction(29, true, false) }
    @Test fun OID4VP_29_SignedRequest_EncryptedResponse_SDJWT_withTransaction() = runTestWithSetup { test_OID4VP_SDJWT_withTransaction(29, true, true) }

    @Test fun OID4VP_29_SignedRequest_EncryptedResponse_SDJWT_unknownTransaction() = runTestWithSetup { test_OID4VP_SDJWT_unknownTransaction(29, true, true) }

    @Test fun OID4VP_29_SignedRequest_EncryptedResponse_SDJWT_failingTransaction() = runTestWithSetup { test_OID4VP_SDJWT_failingTransaction(29, true, true) }

    // -----------------------------------------------------------------------------------------
    // PaymentTransaction End-to-End Tests: (ISO 18013-5 vs OpenID4VP) x (ISO mdoc vs SD-JWT VC)
    // -----------------------------------------------------------------------------------------

    @Test
    fun payment_Iso18013_IsoMdoc() = runTestWithSetup {
        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }
        val source = TipPresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        )
        source.insertTip(20.0)

        // 1. Verifier prepares entire DeviceRequest in ISO 18013-5
        val payload = PaymentTransaction.sampleData.payload
        val requestDataItem = PaymentTransaction.serializeIso18013Request(payload)
        val singleDocRequestInfo = DeviceRequestInfo.fromValues(
            useCases = listOf(
                UseCase(
                    mandatory = true,
                    documentSets = listOf(DocumentSet(listOf(0))),
                    purposeHints = emptyMap()
                )
            )
        )
        val deviceRequest = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = singleDocRequestInfo,
        ) {
            addDocRequest(
                docType = "org.multipaz.payment.sca.1",
                nameSpaces = mapOf(
                    "org.multipaz.payment.sca.1" to mapOf("account_id" to false),
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf(PaymentTransaction.identifier to true)
                ),
                docRequestInfo = DocRequestInfo(
                    transactionData = TransactionsInfo(
                        data = mapOf(PaymentTransaction.identifier to requestDataItem)
                    )
                )
            )
        }

        // Pretty-printed entire DeviceRequest (Concise Diagnostic Notation)
        val requestCdn = Cdn.encode(
            item = deviceRequest.toDataItem(),
            options = CdnGeneratorOptions.Pretty
        )
        val expectedRequestCdn = """
            {
              "version": "1.1",
              "docRequests": [
                {
                  "itemsRequest": 24(<< {
                    "docType": "org.multipaz.payment.sca.1",
                    "nameSpaces": {
                      "org.multipaz.payment.sca.1": {
                        "account_id": false
                      },
                      "org.iso.transactiondata": {
                        "urn:eudi:sca:payment:1": true
                      }
                    },
                    "requestInfo": {
                      "transactionData": {
                        "urn:eudi:sca:payment:1": {
                          "transactionId": "3AD99006-6E0D-4D07-AE75-5DAEF0FE21D9",
                          "currency": "USD",
                          "amount": 123.25,
                          "payee": {
                            "name": "Linux Foundation",
                            "id": "01234"
                          },
                          "tipRequested": true
                        }
                      }
                    }
                  } >>)
                }
              ],
              "deviceRequestInfo": 24(<< {
                "useCases": [
                  {
                    "mandatory": true,
                    "documentSets": [
                      [
                        0
                      ]
                    ]
                  }
                ]
              } >>)
            }
        """.trimIndent()
        assertEquals(expectedRequestCdn, requestCdn.trim())

        // 2. Wallet presentment
        val creationTime = Clock.System.now()
        val isoResponse = mdocPresentment(
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = source,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = ORIGIN,
            creationTime = creationTime,
            preselectedDocuments = emptyList(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {}
        )
        val deviceResponse = isoResponse.deviceResponse

        // 3. Verifier verifies response
        deviceResponse.verify(
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            deviceRequest = deviceRequest,
            documentTypeRepository = source.documentTypeRepository,
            atTime = creationTime
        )
        assertEquals(DeviceResponse.STATUS_OK, deviceResponse.status)
        assertEquals(1, deviceResponse.documents.size)
        val mdocDoc = deviceResponse.documents[0]
        assertEquals(1, mdocDoc.transactionData.size)
        val tx = mdocDoc.transactionData[0]
        assertEquals(PaymentTransaction, tx.type)
        assertEquals(payload, tx.payload)
        val txElements = mdocDoc.deviceNamespaces.data[ISO_18013_TRANSACTION_DATA_NAMESPACE]!![PaymentTransaction.identifier]!!
        assertEquals(0L, txElements["docRequestId"].asNumber)
        assertEquals(123.25, txElements["amount"].asDouble)
        assertEquals("USD", txElements["currency"].asTstr)
        assertEquals(24.65, txElements["tipAmount"].asDouble)

        // 4. Pretty-printed entire DeviceResponse (Concise Diagnostic Notation)
        val responseCdn = Cdn.encode(
            item = deviceResponse.toDataItem(),
            options = CdnGeneratorOptions.Pretty
        )
        val expectedResponseCdn = """
            {
              "version": "1.0",
              "status": 0,
              "documents": [
                {
                  "docType": "org.multipaz.payment.sca.1",
                  "issuerSigned": {
                    "issuerAuth": [ # COSE_Sign1
                      /protected/ << {
                        /alg/ 1: -7, # ES256: ECDSA with SHA-256
                        /x5t/ 34: [
                          -16,
                          h'...'
                        ]
                      } >>,
                      /unprotected/ {
                        /x5chain/ 33:
                        # Subject DN: C=US,CN=OWF Multipaz TEST DS
                        # Issuer DN: C=US,CN=OWF Multipaz TEST IACA
                        cert'''...'''
                      },
                      /payload/ << 24(<< {
                        "version": "1.0",
                        "digestAlgorithm": "SHA-256",
                        "docType": "org.multipaz.payment.sca.1",
                        "valueDigests": {
                          "org.multipaz.payment.sca.1": {
                            0: h'...'
                          }
                        },
                        "deviceKeyInfo": {
                          "deviceKey": { # COSE_Key
                            /kty/ 1: 2, # EC2
                            /crv/ -1: 1, # P-256
                            /x/ -2: h'...',
                            /y/ -3: h'...'
                          },
                          "keyAuthorizations": {
                            "nameSpaces": [
                              "org.iso.transactiondata",
                              "urn:eudi:sca:payment:1"
                            ]
                          }
                        },
                        "validityInfo": {
                          "signed": dt'...',
                          "validFrom": dt'...',
                          "validUntil": dt'...'
                        }
                      } >>) >>,
                      /signature/ h'...'
                    ],
                    "nameSpaces": {
                      "org.multipaz.payment.sca.1": [
                        24(<< {
                          "digestID": 0,
                          "random": h'...',
                          "elementIdentifier": "account_id",
                          "elementValue": "acc-12345"
                        } >>)
                      ]
                    }
                  },
                  "deviceSigned": {
                    "deviceAuth": {
                      "deviceSignature": [ # COSE_Sign1
                        /protected/ << {
                          /alg/ 1: -7 # ES256: ECDSA with SHA-256
                        } >>,
                        /unprotected/ {},
                        /payload/ null,
                        /signature/ h'...'
                      ]
                    },
                    "nameSpaces": 24(<< {
                      "org.iso.transactiondata": {
                        "urn:eudi:sca:payment:1": {
                          "tipAmount": 24.65,
                          "docRequestId": 0,
                          "amount": 123.25,
                          "currency": "USD"
                        }
                      }
                    } >>)
                  },
                  "docRequestIds": [
                    0
                  ]
                }
              ]
            }
        """.trimIndent()
        assertEquals(expectedResponseCdn, normalizeMdocResponseCdn(responseCdn.trim()))
    }

    @Test
    fun payment_Iso18013_SdJwtVc() = runTestWithSetup {
        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }
        val source = TipPresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        )
        source.insertTip(20.0)

        // 1. Verifier prepares entire DeviceRequest in ISO 18013-5 requesting SD-JWT VC
        val payload = PaymentTransaction.sampleData.payload
        val requestDataItem = PaymentTransaction.serializeIso18013Request(payload)
        val deviceRequest = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(listOf(0))),
                        purposeHints = emptyMap()
                    )
                )
            )
        ) {
            addDocRequest(
                docType = "org.multipaz.payment.sca.1",
                nameSpaces = mapOf(
                    "_" to mapOf("sdjwtvc_account_id" to false),
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf(PaymentTransaction.identifier to true)
                ),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = mapOf(
                        "sdjwtvc_account_id" to buildJsonArray { add("account_id") }
                    ),
                    transactionData = TransactionsInfo(
                        data = mapOf(PaymentTransaction.identifier to requestDataItem)
                    )
                )
            )
        }

        // Pretty-printed entire DeviceRequest (Concise Diagnostic Notation)
        val requestCdn = Cdn.encode(
            item = deviceRequest.toDataItem(),
            options = CdnGeneratorOptions.Pretty
        )
        val expectedRequestCdn = """
            {
              "version": "1.1",
              "docRequests": [
                {
                  "itemsRequest": 24(<< {
                    "docType": "org.multipaz.payment.sca.1",
                    "nameSpaces": {
                      "_": {
                        "sdjwtvc_account_id": false
                      },
                      "org.iso.transactiondata": {
                        "urn:eudi:sca:payment:1": true
                      }
                    },
                    "requestInfo": {
                      "docFormat": "dc+sd-jwt",
                      "dataElementIdentifierMapping": {
                        "sdjwtvc_account_id": [
                          "account_id"
                        ]
                      },
                      "transactionData": {
                        "urn:eudi:sca:payment:1": {
                          "transactionId": "3AD99006-6E0D-4D07-AE75-5DAEF0FE21D9",
                          "currency": "USD",
                          "amount": 123.25,
                          "payee": {
                            "name": "Linux Foundation",
                            "id": "01234"
                          },
                          "tipRequested": true
                        }
                      }
                    }
                  } >>)
                }
              ],
              "deviceRequestInfo": 24(<< {
                "useCases": [
                  {
                    "mandatory": true,
                    "documentSets": [
                      [
                        0
                      ]
                    ]
                  }
                ]
              } >>)
            }
        """.trimIndent()
        assertEquals(expectedRequestCdn, requestCdn.trim())

        // 2. Wallet presentment
        val creationTime = Clock.System.now()
        val isoResponse = mdocPresentment(
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = source,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = ORIGIN,
            creationTime = creationTime,
            preselectedDocuments = emptyList(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {}
        )
        val deviceResponse = isoResponse.deviceResponse

        // 3. Verifier verifies response
        deviceResponse.verify(
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            deviceRequest = deviceRequest,
            documentTypeRepository = source.documentTypeRepository,
            atTime = creationTime
        )

        assertEquals(0, deviceResponse.documents.size)
        assertEquals(1, deviceResponse.otherDocuments.size)
        val otherDoc = deviceResponse.otherDocuments[0]
        assertEquals("dc+sd-jwt", otherDoc.docFormat)
        assertEquals(1, otherDoc.transactionData.size)
        val tx = otherDoc.transactionData[0]
        assertEquals(PaymentTransaction, tx.type)
        assertEquals(payload, tx.payload)

        // Pretty-printed entire DeviceResponse (Concise Diagnostic Notation) using LENGTH_ONLY
        val responseCdn = Cdn.encode(
            item = deviceResponse.toDataItem(),
            options = CdnGeneratorOptions(prettyPrint = true, byteStringFormat = ByteStringFormat.LENGTH_ONLY)
        )
        val expectedResponseCdn = """
            {
              "version": "1.0",
              "status": 0,
              "otherDocuments": [
                {
                  "docFormat": "dc+sd-jwt",
                  "data": ${otherDoc.data.size} bytes,
                  "docRequestIds": [
                    0
                  ]
                }
              ]
            }
        """.trimIndent()
        assertEquals(expectedResponseCdn, responseCdn.trim())

        val decompressedData = otherDoc.data.toByteArray().zlibInflate()
        val sdJwtKb = SdJwtKb.fromCompactSerialization(decompressedData.decodeToString())
        val prettyJson = Json { prettyPrint = true }

        // Pretty-printed SD-JWT payload (JSON)
        val jwtJson = prettyJson.encodeToString(sdJwtKb.sdJwt.jwtBody)
        val jwtIat = sdJwtKb.sdJwt.jwtBody["iat"]!!.jsonPrimitive.content
        val jwtNbf = sdJwtKb.sdJwt.jwtBody["nbf"]!!.jsonPrimitive.content
        val jwtExp = sdJwtKb.sdJwt.jwtBody["exp"]!!.jsonPrimitive.content
        val jwtSd = sdJwtKb.sdJwt.jwtBody["_sd"]!!.jsonArray[0].jsonPrimitive.content
        val jwtCnfX = sdJwtKb.sdJwt.jwtBody["cnf"]!!.jsonObject["jwk"]!!.jsonObject["x"]!!.jsonPrimitive.content
        val jwtCnfY = sdJwtKb.sdJwt.jwtBody["cnf"]!!.jsonObject["jwk"]!!.jsonObject["y"]!!.jsonPrimitive.content
        val expectedJwtJson = """
            {
                "iss": "https://example-issuer.com",
                "vct": "org.multipaz.payment.sca.1",
                "iat": $jwtIat,
                "nbf": $jwtNbf,
                "exp": $jwtExp,
                "_sd": [
                    "$jwtSd"
                ],
                "_sd_alg": "sha-256",
                "cnf": {
                    "jwk": {
                        "crv": "P-256",
                        "kty": "EC",
                        "x": "$jwtCnfX",
                        "y": "$jwtCnfY"
                    }
                }
            }
        """.trimIndent()
        assertEquals(expectedJwtJson, jwtJson.trim())

        // Pretty-printed SD-JWT KB-JWT payload (JSON)
        val kbJwtJson = prettyJson.encodeToString(sdJwtKb.jwtBody)
        val sdHash = sdJwtKb.jwtBody["sd_hash"]!!.jsonPrimitive.content
        val iat = sdJwtKb.jwtBody["iat"]!!.jsonPrimitive.content
        val nonce = sdJwtKb.jwtBody["nonce"]!!.jsonPrimitive.content
        val expectedKbJwtJson = """
            {
                "iat": $iat,
                "nonce": "$nonce",
                "aud": "$nonce",
                "sd_hash": "$sdHash",
                "urn:eudi:sca:payment:1": {
                    "tip_amount": 24.65,
                    "doc_request_id": 0,
                    "amount": 123.25,
                    "currency": "USD"
                }
            }
        """.trimIndent()
        assertEquals(expectedKbJwtJson, kbJwtJson.trim())

        val sessionTranscriptBytes = Tagged(
            tagNumber = Tagged.ENCODED_CBOR,
            taggedItem = Bstr(Cbor.encode(sessionTranscript))
        )
        val expectedNonce = Crypto.digest(Algorithm.SHA256, Cbor.encode(sessionTranscriptBytes)).toBase64Url()

        // Pretty-printed processed SD-JWT payload (JSON)
        val processedJwt = sdJwtKb.verify(
            issuerKey = documentStoreTestHarness.dsKey.publicKey,
            checkNonce = { it == expectedNonce },
            checkAudience = { it == expectedNonce },
            checkCreationTime = { (it - creationTime).absoluteValue < 5.minutes },
            transactionData = otherDoc.transactionData
        )
        val processedJwtJson = prettyJson.encodeToString(processedJwt)
        val expectedProcessedJwtJson = """
            {
                "iss": "https://example-issuer.com",
                "vct": "org.multipaz.payment.sca.1",
                "iat": $jwtIat,
                "nbf": $jwtNbf,
                "exp": $jwtExp,
                "cnf": {
                    "jwk": {
                        "crv": "P-256",
                        "kty": "EC",
                        "x": "$jwtCnfX",
                        "y": "$jwtCnfY"
                    }
                },
                "account_id": "acc-12345"
            }
        """.trimIndent()
        assertEquals(expectedProcessedJwtJson, processedJwtJson.trim())
    }

    @Test
    fun payment_OpenID4VP_SdJwtVc() = runTestWithSetup {
        val source = TipPresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        )
        source.insertTip(20.0)

        // 1. Verifier prepares DCQL query and transaction_data for OpenID4VP request
        val dcql = buildJsonObject {
            put("credentials", buildJsonArray {
                add(buildJsonObject {
                    put("id", "payment_credential")
                    put("format", "dc+sd-jwt")
                    put("meta", buildJsonObject {
                        put("vct_values", buildJsonArray { add("org.multipaz.payment.sca.1") })
                    })
                    put("claims", buildJsonArray {
                        add(buildJsonObject { put("path", buildJsonArray { add("account_id") }) })
                    })
                })
            })
        }

        val payload = PaymentTransaction.sampleData.payload
        val requestJsonString = PaymentTransaction.serializeOpenId4VpRequest(
            payload = payload,
            credentialIds = listOf("payment_credential"),
            hashAlgorithms = listOf(Algorithm.SHA256)
        )

        val prettyJson = Json { prettyPrint = true }
        val dcqlJsonString = prettyJson.encodeToString(dcql)
        val expectedDcqlJson = """
            {
                "credentials": [
                    {
                        "id": "payment_credential",
                        "format": "dc+sd-jwt",
                        "meta": {
                            "vct_values": [
                                "org.multipaz.payment.sca.1"
                            ]
                        },
                        "claims": [
                            {
                                "path": [
                                    "account_id"
                                ]
                            }
                        ]
                    }
                ]
            }
        """.trimIndent()
        assertEquals(expectedDcqlJson, dcqlJsonString.trim())

        val transactionDataJson = prettyJson.encodeToString(Json.parseToJsonElement(requestJsonString))
        val expectedTransactionDataJson = """
            {
                "type": "urn:eudi:sca:payment:1",
                "credential_ids": [
                    "payment_credential"
                ],
                "transaction_data_hashes_alg": [
                    "sha-256"
                ],
                "payload": {
                    "transaction_id": "3AD99006-6E0D-4D07-AE75-5DAEF0FE21D9",
                    "currency": "USD",
                    "amount": 123.25,
                    "payee": {
                        "name": "Linux Foundation",
                        "id": "01234"
                    },
                    "tip_requested": true
                }
            }
        """.trimIndent()
        assertEquals(expectedTransactionDataJson, transactionDataJson.trim())

        val nonce = "openid4vp-nonce-67890"
        val request = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = ORIGIN,
            nonce = nonce,
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcql,
            jsonTransactionData = listOf(requestJsonString)
        )

        // 2. Wallet presentment
        val response = OpenID4VP.generateResponse(
            version = OpenID4VP.Version.DRAFT_29,
            preselectedDocuments = emptyList(),
            source = source,
            appId = null,
            origin = ORIGIN,
            request = request,
            requesterIdentities = emptyList(),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )

        // 3. Verifier processes response
        val vpTokens = response.response["vp_token"]!!.jsonObject
        val compactSerialization = vpTokens["payment_credential"]!!.jsonArray[0].jsonPrimitive.content
        val sdJwtKb = SdJwtKb.fromCompactSerialization(compactSerialization)

        val transactionData = source.documentTypeRepository.parseJsonTransactions(
            base64UrlEncodedJson = request["transaction_data"]!!.jsonArray.map { it.jsonPrimitive.content }
        )["payment_credential"]!!

        sdJwtKb.verify(
            issuerKey = documentStoreTestHarness.dsKey.publicKey,
            checkNonce = { it == nonce },
            checkAudience = { it == "origin:$ORIGIN" },
            checkCreationTime = { true },
            transactionData = transactionData
        )

        // 4. Pretty-printed SD-JWT + SD-JWT KB
        val kbJwtJson = prettyJson.encodeToString(sdJwtKb.jwtBody)
        val sdHash = sdJwtKb.jwtBody["sd_hash"]!!.jsonPrimitive.content
        val iat = sdJwtKb.jwtBody["iat"]!!.jsonPrimitive.content
        val expectedHash = transactionData.first().computeHash(Algorithm.SHA256).toByteArray().toBase64Url()
        val expectedKbJwtJson = """
            {
                "iat": $iat,
                "nonce": "openid4vp-nonce-67890",
                "aud": "origin:https://verifier.multipaz.org",
                "sd_hash": "$sdHash",
                "urn:eudi:sca:payment:1": {
                    "tip_amount": 24.65
                },
                "transaction_data_hashes_alg": "sha-256",
                "transaction_data_hashes": [
                    "$expectedHash"
                ]
            }
        """.trimIndent()
        assertEquals(expectedKbJwtJson, kbJwtJson.trim())
    }

    @Test
    fun payment_OpenID4VP_IsoMdoc() = runTestWithSetup {
        val source = TipPresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        )
        source.insertTip(20.0)

        // 1. Verifier prepares DCQL query and transaction_data for OpenID4VP request
        val dcql = buildJsonObject {
            put("credentials", buildJsonArray {
                add(buildJsonObject {
                    put("id", "payment_credential")
                    put("format", "mso_mdoc")
                    put("meta", buildJsonObject {
                        put("doctype_value", "org.multipaz.payment.sca.1")
                    })
                    put("claims", buildJsonArray {
                        add(buildJsonObject {
                            put("path", buildJsonArray {
                                add("org.multipaz.payment.sca.1")
                                add("account_id")
                            })
                        })
                    })
                })
            })
        }

        val payload = PaymentTransaction.sampleData.payload
        val requestJsonString = PaymentTransaction.serializeOpenId4VpRequest(
            payload = payload,
            credentialIds = listOf("payment_credential"),
            hashAlgorithms = listOf(Algorithm.SHA256)
        )

        val prettyJson = Json { prettyPrint = true }
        val dcqlJsonString = prettyJson.encodeToString(dcql)
        val expectedDcqlJson = """
            {
                "credentials": [
                    {
                        "id": "payment_credential",
                        "format": "mso_mdoc",
                        "meta": {
                            "doctype_value": "org.multipaz.payment.sca.1"
                        },
                        "claims": [
                            {
                                "path": [
                                    "org.multipaz.payment.sca.1",
                                    "account_id"
                                ]
                            }
                        ]
                    }
                ]
            }
        """.trimIndent()
        assertEquals(expectedDcqlJson, dcqlJsonString.trim())

        val transactionDataJson = prettyJson.encodeToString(Json.parseToJsonElement(requestJsonString))
        val expectedTransactionDataJson = """
            {
                "type": "urn:eudi:sca:payment:1",
                "credential_ids": [
                    "payment_credential"
                ],
                "transaction_data_hashes_alg": [
                    "sha-256"
                ],
                "payload": {
                    "transaction_id": "3AD99006-6E0D-4D07-AE75-5DAEF0FE21D9",
                    "currency": "USD",
                    "amount": 123.25,
                    "payee": {
                        "name": "Linux Foundation",
                        "id": "01234"
                    },
                    "tip_requested": true
                }
            }
        """.trimIndent()
        assertEquals(expectedTransactionDataJson, transactionDataJson.trim())

        val nonce = "openid4vp-nonce-67890"
        val request = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = ORIGIN,
            nonce = nonce,
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcql,
            jsonTransactionData = listOf(requestJsonString)
        )

        // 2. Wallet presentment
        val response = OpenID4VP.generateResponse(
            version = OpenID4VP.Version.DRAFT_29,
            preselectedDocuments = emptyList(),
            source = source,
            appId = null,
            origin = ORIGIN,
            request = request,
            requesterIdentities = emptyList(),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )

        // 3. Verifier processes response
        val vpTokens = response.response["vp_token"]!!.jsonObject
        val encodedDeviceResponse = vpTokens["payment_credential"]!!.jsonArray[0].jsonPrimitive.content.fromBase64Url()
        val deviceResponse = DeviceResponse.fromDataItem(Cbor.decode(encodedDeviceResponse))

        val handoverInfo = Cbor.encode(
            buildCborArray {
                add(ORIGIN)
                add(nonce)
                add(Simple.NULL)
            }
        )
        val handoverInfoDigest = Crypto.digest(Algorithm.SHA256, handoverInfo)
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray {
                add("OpenID4VPDCAPIHandover")
                add(handoverInfoDigest)
            }
        }

        val transactionData = source.documentTypeRepository.parseJsonTransactions(
            base64UrlEncodedJson = request["transaction_data"]!!.jsonArray.map { it.jsonPrimitive.content }
        )["payment_credential"]!!

        deviceResponse.verifySingleDoc(
            sessionTranscript = sessionTranscript,
            transactionData = transactionData
        )
        assertEquals(DeviceResponse.STATUS_OK, deviceResponse.status)
        assertEquals(1, deviceResponse.documents.size)
        val mdocDoc = deviceResponse.documents[0]
        val txElements = mdocDoc.deviceNamespaces.data[PaymentTransaction.openId4VpMdocResponseNamespace]!!
        assertEquals(-16L, txElements["transactionDataHashAlg"]!!.asNumber)
        val expectedHash = transactionData.first().computeHash(Algorithm.SHA256)
        assertEquals(expectedHash, ByteString(txElements["transactionDataHash"]!!.asBstr))
        assertEquals(24.65, txElements["tipAmount"]!!.asDouble)

        // 4. Pretty-printed entire DeviceResponse (Concise Diagnostic Notation)
        val responseCdn = Cdn.encode(
            item = deviceResponse.toDataItem(),
            options = CdnGeneratorOptions.Pretty
        )
        val expectedResponseCdn = """
            {
              "version": "1.0",
              "status": 0,
              "documents": [
                {
                  "docType": "org.multipaz.payment.sca.1",
                  "issuerSigned": {
                    "issuerAuth": [ # COSE_Sign1
                      /protected/ << {
                        /alg/ 1: -7, # ES256: ECDSA with SHA-256
                        /x5t/ 34: [
                          -16,
                          h'...'
                        ]
                      } >>,
                      /unprotected/ {
                        /x5chain/ 33:
                        # Subject DN: C=US,CN=OWF Multipaz TEST DS
                        # Issuer DN: C=US,CN=OWF Multipaz TEST IACA
                        cert'''...'''
                      },
                      /payload/ << 24(<< {
                        "version": "1.0",
                        "digestAlgorithm": "SHA-256",
                        "docType": "org.multipaz.payment.sca.1",
                        "valueDigests": {
                          "org.multipaz.payment.sca.1": {
                            0: h'...'
                          }
                        },
                        "deviceKeyInfo": {
                          "deviceKey": { # COSE_Key
                            /kty/ 1: 2, # EC2
                            /crv/ -1: 1, # P-256
                            /x/ -2: h'...',
                            /y/ -3: h'...'
                          },
                          "keyAuthorizations": {
                            "nameSpaces": [
                              "org.iso.transactiondata",
                              "urn:eudi:sca:payment:1"
                            ]
                          }
                        },
                        "validityInfo": {
                          "signed": dt'...',
                          "validFrom": dt'...',
                          "validUntil": dt'...'
                        }
                      } >>) >>,
                      /signature/ h'...'
                    ],
                    "nameSpaces": {
                      "org.multipaz.payment.sca.1": [
                        24(<< {
                          "digestID": 0,
                          "random": h'...',
                          "elementIdentifier": "account_id",
                          "elementValue": "acc-12345"
                        } >>)
                      ]
                    }
                  },
                  "deviceSigned": {
                    "deviceAuth": {
                      "deviceSignature": [ # COSE_Sign1
                        /protected/ << {
                          /alg/ 1: -7 # ES256: ECDSA with SHA-256
                        } >>,
                        /unprotected/ {},
                        /payload/ null,
                        /signature/ h'...'
                      ]
                    },
                    "nameSpaces": 24(<< {
                      "urn:eudi:sca:payment:1": {
                        "tipAmount": 24.65,
                        "transactionDataHashAlg": -16,
                        "transactionDataHash": h'${expectedHash.toByteArray().toHex()}'
                      }
                    } >>)
                  }
                }
              ]
            }
        """.trimIndent()
        assertEquals(expectedResponseCdn, normalizeMdocResponseCdn(responseCdn.trim()))
    }

    @Test
    fun payment_Iso18013_TwoCards_DifferentTips() = runTestWithSetup {
        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }

        val secondCard = documentStoreTestHarness.provisionMdoc(
            displayName = "Second Payment Card Mdoc",
            docType = "org.multipaz.payment.sca.1",
            data = mapOf(
                "org.multipaz.payment.sca.1" to listOf(
                    Pair("account_id", Tstr("acc-67890"))
                )
            ),
            keyAuthorizedNamespaces = listOf(
                ISO_18013_TRANSACTION_DATA_NAMESPACE,
                PaymentTransaction.openId4VpMdocResponseNamespace
            )
        )
        val firstCard = documentStoreTestHarness.documentStore.listDocuments().first { it.displayName == "Payment Card Mdoc" }
        val firstCardCred = firstCard.getCredentials().first()
        val secondCardCred = secondCard.getCredentials().first()

        val source = TipPresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        )
        source.insertTipForCredential(firstCardCred, 15.0)
        source.insertTipForCredential(secondCardCred, 20.0)

        // 1. Verifier prepares entire DeviceRequest with two DocRequests in ISO 18013-5
        val payload1 = PaymentTransaction.Payload(
            transactionId = "3AD99006-6E0D-4D07-AE75-5DAEF0FE21D9",
            currency = "USD",
            amount = 100.0,
            payee = PaymentTransaction.Payee("Store 1", "001"),
            tipRequested = true
        )
        val payload2 = PaymentTransaction.Payload(
            transactionId = "4BE00117-7F1E-5E18-BF86-6EBF01AF32EA",
            currency = "USD",
            amount = 50.0,
            payee = PaymentTransaction.Payee("Store 2", "002"),
            tipRequested = true
        )
        val requestDataItem1 = PaymentTransaction.serializeIso18013Request(payload1)
        val requestDataItem2 = PaymentTransaction.serializeIso18013Request(payload2)

        val deviceRequest = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(listOf(0))),
                        purposeHints = emptyMap()
                    ),
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(listOf(1))),
                        purposeHints = emptyMap()
                    )
                )
            )
        ) {
            addDocRequest(
                docType = "org.multipaz.payment.sca.1",
                nameSpaces = mapOf(
                    "org.multipaz.payment.sca.1" to mapOf("account_id" to false),
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf(PaymentTransaction.identifier to true)
                ),
                docRequestInfo = DocRequestInfo(
                    transactionData = TransactionsInfo(
                        data = mapOf(PaymentTransaction.identifier to requestDataItem1)
                    )
                )
            )
            addDocRequest(
                docType = "org.multipaz.payment.sca.1",
                nameSpaces = mapOf(
                    "org.multipaz.payment.sca.1" to mapOf("account_id" to false),
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf(PaymentTransaction.identifier to true)
                ),
                docRequestInfo = DocRequestInfo(
                    transactionData = TransactionsInfo(
                        data = mapOf(PaymentTransaction.identifier to requestDataItem2)
                    )
                )
            )
        }

        // 2. Wallet presentment
        val creationTime = Clock.System.now()
        val isoResponse = mdocPresentment(
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = source,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = ORIGIN,
            creationTime = creationTime,
            preselectedDocuments = listOf(firstCard, secondCard),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {}
        )
        val deviceResponse = isoResponse.deviceResponse

        // 3. Verifier processes and verifies response
        deviceResponse.verify(
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            deviceRequest = deviceRequest,
            documentTypeRepository = source.documentTypeRepository,
            atTime = creationTime
        )
        assertEquals(DeviceResponse.STATUS_OK, deviceResponse.status)
        assertEquals(2, deviceResponse.documents.size)

        val doc1 = deviceResponse.documents.first {
            it.issuerNamespaces.data["org.multipaz.payment.sca.1"]?.get("account_id")?.dataElementValue?.asTstr == "acc-12345"
        }
        val tx1 = doc1.deviceNamespaces.data[ISO_18013_TRANSACTION_DATA_NAMESPACE]!![PaymentTransaction.identifier]!!
        assertEquals(0L, tx1["docRequestId"].asNumber)
        assertEquals(15.00, tx1["tipAmount"].asDouble)
        assertEquals(100.00, tx1["amount"].asDouble)

        val doc2 = deviceResponse.documents.first {
            it.issuerNamespaces.data["org.multipaz.payment.sca.1"]?.get("account_id")?.dataElementValue?.asTstr == "acc-67890"
        }
        val tx2 = doc2.deviceNamespaces.data[ISO_18013_TRANSACTION_DATA_NAMESPACE]!![PaymentTransaction.identifier]!!
        assertEquals(1L, tx2["docRequestId"].asNumber)
        assertEquals(10.00, tx2["tipAmount"].asDouble)
        assertEquals(50.00, tx2["amount"].asDouble)
    }

    @Test
    fun payment_OpenID4VP_TwoCards_DifferentTips() = runTestWithSetup {
        val secondCard = documentStoreTestHarness.provisionMdoc(
            displayName = "Second Payment Card Mdoc",
            docType = "org.multipaz.payment.sca.1",
            data = mapOf(
                "org.multipaz.payment.sca.1" to listOf(
                    Pair("account_id", Tstr("acc-67890"))
                )
            ),
            keyAuthorizedNamespaces = listOf(
                ISO_18013_TRANSACTION_DATA_NAMESPACE,
                PaymentTransaction.openId4VpMdocResponseNamespace
            )
        )
        val firstCard = documentStoreTestHarness.documentStore.listDocuments().first { it.displayName == "Payment Card Mdoc" }
        val firstCardCred = firstCard.getCredentials().first()
        val secondCardCred = secondCard.getCredentials().first()

        val source = TipPresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
        )
        source.insertTipForCredential(firstCardCred, 15.0)
        source.insertTipForCredential(secondCardCred, 20.0)

        // 1. Verifier prepares DCQL query and transaction_data for OpenID4VP request
        val dcql = buildJsonObject {
            put("credentials", buildJsonArray {
                add(buildJsonObject {
                    put("id", "payment_credential_1")
                    put("format", "mso_mdoc")
                    put("meta", buildJsonObject {
                        put("doctype_value", "org.multipaz.payment.sca.1")
                    })
                    put("claims", buildJsonArray {
                        add(buildJsonObject {
                            put("path", buildJsonArray {
                                add("org.multipaz.payment.sca.1")
                                add("account_id")
                            })
                        })
                    })
                })
                add(buildJsonObject {
                    put("id", "payment_credential_2")
                    put("format", "mso_mdoc")
                    put("meta", buildJsonObject {
                        put("doctype_value", "org.multipaz.payment.sca.1")
                    })
                    put("claims", buildJsonArray {
                        add(buildJsonObject {
                            put("path", buildJsonArray {
                                add("org.multipaz.payment.sca.1")
                                add("account_id")
                            })
                        })
                    })
                })
            })
        }

        val tx1JsonString = PaymentTransaction.serializeOpenId4VpRequest(
            payload = PaymentTransaction.Payload(
                transactionId = "TX-CARD-1",
                currency = "USD",
                amount = 100.0,
                payee = PaymentTransaction.Payee("Store 1", "001"),
                tipRequested = true
            ),
            credentialIds = listOf("payment_credential_1"),
            hashAlgorithms = listOf(Algorithm.SHA256)
        )
        val tx2JsonString = PaymentTransaction.serializeOpenId4VpRequest(
            payload = PaymentTransaction.Payload(
                transactionId = "TX-CARD-2",
                currency = "USD",
                amount = 50.0,
                payee = PaymentTransaction.Payee("Store 2", "002"),
                tipRequested = true
            ),
            credentialIds = listOf("payment_credential_2"),
            hashAlgorithms = listOf(Algorithm.SHA256)
        )

        val nonce = "openid4vp-nonce-twocards"
        val request = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = ORIGIN,
            nonce = nonce,
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcql,
            jsonTransactionData = listOf(tx1JsonString, tx2JsonString)
        )

        // 2. Wallet presentment
        val response = OpenID4VP.generateResponse(
            version = OpenID4VP.Version.DRAFT_29,
            preselectedDocuments = listOf(firstCard, secondCard),
            source = source,
            appId = null,
            origin = ORIGIN,
            request = request,
            requesterIdentities = emptyList(),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )

        // 3. Verifier processes and verifies responses
        val vpTokens = response.response["vp_token"]!!.jsonObject
        val encodedDeviceResponse1 = vpTokens["payment_credential_1"]!!.jsonArray[0].jsonPrimitive.content.fromBase64Url()
        val deviceResponse1 = DeviceResponse.fromDataItem(Cbor.decode(encodedDeviceResponse1))
        val encodedDeviceResponse2 = vpTokens["payment_credential_2"]!!.jsonArray[0].jsonPrimitive.content.fromBase64Url()
        val deviceResponse2 = DeviceResponse.fromDataItem(Cbor.decode(encodedDeviceResponse2))

        val handoverInfo = Cbor.encode(
            buildCborArray {
                add(ORIGIN)
                add(nonce)
                add(Simple.NULL)
            }
        )
        val handoverInfoDigest = Crypto.digest(Algorithm.SHA256, handoverInfo)
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray {
                add("OpenID4VPDCAPIHandover")
                add(handoverInfoDigest)
            }
        }

        val txMap = source.documentTypeRepository.parseJsonTransactions(
            base64UrlEncodedJson = request["transaction_data"]!!.jsonArray.map { it.jsonPrimitive.content }
        )
        val tx1Parsed = txMap["payment_credential_1"]!!
        val tx2Parsed = txMap["payment_credential_2"]!!

        deviceResponse1.verifySingleDoc(
            sessionTranscript = sessionTranscript,
            transactionData = tx1Parsed
        )
        assertEquals(DeviceResponse.STATUS_OK, deviceResponse1.status)
        val mdoc1 = deviceResponse1.documents[0]
        val txElements1 = mdoc1.deviceNamespaces.data[PaymentTransaction.openId4VpMdocResponseNamespace]!!
        assertEquals(15.0, txElements1["tipAmount"]!!.asDouble)

        deviceResponse2.verifySingleDoc(
            sessionTranscript = sessionTranscript,
            transactionData = tx2Parsed
        )
        assertEquals(DeviceResponse.STATUS_OK, deviceResponse2.status)
        val mdoc2 = deviceResponse2.documents[0]
        val txElements2 = mdoc2.deviceNamespaces.data[PaymentTransaction.openId4VpMdocResponseNamespace]!!
        assertEquals(10.0, txElements2["tipAmount"]!!.asDouble)
    }

    @Test
    fun test_normalizeMdocResponseCdn() {
        assertEquals(
            "\"random\": h'...',",
            normalizeMdocResponseCdn("\"random\": h'2ba86224fbb8692180862f0b7d75',")
        )
        assertEquals(
            "\"random\": h'...',",
            normalizeMdocResponseCdn("\"random\": << 10(h'2ba86224fbb8692180862f0b7d75') >>,")
        )
        assertEquals(
            "0: h'...'\n}",
            normalizeMdocResponseCdn("0: << [\n  42\n] >>\n}")
        )
    }

    // Signs an OpenID4VP 1.0 request with one signature per client ID, all with certificates for DNS_NAME, and
    // checks that it is rejected, as some client ID is not a dNSName subject alternative name of its certificate.
    private suspend fun testClientIdNotMatchingCertificateIsRejected(clientIds: List<String>) {
        val readerRootCerts = documentStoreTestHarness.readerRootKey.certChain.certificates
        val verifierIdentities = clientIds.map { clientId ->
            val key = Crypto.createEcPrivateKey(EcCurve.P256)
            val cert = MdocUtil.generateReaderCertificate(
                readerRootKey = documentStoreTestHarness.readerRootKey,
                readerKey = key.publicKey,
                subject = X500Name.fromName("CN=Multipaz Reader Cert Single-Use key"),
                dnsName = DNS_NAME,
                serial = ASN1Integer.fromRandom(128),
                validFrom = readerRootCerts.first().validityNotBefore,
                validUntil = readerRootCerts.first().validityNotAfter
            )
            VerifierIdentity(
                AsymmetricKey.X509CertifiedExplicit(
                    privateKey = key,
                    certChain = X509CertChain(listOf(cert) + readerRootCerts)
                ),
                clientId
            )
        }
        val request = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = ORIGIN,
            nonce = "test-nonce",
            responseEncryptionKey = null,
            verifierIdentities = verifierIdentities,
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = Json.decodeFromString(
                JsonObject.serializer(),
                """
                    {
                      "credentials": [{
                          "id": "mDL",
                          "format": "mso_mdoc",
                          "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                          "claims": [
                            { "path": ["org.iso.18013.5.1", "age_over_21"] }
                          ]
                      }]
                    }
                """.trimIndent()
            ),
            jsonTransactionData = emptyList()
        )
        val source = SimplePresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsMdocSignature = listOf("mdoc"),
        )
        assertFailsWith<IllegalArgumentException> {
            digitalCredentialsPresentment(
                protocol = if (clientIds.size == 1) "openid4vp-v1-signed" else "openid4vp-v1-multisigned",
                data = request,
                appId = APP_ID,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = source,
            )
        }
    }

    @Test
    fun test_OID4VP_signedClientIdNotMatchingCertificate() = runTestWithSetup {
        testClientIdNotMatchingCertificateIsRejected(listOf("x509_san_dns:impersonated.example"))
    }

    @Test
    fun test_OID4VP_multisignedClientIdNotMatchingCertificate() = runTestWithSetup {
        testClientIdNotMatchingCertificateIsRejected(listOf(CLIENT_ID, "x509_san_dns:impersonated.example"))
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun test_digitalCredentialsPresentmentOutcomes() = runTestWithSetup {
        val validDcql = Json.decodeFromString(
            JsonObject.serializer(),
            """
                {
                  "credentials": [{
                      "id": "mDL",
                      "format": "mso_mdoc",
                      "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                      "claims": [
                        { "path": ["org.iso.18013.5.1", "age_over_21"] }
                      ]
                  }]
                }
            """.trimIndent()
        )
        val validRequest = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = ORIGIN,
            nonce = "test-nonce",
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = validDcql,
            jsonTransactionData = emptyList()
        )

        fun createEventLogger(events: MutableList<Event>) = object : EventLogger {
            override suspend fun addEvent(event: Event): Event {
                events.add(event)
                return event
            }

            override fun addEventAsync(event: Event) {
                events.add(event)
            }
        }

        // 1. CANCELED_BY_USER when user declines consent
        val events1 = mutableListOf<Event>()
        var telemetry1: PresentmentTelemetry? = null
        assertFailsWith<PresentmentCanceledException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-unsigned",
                data = validRequest,
                appId = APP_ID,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = SimplePresentmentSource(
                    documentStore = documentStoreTestHarness.documentStore,
                    documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
                    showConsentPromptFn = { _, _, _, _, _ -> null },
                    preferSignatureToKeyAgreement = true,
                    domainsMdocSignature = listOf("mdoc"),
                    domainsKeyBoundSdJwt = listOf("sdjwt"),
                    eventLogger = createEventLogger(events1)
                ),
                onTelemetry = { telemetry1 = it }
            )
        }
        assertEquals(PresentmentOutcome.CANCELED_BY_USER, telemetry1?.outcome)
        val event1 = assertIs<EventPresentmentDigitalCredentialsOpenID4VP>(events1.single())
        assertEquals(PresentmentOutcome.CANCELED_BY_USER, event1.telemetry?.outcome)

        // 2. CANNOT_SATISFY_REQUEST when no document matches the DCQL query
        val unsatisfiableDcql = Json.decodeFromString(
            JsonObject.serializer(),
            """
                {
                  "credentials": [{
                      "id": "unknown",
                      "format": "mso_mdoc",
                      "meta": { "doctype_value": "org.example.nonexistent.1" },
                      "claims": [
                        { "path": ["org.example.nonexistent.1", "claim"] }
                      ]
                  }]
                }
            """.trimIndent()
        )
        val unsatisfiableRequest = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = ORIGIN,
            nonce = "test-nonce",
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = unsatisfiableDcql,
            jsonTransactionData = emptyList()
        )
        val events2 = mutableListOf<Event>()
        var telemetry2: PresentmentTelemetry? = null
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-unsigned",
                data = unsatisfiableRequest,
                appId = APP_ID,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = SimplePresentmentSource(
                    documentStore = documentStoreTestHarness.documentStore,
                    documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
                    showConsentPromptFn = ::promptModelSilentConsent,
                    preferSignatureToKeyAgreement = true,
                    domainsMdocSignature = listOf("mdoc"),
                    domainsKeyBoundSdJwt = listOf("sdjwt"),
                    eventLogger = createEventLogger(events2)
                ),
                onTelemetry = { telemetry2 = it }
            )
        }
        assertEquals(PresentmentOutcome.CANNOT_SATISFY_REQUEST, telemetry2?.outcome)
        val event2 = assertIs<EventPresentmentDigitalCredentialsOpenID4VP>(events2.single())
        assertEquals(PresentmentOutcome.CANNOT_SATISFY_REQUEST, event2.telemetry?.outcome)

        // 3. FACE_NOT_MATCHED when face matching fails
        val fakeFaceMatcher = object : FaceMatcher {
            override val name = "test"
            override fun createSession(referencePortrait: ByteString): FaceMatcherSession =
                object : FaceMatcherSession(referencePortrait) {
                    override suspend fun feedFrame(frame: CameraFrame) {}
                }
        }
        val promptModel = object : PromptModel(
            object : PromptModel.Builder(toHumanReadable = { _, _ -> throw IllegalStateException() }) {
                init { addCommonDialogs() }
                override fun build(): PromptModel = throw IllegalStateException()
            }
        ) {
            override val promptModelScope = CoroutineScope(Dispatchers.Default + SupervisorJob() + this)
        }
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            val dialogModel = promptModel.getDialogModel(FaceMatcherPromptDialogModel.DialogType)
            dialogModel.dialogState.collect { state ->
                if (state is PromptDialogModel.DialogShownState) {
                    state.resultChannel.send(false)
                }
            }
        }
        val events3 = mutableListOf<Event>()
        var telemetry3: PresentmentTelemetry? = null
        assertFailsWith<FaceNotMatchedException> {
            withContext(promptModel) {
                digitalCredentialsPresentment(
                    protocol = "openid4vp-v1-unsigned",
                    data = validRequest,
                    appId = APP_ID,
                    origin = ORIGIN,
                    preselectedDocuments = emptyList(),
                    source = SimplePresentmentSource(
                        documentStore = documentStoreTestHarness.documentStore,
                        documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
                        showConsentPromptFn = ::promptModelSilentConsent,
                        getFaceMatcherFn = { fakeFaceMatcher },
                        getFaceMatchingModeFn = { _, _ -> FaceMatchingMode.ALWAYS },
                        preferSignatureToKeyAgreement = true,
                        domainsMdocSignature = listOf("mdoc"),
                        domainsKeyBoundSdJwt = listOf("sdjwt"),
                        eventLogger = createEventLogger(events3)
                    ),
                    onTelemetry = { telemetry3 = it }
                )
            }
        }
        assertEquals(PresentmentOutcome.FACE_NOT_MATCHED, telemetry3?.outcome)
        val event3 = assertIs<EventPresentmentDigitalCredentialsOpenID4VP>(events3.single())
        assertEquals(PresentmentOutcome.FACE_NOT_MATCHED, event3.telemetry?.outcome)

        // 4. OTHER_ERROR when request payload is malformed
        val events4 = mutableListOf<Event>()
        var telemetry4: PresentmentTelemetry? = null
        assertFailsWith<Exception> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-unsigned",
                data = buildJsonObject { put("invalid", "payload") },
                appId = APP_ID,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = SimplePresentmentSource(
                    documentStore = documentStoreTestHarness.documentStore,
                    documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
                    showConsentPromptFn = ::promptModelSilentConsent,
                    preferSignatureToKeyAgreement = true,
                    domainsMdocSignature = listOf("mdoc"),
                    domainsKeyBoundSdJwt = listOf("sdjwt"),
                    eventLogger = createEventLogger(events4)
                ),
                onTelemetry = { telemetry4 = it }
            )
        }
        assertEquals(PresentmentOutcome.OTHER_ERROR, telemetry4?.outcome)
        val event4 = assertIs<EventPresentmentDigitalCredentialsOpenID4VP>(events4.single())
        assertEquals(PresentmentOutcome.OTHER_ERROR, event4.telemetry?.outcome)

        // 5. AUTHENTICATION_FAILED when key unlocking fails (OpenID4VP and Annex C org-iso-mdoc)
        val lockedHarness = DocumentStoreTestHarness()
        lockedHarness.initialize()
        lockedHarness.provisionMdoc(
            displayName = "mDL",
            docType = "org.iso.18013.5.1.mDL",
            data = mapOf(
                "org.iso.18013.5.1" to listOf(
                    "family_name" to Tstr("Mustermann"),
                    "age_over_21" to Simple.TRUE,
                    "portrait" to Bstr(byteArrayOf(1, 2, 3)),
                )
            ),
            createKeySettings = SoftwareCreateKeySettings.Builder()
                .setPassphraseRequired(true, "1234", PassphraseConstraints.PIN_FOUR_DIGITS)
                .build(),
        )
        val events5 = mutableListOf<Event>()
        var telemetry5: PresentmentTelemetry? = null
        val authError5 = assertFailsWith<AuthenticationFailedException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-unsigned",
                data = validRequest,
                appId = APP_ID,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = SimplePresentmentSource(
                    documentStore = lockedHarness.documentStore,
                    documentTypeRepository = lockedHarness.documentTypeRepository,
                    showConsentPromptFn = ::promptModelSilentConsent,
                    preferSignatureToKeyAgreement = true,
                    domainsMdocSignature = listOf("mdoc"),
                    domainsKeyBoundSdJwt = listOf("sdjwt"),
                    eventLogger = createEventLogger(events5)
                ),
                onTelemetry = { telemetry5 = it }
            )
        }
        assertTrue(generateSequence<Throwable>(authError5) { it.cause }.any { it is KeyLockedException })
        assertEquals(PresentmentOutcome.AUTHENTICATION_FAILED, telemetry5?.outcome)
        val event5 = assertIs<EventPresentmentDigitalCredentialsOpenID4VP>(events5.single())
        assertEquals(PresentmentOutcome.AUTHENTICATION_FAILED, event5.telemetry?.outcome)

        // Also verify deferred KeyLockedException during OpenID4VP.generateResponse() signing
        val preUnlockedThenFailProvider = object : KeyUnlockDataProvider {
            override suspend fun getKeyUnlockData(
                secureArea: SecureArea,
                alias: String,
                algorithm: Algorithm,
                unlockReason: Reason,
            ): KeyUnlockData {
                return SoftwareKeyUnlockData(
                    secureArea = secureArea as SoftwareSecureArea,
                    alias = alias,
                    passphrase = "wrong",
                )
            }
        }
        assertFailsWith<AuthenticationFailedException> {
            withContext(preUnlockedThenFailProvider) {
                OpenID4VP.generateResponse(
                    version = OpenID4VP.Version.DRAFT_29,
                    preselectedDocuments = emptyList(),
                    source = SimplePresentmentSource(
                        documentStore = lockedHarness.documentStore,
                        documentTypeRepository = lockedHarness.documentTypeRepository,
                        showConsentPromptFn = ::promptModelSilentConsent,
                        preferSignatureToKeyAgreement = true,
                        domainsMdocSignature = listOf("mdoc"),
                        domainsKeyBoundSdJwt = listOf("sdjwt"),
                    ),
                    appId = APP_ID,
                    origin = ORIGIN,
                    request = validRequest,
                    requesterIdentities = emptyList(),
                    expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
                )
            }
        }

        // Annex C (org-iso-mdoc) AUTHENTICATION_FAILED
        val encryptionKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encryptionInfo = Cbor.encode(
            buildCborArray {
                add("dcapi")
                add(
                    buildCborMap {
                        put("nonce", ByteArray(16))
                        put("recipientPublicKey", encryptionKey.publicKey.toCoseKey().toDataItem())
                    }
                )
            }
        ).toBase64Url()
        val dcapiInfoDigest = Crypto.digest(
            Algorithm.SHA256,
            Cbor.encode(buildCborArray { add(encryptionInfo); add(ORIGIN) })
        )
        val annexCSessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray { add("dcapi"); add(dcapiInfoDigest) }
        }
        val annexCDeviceRequest = Cbor.encode(
            buildDeviceRequest(sessionTranscript = annexCSessionTranscript) {
                addDocRequest(
                    docType = "org.iso.18013.5.1.mDL",
                    nameSpaces = mapOf(
                        "org.iso.18013.5.1" to mapOf("family_name" to false)
                    )
                )
            }.toDataItem()
        ).toBase64Url()
        val annexCRequestData = buildJsonObject {
            put("deviceRequest", annexCDeviceRequest)
            put("encryptionInfo", encryptionInfo)
        }
        val events6 = mutableListOf<Event>()
        var telemetry6: PresentmentTelemetry? = null
        val authError6 = assertFailsWith<AuthenticationFailedException> {
            digitalCredentialsPresentment(
                protocol = "org-iso-mdoc",
                data = annexCRequestData,
                appId = APP_ID,
                origin = ORIGIN,
                preselectedDocuments = emptyList(),
                source = SimplePresentmentSource(
                    documentStore = lockedHarness.documentStore,
                    documentTypeRepository = lockedHarness.documentTypeRepository,
                    showConsentPromptFn = ::promptModelSilentConsent,
                    preferSignatureToKeyAgreement = true,
                    domainsMdocSignature = listOf("mdoc"),
                    domainsKeyBoundSdJwt = listOf("sdjwt"),
                    eventLogger = createEventLogger(events6)
                ),
                onTelemetry = { telemetry6 = it }
            )
        }
        assertTrue(generateSequence<Throwable>(authError6) { it.cause }.any { it is KeyLockedException })
        assertEquals(PresentmentOutcome.AUTHENTICATION_FAILED, telemetry6?.outcome)
        val event6 = assertIs<EventPresentmentDigitalCredentialsMdocApi>(events6.single())
        assertEquals(PresentmentOutcome.AUTHENTICATION_FAILED, event6.telemetry?.outcome)
    }

    @Test
    fun mdocPresentment_omitsDocRequestIdsFor10AndIncludesFor11WithVersion10Response() = runTestWithSetup {
        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }
        val source = SimplePresentmentSource(
            documentStore = documentStoreTestHarness.documentStore,
            documentTypeRepository = documentStoreTestHarness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        val creationTime = Clock.System.now()

        // 1. Version 1.0 DeviceRequest -> omits docRequestIds on MdocDocument, DeviceResponse.version == "1.0"
        val request10 = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            version = "1.0"
        ) {
            addDocRequest(
                docType = "org.iso.18013.5.1.mDL",
                nameSpaces = mapOf("org.iso.18013.5.1" to mapOf("given_name" to false))
            )
        }
        val response10 = mdocPresentment(
            deviceRequest = request10,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = source,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = ORIGIN,
            creationTime = creationTime,
            preselectedDocuments = emptyList(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {}
        ).deviceResponse
        response10.verify(sessionTranscript = sessionTranscript, deviceRequest = request10, atTime = creationTime)
        assertEquals("1.0", response10.version)
        assertEquals(null, response10.documents.single().docRequestIds)
        assertEquals(null, response10.toDataItem()["documents"].asArray.single().getOrNull("docRequestIds"))

        // 2. Version 1.1 DeviceRequest -> sets docRequestIds = [0] on MdocDocument, DeviceResponse.version == "1.0"
        val request11 = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            version = "1.1",
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(mandatory = true, documentSets = listOf(DocumentSet(listOf(0))), purposeHints = emptyMap())
                )
            )
        ) {
            addDocRequest(
                docType = "org.iso.18013.5.1.mDL",
                nameSpaces = mapOf("org.iso.18013.5.1" to mapOf("given_name" to false))
            )
        }
        val response11 = mdocPresentment(
            deviceRequest = request11,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = source,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = ORIGIN,
            creationTime = creationTime,
            preselectedDocuments = emptyList(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {}
        ).deviceResponse
        response11.verify(sessionTranscript = sessionTranscript, deviceRequest = request11, atTime = creationTime)
        assertEquals("1.0", response11.version)
        assertEquals(listOf(0), response11.documents.single().docRequestIds)
        assertEquals(
            listOf(0L),
            response11.toDataItem()["documents"].asArray.single()["docRequestIds"].asArray.map { it.asNumber }
        )
    }
}

private fun normalizeMdocResponseCdn(cdn: String): String {
    return cdn
        .replace(Regex("""cert'''[\s\S]*?'''"""), "cert'''...'''")
        .replace(Regex("""(-16,\s+)h'[0-9a-fA-F]+'"""), "$1h'...'")
        .replace(Regex("""0: (h'[0-9a-fA-F]+'|<<[\s\S]*?>>(?=\s*[,}]))"""), "0: h'...'")
        .replace(Regex("""/x/ -2: h'[0-9a-fA-F]+'"""), "/x/ -2: h'...'")
        .replace(Regex("""/y/ -3: h'[0-9a-fA-F]+'"""), "/y/ -3: h'...'")
        .replace(Regex("""dt'[0-9T:Z-]+'"""), "dt'...'")
        .replace(Regex("""/signature/ h'[0-9a-fA-F]+'"""), "/signature/ h'...'")
        .replace(Regex(""""random": (h'[0-9a-fA-F]+'|<<[\s\S]*?>>(?=\s*[,}]))"""), "\"random\": h'...'")
}

private fun DeviceResponse.prettyPrint(): String {
    val diagOptions = setOf(DiagnosticOption.BSTR_PRINT_LENGTH)
    val sb = StringBuilder()
    for (n in documents.indices) {
        val doc = documents[n]
        sb.appendLine("Document $n:")
        sb.appendLine("  DocType: ${doc.docType}")
        sb.appendLine("  IssuerSigned:")
        doc.issuerNamespaces.data.forEach { (namespaceName, issuerSignedItemsMap) ->
            sb.appendLine("    $namespaceName:")
            issuerSignedItemsMap.forEach { (dataElementName, issuerSignedItem) ->
                sb.appendLine("      $dataElementName: ${Cbor.toDiagnostics(issuerSignedItem.dataElementValue, diagOptions)}")
            }
        }
        if (doc.deviceNamespaces.data.isNotEmpty()) {
            sb.appendLine("  DeviceNamespaces:")
            doc.deviceNamespaces.data.forEach { (namespaceName, itemsMap) ->
                sb.appendLine("    $namespaceName:")
                itemsMap.forEach { (name, item) ->
                    sb.appendLine("      $name: ${Cbor.toDiagnostics(item, diagOptions)}")
                }
            }
        }
    }
    return sb.toString()
}
