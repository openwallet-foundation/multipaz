package org.multipaz.utopia.knowntypes

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.prompt.TransactionDataRenderer
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.document.Document
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.addKnownTypes
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.digitalCredentialsPresentment
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.io.File
import org.multipaz.sdjwt.DelegatedSdJwt
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes

/**
 * Runs AP2 delegation through a real OpenID4VP presentation, the way a wallet answers it, and
 * checks the response has the shape a Delegate SD-JWT verifier depends on (draft §5.1.1).
 *
 * Each response is also written to `build/ap2-interop/`, with the issuer key, nonce and audience
 * needed to verify it; `scripts/verify_ap2_interop.py` checks them against AP2's reference SDK
 * (see `scripts/README.md`).
 */
class DelegateAp2InteropTest {

    private val origin = "https://merchant.example.com"

    private fun disclosureOf(mandate: JsonObject): String =
        JsonArray(listOf(JsonPrimitive(ByteString(Random.nextBytes(16)).toBase64Url()), mandate))
            .toString().encodeToByteString().toBase64Url()

    private fun mandate(json: String): JsonObject = Json.parseToJsonElement(json).jsonObject

    /** Stands in for a prompt that renders the validated mandates and records acceptance. */
    private suspend fun consentThatShowsEverything(
        requester: Requester,
        trustedRequesterIdentity: TrustedRequesterIdentity?,
        presentmentData: PresentmentData,
        preselectedDocuments: List<Document>,
        onDocumentsInFocus: (documents: List<Document>) -> Unit,
        accepted: Boolean?,
        onMandatesShown: (List<JsonObject>) -> Unit,
    ): PresentmentSelection? {
        val selection = presentmentData.select(preselectedDocuments)
        onDocumentsInFocus(selection.matches.map { it.credential.document })
        // The test stands in for the person who has read the mandates on the details page and
        // accepted them: the type requires it, and the wallet refuses to sign without it.
        return PresentmentSelection(
            matches = selection.matches.map { match ->
                if (match.transactionData.any { it.type == DelegateTransaction }) {
                    val mandates = match.transactionData.filter { it.type == DelegateTransaction }.flatMap {
                        checkNotNull((it.payload as DelegateTransaction.Payload).resolvedMandates)
                    }
                    assertEquals(
                        mandates.map(DelegateMandateText::detailsOf),
                        DelegateMandateText.mandateDetails(match.transactionData),
                    )
                    onMandatesShown(mandates)
                    match.copy(
                        transactionUserInput = if (accepted == null) emptyMap() else mapOf(
                            DelegateTransaction.identifier to DelegateTransaction.UserInput(accepted = accepted)
                        )
                    )
                } else {
                    match
                }
            }
        )
    }

    @Test
    fun responsesAreDelegatedSdJwts() = runTest { exercisePresentment(accepted = true) }

    @Test
    fun delegationIsRefusedWithoutUserInput() = runTest { exercisePresentment(accepted = null) }

    @Test
    fun delegationIsRefusedWithUnacceptedUserInput() = runTest { exercisePresentment(accepted = false) }

    private suspend fun exercisePresentment(accepted: Boolean?) {
        val storage = EphemeralStorage()
        val secureArea = SoftwareSecureArea.create(storage)
        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository = SecureAreaRepository.Builder().add(secureArea).build(),
        ) {}
        val repository = DocumentTypeRepository().apply {
            addKnownTypes("en-US")
            addUtopiaTypes("en-US")
        }

        // The payment credential: an SD-JWT VC bound to a key in the wallet's secure area.
        // Multipaz only reads SD-JWT VCs whose issuer key is X.509-certified; AP2 takes the key as is.
        val issuerPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val issuerCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(issuerPrivateKey),
            subject = X500Name.fromName("C=US,CN=AP2 interop test issuer"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = Clock.System.now() - 1.days,
            validUntil = Clock.System.now() + 365.days,
            issuerAltNameUrl = "https://issuer.example.com",
            crlUrl = "https://issuer.example.com/crl",
        )
        val issuerKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(issuerCert)), issuerPrivateKey)
        val document = documentStore.createDocument(displayName = "Payment card")
        val credential = KeyBoundSdJwtVcCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "sdjwt",
            secureArea = secureArea,
            vct = DigitalPaymentCredentialSdJwt.CARD_VCT,
            createKeySettings = SoftwareCreateKeySettings.Builder().build(),
        )
        val now = Clock.System.now()
        val sdJwt = SdJwt.create(
            issuerKey = issuerKey,
            kbKey = secureArea.getKeyInfo(credential.alias).publicKey,
            claims = buildJsonObject {
                put("network", "multipaz")
                put("last_four", "1234")
            },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", DigitalPaymentCredentialSdJwt.CARD_VCT)
                put("iat", (now - 1.days).epochSeconds)
                put("exp", (now + 365.days).epochSeconds)
            },
        )
        credential.certify(sdJwt.compactSerialization.encodeToByteString())

        var consentedMandates = emptyList<JsonObject>()
        var consentCalls = 0
        val source = SimplePresentmentSource(
            documentStore = documentStore,
            documentTypeRepository = repository,
            showConsentPromptFn = { requester, identity, data, documents, onFocus ->
                consentCalls++
                consentThatShowsEverything(requester, identity, data, documents, onFocus, accepted) {
                    consentedMandates = it
                }
            },
            // The test's prompt draws the mandates its own way, so it declares the type showable.
            transactionDataRendererRepository = object : TransactionDataRendererRepository() {
                override fun getRenderer(identifier: String) = object : TransactionDataRenderer() {}
            },
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )

        val agentJwk = Crypto.createEcPrivateKey(EcCurve.P256).publicKey.toJwk(null)
        val exp = (now + 30.days).epochSeconds
        val merchant = """{"id":"merchant.example.com","name":"Utopia Audio","website":"$origin"}"""
        val openCheckout = mandate(
            """{"vct":"mandate.checkout.open.1","exp":$exp,"cnf":{"jwk":$agentJwk},"constraints":[
                 {"type":"checkout.allowed_merchants","allowed":[$merchant]},
                 {"type":"checkout.line_items","items":[
                   {"id":"r1","acceptable_items":[{"id":"aurora","title":"Aurora headphones"}],"quantity":1}]}]}"""
        )
        val openPayment = mandate(
            """{"vct":"mandate.payment.open.1","exp":$exp,"cnf":{"jwk":$agentJwk},"constraints":[
                 {"type":"payment.amount_range","currency":"USD","max":13000},
                 {"type":"payment.budget","currency":"USD","max":200.00},
                 {"type":"payment.allowed_payees","allowed":[$merchant]}]}"""
        )
        // AP2's closed checkout (`checkout_mandate.json`): the merchant-signed checkout as a JWT, and
        // its hash. Only the payload is read by the wallet, so the header and signature are filler.
        val checkoutJwt = "eyJhbGciOiJFUzI1NiJ9." + UCP_CHECKOUT_PAYLOAD.encodeToByteString().toBase64Url() +
            ".c2lnbmF0dXJl"
        suspend fun closedCheckout(algorithm: Algorithm = Algorithm.SHA256) = mandate(
            """{"vct":"mandate.checkout.1","exp":$exp,"checkout_jwt":"$checkoutJwt",
                "checkout_hash":"${Crypto.digest(algorithm, checkoutJwt.encodeToByteString()).toBase64Url()}"}"""
        )

        // Delegate SD-JWT §7.1 requests: one item per mandate, each with its disclosure.
        val disclosureScenarios = mapOf(
            // The agent may act later: the hop names its key, so the chain continues.
            "open_checkout" to listOf(openCheckout),
            // AP2's usual pair, both naming the agent's key.
            "open_checkout_and_payment" to listOf(openCheckout, openPayment),
            // A mandate without `cnf` listed first: the type must still continue the chain.
            "closed_then_open" to listOf(closedCheckout(), openPayment),
            // Nothing names a further key: the hop ends the chain.
            "terminal" to listOf(closedCheckout()),
            "terminal_sha384" to listOf(closedCheckout(Algorithm.SHA384)),
        )
        // AP2 requests: one item with every mandate in the clear in `delegate_payload`.
        val plainScenarios = mapOf(
            "ap2_open_checkout_and_payment" to listOf(openCheckout, openPayment),
            "ap2_closed_then_open" to listOf(closedCheckout(), openPayment),
        )

        // An AP2 mandate whose merchant and expiry are selectively disclosable, with their
        // disclosures in `delegate_disclosures` (RFC 9901 §4.2).
        val merchantDisclosure = sdDisclosure(JsonPrimitive(ByteString(Random.nextBytes(16)).toBase64Url()), Json.parseToJsonElement(merchant))
        val expDisclosure = sdDisclosure(JsonPrimitive(ByteString(Random.nextBytes(16)).toBase64Url()), JsonPrimitive("exp"), JsonPrimitive(exp))
        val selectiveCheckout = mandate(
            """{"vct":"mandate.checkout.open.1","cnf":{"jwk":$agentJwk},"_sd":["${digestOf(expDisclosure)}"],"constraints":[
                 {"type":"checkout.allowed_merchants","allowed":[{"...":"${digestOf(merchantDisclosure)}"}]}]}"""
        )
        val selectiveDisclosures = listOf(merchantDisclosure, expDisclosure)

        val outDir = File("build/ap2-interop").apply { mkdirs() }
        val scenarios = disclosureScenarios.mapValues { Triple(it.value, false, emptyList<String>()) } +
            plainScenarios.mapValues { Triple(it.value, true, emptyList<String>()) } +
            ("ap2_selectively_disclosed" to Triple(listOf(selectiveCheckout, openPayment), true, selectiveDisclosures))
        for ((name, scenario) in scenarios) {
            val (mandates, plain, delegateDisclosures) = scenario
            val algorithm = if (name == "terminal_sha384") Algorithm.SHA384 else Algorithm.SHA256
            val disclosures = if (plain) null else mandates.map { disclosureOf(it) }
            val nonce = ByteString(Random.nextBytes(16)).toBase64Url()
            val request = OpenID4VP.generateRequest(
                origin = origin,
                nonce = nonce,
                responseEncryptionKey = null,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = Json.parseToJsonElement(
                    """{"credentials":[{"id":"payment_card","format":"dc+sd-jwt",
                        "meta":{"vct_values":["${DigitalPaymentCredentialSdJwt.CARD_VCT}"]},
                        "claims":[{"path":["last_four"]}]}]}"""
                ).jsonObject,
                jsonTransactionData = disclosures?.mapIndexed { index, disclosure ->
                    buildJsonObject {
                        put("type", "delegate")
                        putJsonArray("credential_ids") { add(JsonPrimitive("payment_card")) }
                        // §7.1: `dSD-JWT+KB` is for a mandate that names a further key in `cnf`.
                        put(
                            "format",
                            if ("cnf" in mandates[index]) DelegateTransaction.FORMAT_DSD_JWT_KB
                            else DelegateTransaction.FORMAT_DSD_JWT
                        )
                        put("delegate_payload_disclosure", disclosure)
                        putJsonArray("transaction_data_hashes_alg") { add(JsonPrimitive(algorithm.hashAlgorithmName)) }
                    }.toString()
                } ?: listOf(
                    buildJsonObject {
                        put("type", "delegate")
                        putJsonArray("credential_ids") { add(JsonPrimitive("payment_card")) }
                        put("format", "dc+sd-jwt")
                        put("delegate_payload", JsonArray(mandates))
                        if (delegateDisclosures.isNotEmpty()) {
                            put("delegate_disclosures", JsonArray(delegateDisclosures.map { JsonPrimitive(it) }))
                        }
                        putJsonArray("transaction_data_hashes_alg") { add(JsonPrimitive(algorithm.hashAlgorithmName)) }
                    }.toString()
                ),
            )
            if (accepted != true) {
                val usageCount = credential.usageCount
                assertFailsWith<IllegalStateException> {
                    digitalCredentialsPresentment(
                        protocol = "openid4vp-v1-unsigned",
                        data = request,
                        appId = null,
                        origin = origin,
                        preselectedDocuments = emptyList(),
                        source = source,
                    )
                }
                assertEquals(usageCount, credential.usageCount)
                continue
            }
            consentedMandates = emptyList()
            val response = digitalCredentialsPresentment(
                protocol = "openid4vp-v1-unsigned",
                data = request,
                appId = null,
                origin = origin,
                preselectedDocuments = emptyList(),
                source = source,
            )
            val vpTokenObject = response["data"]!!.jsonObject["vp_token"]!!.jsonObject
            val vpToken = vpTokenObject.getValue("payment_card").jsonArray.single().jsonPrimitive.content
            val transactions = request.getValue("transaction_data").jsonArray.map { it.jsonPrimitive.content }
            val verificationTime = Clock.System.now()
            val verified = DelegatedSdJwt.fromCompactSerialization(vpToken).verify(
                issuerKey = issuerPrivateKey.publicKey,
                checkNonce = { it == nonce },
                checkAudience = { it == "origin:$origin" },
                checkCreationTime = { (verificationTime - it).absoluteValue < 5.minutes },
                transactionData = repository.parseJsonTransactions(transactions).getValue("payment_card"),
                allowOpenDelegation = mandates.any { "cnf" in it },
                allowMultipleDelegatePayloads = mandates.size > 1,
            )
            assertEquals(consentedMandates, verified.finalDelegatePayloads)

            File(outDir, "$name.json").writeText(
                buildJsonObject {
                    put("scenario", name)
                    put("vp_token", vpToken)
                    put("issuer_jwk", issuerPrivateKey.publicKey.toJwk(null))
                    put("expected_nonce", nonce)
                    put("expected_aud", "origin:$origin")
                    put("transaction_data", request.getValue("transaction_data"))
                    put("mandate_disclosures", JsonArray(disclosuresAfterKb(vpToken).map { JsonPrimitive(it) }))
                    put("delegate_disclosures", JsonArray(delegateDisclosures.map { JsonPrimitive(it) }))
                    put("mandates", JsonArray(mandates))
                    put("consented_mandates", JsonArray(consentedMandates))
                    if (algorithm == Algorithm.SHA384) put("ap2_v020_rejects_digest", true)
                }.toString()
            )

            val expectedTyp = if (mandates.any { "cnf" in it }) "kb-sd-jwt+kb" else "kb+sd-jwt"
            shapeChecks(
                vpToken, nonce, "origin:$origin", mandates, disclosures, delegateDisclosures, expectedTyp, algorithm,
            ).forEach { (check, passed) -> results += Triple(name, check, passed) }
        }

        // A term behind a digest without its disclosure cannot be shown, so it is not signed:
        // the request is refused before the consent prompt, and the reason reaches the caller.
        val missing = OpenID4VP.generateRequest(
            origin = origin,
            nonce = ByteString(Random.nextBytes(16)).toBase64Url(),
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = Json.parseToJsonElement(
                """{"credentials":[{"id":"payment_card","format":"dc+sd-jwt",
                    "meta":{"vct_values":["${DigitalPaymentCredentialSdJwt.CARD_VCT}"]},
                    "claims":[{"path":["last_four"]}]}]}"""
            ).jsonObject,
            jsonTransactionData = listOf(
                buildJsonObject {
                    put("type", "delegate")
                    putJsonArray("credential_ids") { add(JsonPrimitive("payment_card")) }
                    put("format", "dc+sd-jwt")
                    put("delegate_payload", JsonArray(listOf(selectiveCheckout)))
                    put("delegate_disclosures", JsonArray(listOf(JsonPrimitive(merchantDisclosure))))
                }.toString()
            ),
        )
        val consentCallsBeforeRefusal = consentCalls
        val usesBeforeRefusal = credential.usageCount
        val refusal = assertFailsWith<IllegalStateException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-unsigned",
                data = missing,
                appId = null,
                origin = origin,
                preselectedDocuments = emptyList(),
                source = source,
            )
        }
        assertTrue(refusal.cause is IllegalArgumentException, "the cause carries the reason: $refusal")
        assertEquals(consentCallsBeforeRefusal, consentCalls)
        assertEquals(usesBeforeRefusal, credential.usageCount)

        // Two items that settle on different hash algorithms cannot share one Key Binding JWT: the
        // request is refused before the consent prompt, not after the person approved.
        fun item(mandate: JsonObject, algorithm: String) = buildJsonObject {
            put("type", "delegate")
            putJsonArray("credential_ids") { add(JsonPrimitive("payment_card")) }
            put("format", DelegateTransaction.FORMAT_DSD_JWT_KB)
            put("delegate_payload_disclosure", disclosureOf(mandate))
            putJsonArray("transaction_data_hashes_alg") { add(JsonPrimitive(algorithm)) }
        }.toString()
        val mixed = OpenID4VP.generateRequest(
            origin = origin,
            nonce = ByteString(Random.nextBytes(16)).toBase64Url(),
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = Json.parseToJsonElement(
                """{"credentials":[{"id":"payment_card","format":"dc+sd-jwt",
                    "meta":{"vct_values":["${DigitalPaymentCredentialSdJwt.CARD_VCT}"]},
                    "claims":[{"path":["last_four"]}]}]}"""
            ).jsonObject,
            jsonTransactionData = listOf(item(openCheckout, "sha-256"), item(openPayment, "sha-384")),
        )
        val mixedRefusal = assertFailsWith<IllegalStateException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-unsigned",
                data = mixed,
                appId = null,
                origin = origin,
                preselectedDocuments = emptyList(),
                source = source,
            )
        }
        assertTrue(
            "accepted by all" in mixedRefusal.cause?.message.orEmpty(),
            "the reason is given: $mixedRefusal"
        )

        // The shape a Delegate SD-JWT verifier depends on (draft §5.1.1), reported for every
        // scenario before failing.
        println("\n%-28s %-62s %s".format("SCENARIO", "CHECK", "RESULT"))
        results.forEach { (scenario, check, passed) ->
            println("%-28s %-62s %s".format(scenario, check, if (passed) "pass" else "FAIL"))
        }
        val failed = results.filter { !it.third }.map { "${it.first}: ${it.second}" }.distinct()
        assertTrue(failed.isEmpty(), "Failed checks:\n" + failed.joinToString("\n"))
    }

    private val results = mutableListOf<Triple<String, String, Boolean>>()

    private fun decodeJson(part: String) = Json.parseToJsonElement(part.fromBase64Url().decodeToString())

    /** The disclosures after the KB-JWT of a Delegated SD-JWT. */
    private fun disclosuresAfterKb(vpToken: String): List<String> =
        vpToken.substringAfterLast("~~").split('~').drop(1).filter { it.isNotEmpty() }

    /**
     * @param mandates the mandates requested, in order.
     * @param sentDisclosures the disclosures the request carried, or `null` when the wallet made
     *   them (AP2's form).
     * @param delegateDisclosures the `delegate_disclosures` the request carried, which follow the
     *   mandate disclosures.
     */
    private suspend fun shapeChecks(
        vpToken: String,
        nonce: String,
        aud: String,
        mandates: List<JsonObject>,
        sentDisclosures: List<String>?,
        delegateDisclosures: List<String>,
        expectedTyp: String,
        digestAlgorithm: Algorithm,
    ): List<Pair<String, Boolean>> = buildList {
        val parts = vpToken.split('~')
        val jwtIndexes = parts.indices.filter { parts[it].split('.').size == 3 }
        add("exactly two compact JWTs: issuer and KB-SD-JWT" to (jwtIndexes.size == 2))
        val kbIndex = jwtIndexes.last()
        val kbHeader = decodeJson(parts[kbIndex].substringBefore('.')).jsonObject
        val kbPayload = decodeJson(parts[kbIndex].split('.')[1]).jsonObject

        add("ends with '~' (dSD-JWT, not SD-JWT+KB)" to vpToken.endsWith("~"))
        add("'~~' before the KB-SD-JWT (one empty component)" to (parts.getOrNull(kbIndex - 1) == ""))
        add("typ is $expectedTyp" to (kbHeader["typ"]?.jsonPrimitive?.content == expectedTyp))
        add("nonce, aud and iat present and right" to (
            kbPayload["nonce"]?.jsonPrimitive?.content == nonce &&
                kbPayload["aud"]?.jsonPrimitive?.content == aud && kbPayload["iat"] != null))
        add("_sd_alg uses the negotiated digest" to (
            kbPayload["_sd_alg"]?.jsonPrimitive?.content == digestAlgorithm.hashAlgorithmName
        ))

        val sdJwtPart = parts.subList(0, kbIndex).filter { it.isNotEmpty() }.joinToString("~", postfix = "~")
        val sdHash = Crypto.digest(Algorithm.SHA256, sdJwtPart.encodeToByteString()).toBase64Url()
        add("sd_hash covers the issuer JWT and its disclosures" to (kbPayload["sd_hash"]?.jsonPrimitive?.content == sdHash))

        val digests = kbPayload["delegate_payload"]?.jsonArray
            ?.map { it.jsonObject["..."]?.jsonPrimitive?.content }.orEmpty()
        add("delegate_payload: one {\"...\": digest} per mandate" to
            (digests.size == mandates.size && digests.all { it != null }))

        val afterKb = parts.drop(kbIndex + 1).filter { it.isNotEmpty() }
        val mandateDisclosures = afterKb.take(mandates.size)
        add("mandate disclosures follow the KB-SD-JWT, in order" to (afterKb.size == mandates.size + delegateDisclosures.size &&
            mandateDisclosures.zip(mandates).all { (disclosure, mandate) ->
                (decodeJson(disclosure) as? JsonArray)?.let { a -> a.size == 2 && a[1] == mandate } == true
            } && (sentDisclosures == null || mandateDisclosures == sentDisclosures)))
        add("delegate_disclosures follow the mandate disclosures" to (afterKb.drop(mandates.size) == delegateDisclosures))
        add("each digest matches a disclosure after the KB-SD-JWT" to (mandateDisclosures.isNotEmpty() &&
            digests == mandateDisclosures.map { Crypto.digest(digestAlgorithm, it.encodeToByteString()).toBase64Url() }))
    }

    private fun sdDisclosure(vararg members: JsonElement): String =
        JsonArray(members.toList()).toString().encodeToByteString().toBase64Url()

    private suspend fun digestOf(disclosure: String): String =
        Crypto.digest(Algorithm.SHA256, disclosure.encodeToByteString()).toBase64Url()
}
