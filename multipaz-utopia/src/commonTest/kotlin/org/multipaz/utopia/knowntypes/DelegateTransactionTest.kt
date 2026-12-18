package org.multipaz.utopia.knowntypes

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.documenttype.knowntypes.addKnownTypes
import org.multipaz.presentment.TransactionData
import org.multipaz.sdjwt.DelegatePayload
import org.multipaz.sdjwt.DelegatedSdJwt
import org.multipaz.sdjwt.requireValid
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.VerifiedDelegatedSdJwt
import org.multipaz.sdjwt.VerifiedDelegation
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class DelegateTransactionTest {

    /** Two AP2 "open" mandates — what a user authorizes for an agent to spend later. */
    private val mandates = listOf(
        Json.parseToJsonElement(
            """
            {
              "vct": "mandate.checkout.open.1",
              "constraints": [{"type": "checkout.line_items", "allowed": ["oak-whiskey"]}],
              "cnf": {"jwk": {"kty": "EC", "crv": "P-256", "x": "agent-x", "y": "agent-y"}}
            }
            """.trimIndent()
        ).jsonObject,
        Json.parseToJsonElement(
            """
            {
              "vct": "mandate.payment.open.1",
              "constraints": [{"type": "payment.amount_range", "currency": "USD", "max": 5000}],
              "cnf": {"jwk": {"kty": "EC", "crv": "P-256", "x": "agent-x", "y": "agent-y"}}
            }
            """.trimIndent()
        ).jsonObject,
    )

    /** An RFC 9901 §4.2.4.2 array disclosure: base64url(JSON([salt, value])). */
    private fun disclosureOf(mandate: JsonObject, salt: String = "0123456789abcdef01234567"): String =
        Json.encodeToString(
            JsonArray.serializer(),
            JsonArray(listOf(JsonPrimitive(salt), mandate))
        ).encodeToByteString().toBase64Url()

    private fun payload(index: Int = 0) = single(mandates[index])

    /** A Delegate SD-JWT §7.1 request payload carrying one mandate. */
    private fun single(content: JsonObject) = DelegateTransaction.Payload.DelegateSdJwt(
        mandate = DelegateTransaction.Mandate(disclosureOf(content), content),
        format = if ("cnf" in content) DelegateTransaction.FORMAT_DSD_JWT_KB else DelegateTransaction.FORMAT_DSD_JWT,
    )

    private val DelegateTransaction.Payload.content: JsonObject get() = mandates.single().content
    private val DelegateTransaction.Payload.disclosure: String get() = mandates.single().disclosure

    private fun transactionData(
        payload: DelegateTransaction.Payload = payload(),
        hashAlgorithms: List<Algorithm>? = null,
    ): TransactionData<DelegateTransaction.Payload> {
        val jsonString = DelegateTransaction.serializeOpenId4VpRequest(payload, listOf("dpc_credential"), hashAlgorithms)
        return DelegateTransaction.parseJson(jsonString.encodeToByteString().toBase64Url().encodeToByteString())
    }

    @Test
    fun verificationRejectsSubstitutedExtraMissingAndReorderedMandates() = runTest {
        val requested = mandates.map { JsonObject(it - "cnf") }
        val items = requested.map { transactionData(single(it)) }
        val hop = delegate(ap2(*requested.toTypedArray())).delegations.single()
        fun verified(contents: List<JsonObject>) = VerifiedDelegatedSdJwt(
            rootPayload = JsonObject(emptyMap()),
            delegations = listOf(VerifiedDelegation(
                kbSdJwt = hop,
                processedPayload = JsonObject(emptyMap()),
                delegatePayloads = contents,
                type = "kb+sd-jwt",
            )),
            keyBindingBody = null,
        )
        val verifiedSingleHop = verified(requested)
        DelegateTransaction.verifySdJwtDelegation(items, verifiedSingleHop)
        // Feed the AP2 hook verified hop metadata. Core chain verification has its own multi-hop tests.
        val multipleHops = verifiedSingleHop.copy(delegations = verifiedSingleHop.delegations + verifiedSingleHop.delegations)
        val hopError = assertFailsWith<IllegalStateException> {
            DelegateTransaction.verifySdJwtDelegation(items, multipleHops)
        }
        assertTrue("exactly one hop" in hopError.message.orEmpty())
        val malformed = withDisclosures(selectivelyDisclosedMandate(), emptyList())
        val malformedError = assertFailsWith<IllegalStateException> {
            DelegateTransaction.verifySdJwtDelegation(listOf(transactionData(malformed)), verifiedSingleHop)
        }
        assertTrue(malformedError.cause is IllegalArgumentException)
        val substituted = JsonObject(requested[0] + ("vct" to JsonPrimitive("mandate.substituted")))
        for (contents in listOf(
            listOf(substituted, requested[1]),
            requested + substituted,
            requested.take(1),
            emptyList(),
            requested.reversed(),
        )) {
            assertFailsWith<IllegalStateException> {
                DelegateTransaction.verifySdJwtDelegation(items, verified(contents))
            }
        }
    }

    @Test
    fun defaultCannedRequestValidatesAndResolvesBeforeRendering() = runTest {
        val request = ap2DelegateCannedRequest()
        val data = request.toTransactionDataMap("cred1").getValue("cred1")
        @Suppress("UNCHECKED_CAST")
        val items = data as List<TransactionData<DelegateTransaction.Payload>>
        val validated = DelegateTransaction.validateTransactionRequest(items)
        assertTrue(items.all { it.payload.resolvedMandates == null })
        assertEquals(2, DelegateMandateText.mandateDetails(validated).size)
        assertTrue(DelegateMandateText.permissionSummary(validated).limits.isNotEmpty())
    }

    @Test
    fun resolverRejectsReservedClaimsExcessDisclosuresAndDeepMandates() = runTest {
        val reserved = encode(JsonPrimitive("salt"), JsonPrimitive("_sd_alg"), JsonPrimitive("sha-256"))
        val raw = JsonObject(mapOf("_sd" to JsonArray(listOf(JsonPrimitive(digestOf(reserved))))))
        assertFailsWith<IllegalArgumentException> { resolve(withDisclosures(raw, listOf(reserved))) }

        val tooMany = List(1025) { encode(JsonPrimitive("salt-$it"), JsonPrimitive("field-$it"), JsonPrimitive(it)) }
        assertFailsWith<IllegalArgumentException> {
            resolve(withDisclosures(JsonObject(emptyMap()), tooMany))
        }
        var deep: JsonObject = JsonObject(mapOf("leaf" to JsonPrimitive("value")))
        repeat(100) { deep = JsonObject(mapOf("nested" to deep)) }
        assertFailsWith<IllegalArgumentException> {
            resolve(withDisclosures(deep, emptyList()))
        }
        val shallow = JsonObject(mapOf("nested" to JsonObject(mapOf("leaf" to JsonPrimitive("value")))))
        assertEquals(listOf(shallow), resolve(withDisclosures(shallow, emptyList())))
    }

    // Delegate SD-JWT §7.1 — the request

    @Test
    fun requestRoundTrips() {
        val jsonString = DelegateTransaction.serializeOpenId4VpRequest(payload(), listOf("dpc_credential"))
        val obj = Json.parseToJsonElement(jsonString).jsonObject

        // The members §7.1 marks REQUIRED on a delegate transaction data object.
        assertEquals("delegate", obj["type"]!!.jsonPrimitive.content)
        assertEquals("dSD-JWT+KB", obj["format"]!!.jsonPrimitive.content)
        assertTrue(obj["delegate_payload_disclosure"]!!.jsonPrimitive.isString)
        assertContentEquals(listOf("dpc_credential"), obj["credential_ids"]!!.jsonArray.map { it.jsonPrimitive.content })

        // AP2 puts the mandate objects here in the clear; following the draft means it is absent.
        assertEquals(null, obj["delegate_payload"])

        val parsed = DelegateTransaction.parseOpenId4VpRequest(jsonString)
        assertEquals("dSD-JWT+KB", parsed.format)
        assertEquals(mandates[0], parsed.content)
    }

    @Test
    fun theMandateContentSurvivesTheRoundTripVerbatim() {
        // The KB-JWT digest covers the disclosure's own bytes, so any re-encoding here would
        // change what the signature means.
        val parsed = transactionData().payload
        assertEquals(disclosureOf(mandates[0]), parsed.disclosure)
        assertEquals(mandates[0], parsed.content)
        assertEquals("mandate.checkout.open.1", parsed.content["vct"]!!.jsonPrimitive.content)
        assertEquals(
            "oak-whiskey",
            parsed.content["constraints"]!!.jsonArray[0].jsonObject["allowed"]!!.jsonArray[0].jsonPrimitive.content,
        )
    }

    @Test
    fun theUtopiaTypesIncludeDelegation() {
        val repository = DocumentTypeRepository().apply {
            addKnownTypes("en-US")
            addUtopiaTypes("en-US")
        }
        assertSame(DelegateTransaction, repository.getTransactionTypeByIdentifier(DelegateTransaction.identifier))
        assertNotNull(repository.getTransactionTypeByIdentifier(PaymentTransaction.identifier))
    }

    // Answered by a Delegated SD-JWT, so the core refuses a request in which another type also
    // delegates before any consent is shown.
    @Test
    fun theTypeDelegates() {
        assertTrue(DelegateTransaction.delegates)
    }

    /**
     * What the wallet sends for [payload]: the delegation this type asks for, made into a
     * Delegated SD-JWT by [SdJwt.delegate] exactly as `OpenID4VP` does.
     */
    private suspend fun delegate(data: TransactionData<DelegateTransaction.Payload>): DelegatedSdJwt {
        val delegation = DelegateTransaction.delegationFor(data)
        val holderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sdJwt = SdJwt.create(
            issuerKey = AsymmetricKey.anonymous(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ES256),
            kbKey = holderKey.publicKey,
            claims = buildJsonObject { },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example.com")
                put("vct", "test")
            },
        )
        return sdJwt.delegate(
            signingKey = AsymmetricKey.anonymous(holderKey, Algorithm.ES256),
            nonce = "nonce",
            audience = "audience",
            delegatePayloads = delegation.delegatePayloads,
            digestAlgorithm = delegation.digestAlgorithm,
            type = delegation.type,
        )
    }

    private suspend fun delegate(
        payload: DelegateTransaction.Payload,
        hashAlgorithms: List<Algorithm>? = null,
    ): DelegatedSdJwt = delegate(transactionData(payload, hashAlgorithms))

    private fun typeOf(delegated: DelegatedSdJwt): String? =
        delegated.delegations.single().jwtHeader["typ"]?.jsonPrimitive?.content

    /** A mandate naming a real agent key in `cnf`, which [SdJwt.delegate] checks. */
    private suspend fun openMandate() = buildJsonObject {
        put("vct", "mandate.checkout.open.1")
        put("cnf", buildJsonObject {
            put("jwk", Crypto.createEcPrivateKey(EcCurve.P256).publicKey.toJwk(additionalClaims = null))
        })
    }

    private val closedMandate = JsonObject(mandates[1] - "cnf")

    private fun ap2(vararg contents: JsonObject) = DelegateTransaction.Payload.Ap2(
        mandates = contents.map { DelegateTransaction.Mandate.fromContent(it) }
    )

    // An AP2 mandate names the agent's key in `cnf`, so the wallet's hop is a KB-SD-JWT+KB (§5.1.4).
    // Typed `kb+sd-jwt` it reads as the end of the chain, and a chain verifier refuses the agent's
    // hop after it.
    @Test
    fun aMandateNamingTheAgentsKeyIsTypedForFurtherDelegation() = runTest {
        assertEquals("kb-sd-jwt+kb", typeOf(delegate(ap2(openMandate()))))
    }

    // The other half of the same rule: a mandate that names no further key ends the chain.
    @Test
    fun aMandateNamingNoFurtherKeyIsTypedTerminal() = runTest {
        assertEquals("kb+sd-jwt", typeOf(delegate(ap2(closedMandate))))
    }

    // One key binding signs every mandate. AP2's example of a checkout mandate naming the agent's key
    // and a payment mandate that does not must be typed the same in either order.
    @Test
    fun theTypeIsDecidedOverAllMandatesInAnyOrder() = runTest {
        assertEquals("kb-sd-jwt+kb", typeOf(delegate(ap2(closedMandate, openMandate()))))
        assertEquals("kb-sd-jwt+kb", typeOf(delegate(ap2(openMandate(), closedMandate))))
    }

    @Test
    fun aMissingDisclosureIsRefused() {
        val jsonString = """{"type":"delegate","format":"dSD-JWT","credential_ids":["c"]}"""
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.parseOpenId4VpRequest(jsonString)
        }
    }

    @Test
    fun anEmptyDisclosureIsRefused() {
        // Signing this would authorize nothing while the user believed they had approved something.
        val jsonString = """{"type":"delegate","format":"dSD-JWT","credential_ids":["c"],"delegate_payload_disclosure":""}"""
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.parseOpenId4VpRequest(jsonString)
        }
    }

    // AP2 sends its mandates in the clear, several in one item. The wallet makes their disclosures.
    @Test
    fun ap2sPlainDelegatePayloadIsAccepted() = runTest {
        val jsonString = """{"type":"delegate","format":"dc+sd-jwt","credential_ids":["c"],""" +
            """"delegate_payload":[${mandates[0]},${mandates[1]}]}"""
        val parsed = DelegateTransaction.parseOpenId4VpRequest(jsonString)
        assertIs<DelegateTransaction.Payload.Ap2>(parsed)
        assertEquals(mandates, parsed.mandates.map { it.content })
        parsed.mandates.forEach { mandate ->
            // RFC 9901 §4.2.4.2: [salt, mandate], so the KB-JWT digest commits to the mandate shown.
            val decoded = Json.parseToJsonElement(mandate.disclosure.fromBase64Url().decodeToString()).jsonArray
            assertEquals(2, decoded.size)
            assertEquals(mandate.content, decoded[1])
            assertTrue(decoded[0].jsonPrimitive.content.fromBase64Url().size >= 16, "salt of at least 128 bits")
        }

        // Every mandate is delegated with the disclosure the wallet made, unchanged: the digest in
        // `delegate_payload` is computed over those bytes and they follow the Key Binding JWT.
        val data = DelegateTransaction.parseJson(jsonString.encodeToByteString().toBase64Url().encodeToByteString())
        val delegation = DelegateTransaction.delegationFor(data)
        assertEquals(
            data.payload.mandates.map { it.disclosure },
            delegation.delegatePayloads.map { assertIs<DelegatePayload.Encoded>(it).arrayDisclosure }
        )
    }

    // Fresh salts: a mandate the agent later withholds must not be guessable from its digest.
    @Test
    fun ap2MandatesGetAFreshSaltEachTime() {
        val jsonString = """{"type":"delegate","format":"dc+sd-jwt","credential_ids":["c"],"delegate_payload":[${mandates[0]}]}"""
        val first = DelegateTransaction.parseOpenId4VpRequest(jsonString).disclosure
        val second = DelegateTransaction.parseOpenId4VpRequest(jsonString).disclosure
        assertTrue(first != second)
    }

    @Test
    fun ap2sPlainFormRoundTrips() {
        val jsonString = """{"type":"delegate","format":"dc+sd-jwt","credential_ids":["c"],"delegate_payload":[${mandates[0]},${mandates[1]}]}"""
        val parsed = DelegateTransaction.parseOpenId4VpRequest(jsonString)
        val again = DelegateTransaction.parseOpenId4VpRequest(
            DelegateTransaction.serializeOpenId4VpRequest(parsed, listOf("c"))
        )
        assertIs<DelegateTransaction.Payload.Ap2>(again)
        assertEquals(mandates, again.mandates.map { it.content })
    }

    @Test
    fun malformedAp2RequestsAreRefused() {
        val disclosure = disclosureOf(mandates[0])
        for (members in listOf(
            // Both forms at once: which one would the signature cover?
            """"format":"dc+sd-jwt","delegate_payload":[${mandates[0]}],"delegate_payload_disclosure":"$disclosure"""",
            """"format":"dc+sd-jwt","delegate_payload":[]""",
            """"format":"dc+sd-jwt","delegate_payload":{}""",
            """"format":"dc+sd-jwt","delegate_payload":["not a mandate"]""",
            // A mandate with nothing to show would produce a blank approval.
            """"format":"dc+sd-jwt","delegate_payload":[{"vct":"mandate.checkout.open.1"}]""",
            // The plain form says which VDC format to return, not a §7.1 value.
            """"format":"dSD-JWT","delegate_payload":[${mandates[0]}]""",
            // And the §7.1 form takes only §7.1 values.
            """"format":"dc+sd-jwt","delegate_payload_disclosure":"$disclosure"""",
        )) {
            val jsonString = """{"type":"delegate","credential_ids":["c"],$members}"""
            assertFailsWith(IllegalArgumentException::class, members) {
                DelegateTransaction.parseOpenId4VpRequest(jsonString)
            }
        }
    }

    @Test
    fun aDisclosureThatIsNotAnArrayDisclosureIsRefused() {
        // [salt, name, value] is the object-property form; a delegate payload is an array element.
        val threeElements = Json.encodeToString(
            JsonArray.serializer(),
            JsonArray(listOf(JsonPrimitive("salt"), JsonPrimitive("key"), mandates[0]))
        ).encodeToByteString().toBase64Url()
        val jsonString = """{"type":"delegate","format":"dSD-JWT","credential_ids":["c"],"delegate_payload_disclosure":"$threeElements"}"""
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.parseOpenId4VpRequest(jsonString)
        }
    }

    @Test
    fun aMissingFormatIsRefused() {
        val jsonString = """{"type":"delegate","credential_ids":["c"],"delegate_payload_disclosure":"${disclosureOf(mandates[0])}"}"""
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.parseOpenId4VpRequest(jsonString)
        }
    }

    // §7.1 allows two values; anything else is a request this type was not written for.
    @Test
    fun anUnknownFormatIsRefused() {
        val jsonString = """{"type":"delegate","format":"dc+sd-jwt","credential_ids":["c"],"delegate_payload_disclosure":"${disclosureOf(mandates[0])}"}"""
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.parseOpenId4VpRequest(jsonString)
        }
    }

    @Test
    fun bothFormatsOfTheDraftAreAccepted() {
        val open = mandates[0]
        val terminal = JsonObject(open - "cnf")
        for ((content, format) in listOf(open to "dSD-JWT+KB", terminal to "dSD-JWT")) {
            val json = DelegateTransaction.serializeOpenId4VpRequest(single(content), listOf("c"))
            assertEquals(format, DelegateTransaction.parseOpenId4VpRequest(json).format)
        }
        val mismatched = DelegateTransaction.serializeOpenId4VpRequest(single(open), listOf("c"))
            .replace("dSD-JWT+KB", "dSD-JWT")
        assertFailsWith<IllegalArgumentException> { DelegateTransaction.parseOpenId4VpRequest(mismatched) }
    }

    // `dSD-JWT+KB` promises a further key; a mandate that names none contradicts it.
    @Test
    fun aKeyBoundFormatWithoutCnfIsRefused() {
        val withoutCnf = JsonObject(mandates[0] - "cnf")
        val jsonString = """{"type":"delegate","format":"${DelegateTransaction.FORMAT_DSD_JWT_KB}","credential_ids":["c"],"delegate_payload_disclosure":"${disclosureOf(withoutCnf)}"}"""
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.parseOpenId4VpRequest(jsonString)
        }
    }

    private fun withCnf(cnf: String) = JsonObject(
        mandates[0] + ("cnf" to Json.parseToJsonElement(cnf))
    )

    // The consent screen shows only `cnf.jwk.x`; any other key would be signed and never seen.
    @Test
    fun aCnfThatCannotBeShownIsRefused() {
        val unseen = listOf(
            """{"jwk": {"kty": "RSA", "n": "abc", "e": "AQAB"}}""",
            """{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}""",
            """{"kid": "agent-7"}""",
            """{"jwk": {"kty": "EC", "crv": "P-256", "x": "", "y": "agent-y"}}""",
        )
        for (cnf in unseen) {
            val jsonString = """{"type":"delegate","format":"dSD-JWT+KB","credential_ids":["c"],"delegate_payload_disclosure":"${disclosureOf(withCnf(cnf))}"}"""
            assertFailsWith(IllegalArgumentException::class, cnf) {
                DelegateTransaction.parseOpenId4VpRequest(jsonString)
            }
        }
    }

    // The same rule for AP2's mandates in the clear.
    @Test
    fun aCnfThatCannotBeShownIsRefusedInPlainForm() {
        val jsonString = """{"type":"delegate","format":"dc+sd-jwt","credential_ids":["c"],"delegate_payload":[${withCnf("""{"kid": "agent-7"}""")}]}"""
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.parseOpenId4VpRequest(jsonString)
        }
    }

    @Test
    fun aCnfWithAShownKeyIsAccepted() {
        val jsonString = """{"type":"delegate","format":"${DelegateTransaction.FORMAT_DSD_JWT_KB}","credential_ids":["c"],"delegate_payload_disclosure":"${disclosureOf(mandates[0])}"}"""
        assertEquals(1, DelegateTransaction.parseOpenId4VpRequest(jsonString).mandates.size)
    }

    // An Ap2 payload built outside the parser needs a disclosure per mandate: `fromContent` makes it.
    @Test
    fun anAp2PayloadCanBeBuiltFromMandatesInTheClear() {
        val built = DelegateTransaction.Payload.Ap2(mandates.map { DelegateTransaction.Mandate.fromContent(it) })
        val parsed = DelegateTransaction.parseOpenId4VpRequest(
            DelegateTransaction.serializeOpenId4VpRequest(built, listOf("c"))
        )
        assertEquals(mandates, parsed.mandates.map { it.content })
        // The disclosure is [salt, content], and each call uses a fresh salt.
        val mandate = DelegateTransaction.Mandate.fromContent(mandates[0])
        val decoded = Json.parseToJsonElement(mandate.disclosure.fromBase64Url().decodeToString()) as JsonArray
        assertEquals(mandates[0], decoded[1])
        assertTrue(mandate.disclosure != DelegateTransaction.Mandate.fromContent(mandates[0]).disclosure)
    }

    // The salts come from the `random` given, so a seeded one makes the wallet's disclosures
    // repeatable; the default makes each parse different, which is why they must not be compared.
    @Test
    fun theSaltsOfAp2sDisclosuresComeFromTheRandomGiven() {
        val jsonString = """{"type":"delegate","format":"dc+sd-jwt","credential_ids":["c"],"delegate_payload":[${mandates[0]}]}"""
        fun disclosure(random: Random) =
            DelegateTransaction.parseOpenId4VpRequest(jsonString, random).mandates.single().disclosure
        assertEquals(disclosure(Random(1)), disclosure(Random(1)))
        assertTrue(disclosure(Random(1)) != disclosure(Random(2)))
        assertTrue(
            DelegateTransaction.parseOpenId4VpRequest(jsonString).mandates.single().disclosure !=
                DelegateTransaction.parseOpenId4VpRequest(jsonString).mandates.single().disclosure
        )
    }

    // The sealed types make the states that used to fail later impossible to build.
    @Test
    fun aPayloadThatCouldNotBeSerializedCannotBeBuilt() {
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.Payload.Ap2(emptyList())
        }
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.Payload.DelegateSdJwt(
                DelegateTransaction.Mandate.fromContent(mandates[0]),
                format = "dc+sd-jwt",
            )
        }
    }

    // Whether a person can read a mandate is decided once its selectively disclosed terms are
    // resolved: before that they are digests, so the same mandate has nothing readable and then does.
    @Test
    fun readabilityIsJudgedOnTheResolvedMandate() = runTest {
        val raw = selectivelyDisclosedMandate()
        assertFalse(DelegateMandateText.hasReadableLine(raw))
        val resolved = resolve(
            withDisclosures(raw, listOf(merchantDisclosure, expDisclosure))
        ).single()
        assertTrue(DelegateMandateText.hasReadableLine(resolved))
    }

    @Test
    fun optionalDisclosuresSurvive() {
        val withDisclosures = payload().copy(
            delegateDisclosures = listOf("WyJzYWx0IiwgImtleSIsICJ2YWwiXQ"),
        )
        val jsonString = DelegateTransaction.serializeOpenId4VpRequest(withDisclosures, listOf("dpc_credential"))
        val parsed = DelegateTransaction.parseOpenId4VpRequest(jsonString)
        assertEquals(listOf("WyJzYWx0IiwgImtleSIsICJ2YWwiXQ"), parsed.delegateDisclosures)
    }

    // They are appended to the presentation as they are, so anything but a disclosure string is refused.
    @Test
    fun delegateDisclosuresThatAreNotStringsAreRefused() {
        for (disclosures in listOf("[1]", "[\"\"]", "[\"a~b\"]", "\"WyJ4Il0\"")) {
            val jsonString = """{"type":"delegate","format":"dSD-JWT","credential_ids":["c"],""" +
                """"delegate_payload_disclosure":"${disclosureOf(mandates[0])}","delegate_disclosures":$disclosures}"""
            assertFailsWith(IllegalArgumentException::class, disclosures) {
                DelegateTransaction.parseOpenId4VpRequest(jsonString)
            }
        }
    }

    // Delegate SD-JWT §5.1.1: the mandate disclosure follows the KB-JWT, so a verifier resolves the
    // digest from the presentation instead of from the request it sent. Without it AP2's verifier
    // accepted the presentation and returned no mandate.
    @Test
    fun theMandateDisclosureFollowsTheKeyBinding() {
        val plain = DelegateTransaction.delegationFor(transactionData(payload()))
        assertEquals(
            listOf(payload().disclosure),
            plain.delegatePayloads.map { assertIs<DelegatePayload.Encoded>(it).arrayDisclosure }
        )
        assertEquals(emptyList(), plain.delegatePayloads.single().disclosures)
        // The disclosures of the claims selectively disclosable within the mandate follow it.
        val withDisclosures = payload().copy(delegateDisclosures = listOf("WyJzYWx0IiwgImtleSIsICJ2YWwiXQ"))
        val nested = DelegateTransaction.delegationFor(transactionData(withDisclosures))
        assertEquals(listOf("WyJzYWx0IiwgImtleSIsICJ2YWwiXQ"), nested.delegatePayloads.single().disclosures)
    }

    // One disclosure appears once after the Key Binding JWT, or AP2's verifier rejects its digest, so
    // the nested disclosures of several mandates are given once, with the last, so they follow the
    // disclosures of all the mandates.
    @Test
    fun nestedDisclosuresAreGivenOnceWithTheLastMandate() {
        val shared = ap2(mandates[0], mandates[1]).copy(delegateDisclosures = listOf("WyJzYWx0IiwgImtleSIsICJ2YWwiXQ"))
        val delegation = DelegateTransaction.delegationFor(transactionData(shared))
        assertEquals(
            listOf(emptyList(), listOf("WyJzYWx0IiwgImtleSIsICJ2YWwiXQ")),
            delegation.delegatePayloads.map { it.disclosures }
        )
    }

    // Delegate SD-JWT §7.1 — the hash algorithm the verifier asked for

    // The requested algorithm was dropped on parse, so SHA-384 requests got SHA-256 back.
    @Test
    fun theRequestedHashAlgorithmSurvivesTheRoundTrip() {
        val data = transactionData(hashAlgorithms = listOf(Algorithm.SHA384))
        assertEquals(listOf(Algorithm.SHA384), data.hashAlgorithms)
    }

    @Test
    fun aRequestThatNamesNoAlgorithmReportsNone() {
        // Absent means "the default applies", not "refused" — the caller decides.
        assertEquals(null, transactionData().hashAlgorithms)
    }

    // Delegate SD-JWT §7.1 — what the KB-JWT carries

    @Test
    fun theKeyBindingCarriesTheDigestNotThePlainMandate() = runTest {
        // Parsing makes the disclosures, so the digest is over the parsed ones.
        val data = transactionData(ap2(closedMandate))
        val digest = Crypto.digest(Algorithm.SHA256, data.payload.mandates.single().disclosure.encodeToByteString()).toBase64Url()

        val body = delegate(data).delegations.single().jwtBody
        val array = body.getValue("delegate_payload").jsonArray
        assertEquals(1, array.size)
        // RFC 9901 §4.2.4.2: a replaced array element is `{"...": "<digest>"}`.
        assertEquals(digest, array[0].jsonObject["..."]!!.jsonPrimitive.content)
        // The mandate itself must NOT be in there in the clear — §7.1 says digest.
        assertEquals(null, array[0].jsonObject["vct"])
        assertEquals("sha-256", body.getValue("_sd_alg").jsonPrimitive.content)
    }

    // §7.1 lets the digest use an algorithm the request names for the transaction data, but a
    // verifier only knows which one from `_sd_alg`: without it, it reads SHA-256 and finds nothing.
    @Test
    fun theDigestAlgorithmIsAlwaysNamed() = runTest {
        val data = transactionData(ap2(closedMandate), hashAlgorithms = listOf(Algorithm.SHA384))
        val expected = Crypto.digest(Algorithm.SHA384, data.payload.mandates.single().disclosure.encodeToByteString()).toBase64Url()

        val body = delegate(data).delegations.single().jwtBody
        assertEquals(expected, body.getValue("delegate_payload").jsonArray[0].jsonObject["..."]!!.jsonPrimitive.content)
        assertEquals("sha-384", body.getValue("_sd_alg").jsonPrimitive.content)
    }

    // AP2's SDK rejects a response digested with anything but SHA-256, so SHA-256 wins when offered.
    @Test
    fun sha256IsPreferredWhenTheRequestOffersIt() = runTest {
        for (offered in listOf(listOf(Algorithm.SHA384, Algorithm.SHA256), listOf(Algorithm.SHA256, Algorithm.SHA384))) {
            val data = transactionData(ap2(closedMandate), hashAlgorithms = offered)
            val expected = Crypto.digest(Algorithm.SHA256, data.payload.mandates.single().disclosure.encodeToByteString()).toBase64Url()
            val body = delegate(data).delegations.single().jwtBody
            assertEquals(expected, body.getValue("delegate_payload").jsonArray[0].jsonObject["..."]!!.jsonPrimitive.content)
            assertEquals("sha-256", body.getValue("_sd_alg").jsonPrimitive.content)
        }
    }

    // Every nested digest is resolved with the algorithm the Key Binding JWT names, because that is
    // what AP2's verifier does (sd-jwt verifier.py): a term digested differently is silently dropped
    // there, so showing it would show something that is never enforced.
    @Test
    fun aMandatesDisclosuresAreResolvedWithTheKeyBindingJwtsAlgorithm() = runTest {
        val sha256Digests = withDisclosures(selectivelyDisclosedMandate(), listOf(merchantDisclosure, expDisclosure))
        // SHA-256 is preferred when offered, and these digests are SHA-256.
        assertEquals(1, resolve(sha256Digests, listOf(Algorithm.SHA384, Algorithm.SHA256)).size)
        // Under SHA-384 alone the Key Binding JWT digests with SHA-384, which these are not.
        assertFailsWith<IllegalArgumentException> { resolve(sha256Digests, listOf(Algorithm.SHA384)) }
        assertFailsWith<IllegalArgumentException> {
            DelegateMandateText.permissionSummary(listOf(transactionData(sha256Digests, hashAlgorithms = listOf(Algorithm.SHA384))))
        }
    }

    // AP2's own `["sha-256"]` request with a mandate that says `_sd_alg: sha-384`: AP2 hashes with the
    // Key Binding JWT's sha-256, finds nothing, and drops those terms, so the mandate is refused
    // before the person is shown terms that would never be enforced.
    @Test
    fun aMandateThatDigestsWithAnotherAlgorithmThanTheKeyBindingJwtIsRefused() = runTest {
        val digest384 = Crypto.digest(Algorithm.SHA384, merchantDisclosure.encodeToByteString()).toBase64Url()
        val raw = Json.parseToJsonElement(
            """{"vct":"mandate.checkout.open.1","_sd_alg":"sha-384","constraints":[
                 {"type":"checkout.allowed_merchants","allowed":[{"...":"$digest384"}]}]}"""
        ).jsonObject
        val payload = withDisclosures(raw, listOf(merchantDisclosure))
        assertFailsWith<IllegalArgumentException> { resolve(payload, listOf(Algorithm.SHA256)) }
        assertFailsWith<IllegalArgumentException> { resolve(payload) }
        // A mandate cannot name _sd_alg even when it agrees with the hop.
        assertFailsWith<IllegalArgumentException> { resolve(payload, listOf(Algorithm.SHA384)) }
        val valid = withDisclosures(JsonObject(raw - "_sd_alg"), listOf(merchantDisclosure))
        assertTrue("utopia" in resolve(valid, listOf(Algorithm.SHA384)).single().toString())
    }

    // One Key Binding JWT carries one `_sd_alg`: items whose requests settle on different digest
    // algorithms fail after approval otherwise, so they are refused before it.
    @Test
    fun itemsThatSettleOnDifferentDigestAlgorithmsAreRefusedTogether() = runTest {
        // Each item is its own mandate, so only the algorithm can set them apart.
        var count = 0
        fun item(vararg algorithms: Algorithm): TransactionData<DelegateTransaction.Payload> {
            val raw = Json.parseToJsonElement("""{"vct":"mandate.payment.open.1","exp":${1821496085 + count++}}""").jsonObject
            return transactionData(withDisclosures(raw, emptyList()), algorithms.toList())
        }
        DelegateTransaction.validateTransactionRequest(listOf(item(Algorithm.SHA256), item(Algorithm.SHA256)))
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.validateTransactionRequest(listOf(item(Algorithm.SHA256), item(Algorithm.SHA384)))
        }
        val shared = item(Algorithm.SHA384, Algorithm.SHA256)
        val preferSha256 = DelegateTransaction.validateTransactionRequest(
            listOf(shared, item(Algorithm.SHA256, Algorithm.SHA384))
        )
        val onlySha384 = DelegateTransaction.validateTransactionRequest(listOf(shared, item(Algorithm.SHA384)))
        assertEquals(Algorithm.SHA256, DelegateTransaction.delegationFor(preferSha256[0]).digestAlgorithm)
        assertEquals(Algorithm.SHA384, DelegateTransaction.delegationFor(onlySha384[0]).digestAlgorithm)
        assertEquals(null, shared.payload.resolvedMandates)
        assertEquals(shared.rawBytes, onlySha384[0].rawBytes)
        val implicit = transactionData(single(JsonObject(mandates[0] - "cnf")))
        DelegateTransaction.validateTransactionRequest(listOf(shared, implicit))
        val emptyOffers = TransactionData(shared.type, shared.payload, shared.protocol, shared.rawBytes, emptyList())
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.validateTransactionRequest(listOf(emptyOffers))
        }
    }

    // A disclosure that follows the KB-JWT appears once: two items sharing one would put its digest in
    // the response twice, and AP2's verifier rejects that ("Duplicate hash found") after approval.
    @Test
    fun itemsThatShareADisclosureAreRefusedTogether() = runTest {
        val a = transactionData(withDisclosures(selectivelyDisclosedMandate(), listOf(merchantDisclosure, expDisclosure)))
        val sharing = transactionData(
            DelegateTransaction.Payload.Ap2(
                mandates = listOf(DelegateTransaction.Mandate(disclosureOf(selectivelyDisclosedMandate()), selectivelyDisclosedMandate())),
                delegateDisclosures = listOf(merchantDisclosure, expDisclosure),
            )
        )
        DelegateTransaction.validateTransactionRequest(listOf(a))
        assertFailsWith<IllegalArgumentException> { DelegateTransaction.validateTransactionRequest(listOf(a, sharing)) }
    }

    private val agentKey = """{"jwk":{"kty":"EC","crv":"P-256","x":"wu7CCOUoXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXac733T-o","y":"YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY"}}"""

    // A `cnf` behind a digest is never shown by the parse-time check, which sees the unresolved
    // mandate. Signed anyway, the hop would be typed from the `cnf` in the clear, as the end of the
    // chain, which AP2's verifier rejects after the person approved.
    @Test
    fun aKeyBehindADigestIsRefusedBeforeConsent() = runTest {
        val cnfDisclosure = encode(JsonPrimitive("s3"), JsonPrimitive("cnf"), Json.parseToJsonElement(agentKey))
        val raw = Json.parseToJsonElement(
            """{"vct":"mandate.checkout.open.1","exp":1821496085,"_sd":["${digestOf(cnfDisclosure)}"]}"""
        ).jsonObject
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.requireShowable(withDisclosures(raw, listOf(cnfDisclosure)), null)
        }
        // The same key in the clear is shown and typed correctly, so it is fine.
        val inTheClear = Json.parseToJsonElement(
            """{"vct":"mandate.checkout.open.1","exp":1821496085,"cnf":$agentKey}"""
        ).jsonObject
        assertEquals(1, DelegateTransaction.requireShowable(withDisclosures(inTheClear, emptyList()), null).size)
    }

    // A key this wallet cannot show (a `kid`, an RSA key) is judged on the resolved mandate too.
    @Test
    fun aKeyThatCannotBeShownIsRefusedEvenWhenDisclosed() = runTest {
        val kidDisclosure = encode(JsonPrimitive("s4"), JsonPrimitive("cnf"), Json.parseToJsonElement("""{"kid":"agent-1"}"""))
        val raw = Json.parseToJsonElement(
            """{"vct":"mandate.checkout.open.1","exp":1821496085,"cnf":{"jwk":{"kty":"EC"}},"_sd":["${digestOf(kidDisclosure)}"]}"""
        ).jsonObject
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.requireShowable(withDisclosures(raw, listOf(kidDisclosure)), null)
        }
    }

    @Test
    fun topLevelArrayPlaceholderIsNotAMandate() = runTest {
        val disclosure = encode(JsonPrimitive("salt"), JsonObject(mandates[0] - "cnf"))
        val placeholder = JsonObject(mapOf("..." to JsonPrimitive(digestOf(disclosure))))
        assertFailsWith<IllegalArgumentException> {
            resolve(withDisclosures(placeholder, listOf(disclosure)))
        }
    }

    @Test
    fun directParserRejectsWrongTypeAndExcessiveDepth() {
        val json = DelegateTransaction.serializeOpenId4VpRequest(payload(), listOf("c"))
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.parseOpenId4VpRequest(json.replace("\"delegate\"", "\"wrong\""))
        }
        val nested = "[".repeat(102) + "0" + "]".repeat(102)
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.parseOpenId4VpRequest(json.dropLast(1) + ",\"nested\":$nested}")
        }
    }

    @Test
    fun checkoutRequiresValidBoundedContentAndUsesTheHopDigest() = runTest {
        val jwt = checkoutJwtOf(UCP_CHECKOUT_PAYLOAD)
        val sha384 = Crypto.digest(Algorithm.SHA384, jwt.encodeToByteString()).toBase64Url()
        val closed = JsonObject(mapOf(
            "vct" to JsonPrimitive("mandate.checkout.1"),
            "checkout_jwt" to JsonPrimitive(jwt),
            "checkout_hash" to JsonPrimitive(sha384),
        ))
        val valid = transactionData(single(closed), listOf(Algorithm.SHA384))
        assertEquals(1, DelegateTransaction.validateTransactionRequest(listOf(valid)).size)
        val deepJwt = checkoutJwtOf("""{"nested":${"[".repeat(102)}0${"]".repeat(102)}}""")
        val recursiveJwt = checkoutJwtOf("""{"nested":[{"checkout_jwt":"$jwt"}]}""")
        for (malformed in listOf(
            JsonObject(closed - "checkout_jwt"),
            JsonObject(closed - "checkout_hash"),
            JsonObject(closed + ("checkout_jwt" to JsonPrimitive(123))),
            JsonObject(closed + ("checkout_hash" to JsonPrimitive(""))),
            JsonObject(closed + ("checkout_hash" to JsonPrimitive(digestOf(jwt)))),
        ) + listOf(deepJwt, recursiveJwt, checkoutJwtOf("[]")).map { badJwt ->
            JsonObject(closed + mapOf(
                "checkout_jwt" to JsonPrimitive(badJwt),
                "checkout_hash" to JsonPrimitive(Crypto.digest(Algorithm.SHA384, badJwt.encodeToByteString()).toBase64Url()),
            ))
        }) {
            val item = TransactionData(
                DelegateTransaction, single(malformed), valid.protocol, valid.rawBytes, listOf(Algorithm.SHA384),
            )
            assertFailsWith<IllegalArgumentException> {
                DelegateTransaction.validateTransactionRequest(listOf(valid, item))
            }
            assertEquals(null, valid.payload.resolvedMandates)
            assertEquals(null, item.payload.resolvedMandates)
        }
    }

    @Test
    fun anInvertedPaymentAmountRangeIsRefusedBeforeConsent() = runTest {
        val content = Json.parseToJsonElement(
            """{"vct":"mandate.payment.open.1","constraints":[
                {"type":"payment.amount_range","currency":"USD","min":500,"max":100}]}"""
        ).jsonObject
        val item = transactionData(single(content))
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.validateTransactionRequest(listOf(item))
        }
        assertEquals(null, item.payload.resolvedMandates)
    }

    @Test
    fun validationRejectsSpoofingInDisclosedValuesAndCheckout() = runTest {
        val disclosure = encode(JsonPrimitive("salt"), JsonPrimitive("merchant"), JsonPrimitive("Shop\u202e"))
        val raw = JsonObject(mapOf(
            "exp" to JsonPrimitive(1821496085),
            "_sd" to JsonArray(listOf(JsonPrimitive(digestOf(disclosure)))),
        ))
        val item = transactionData(withDisclosures(raw, listOf(disclosure)))
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.validateTransactionRequest(listOf(item))
        }
        val checkout = checkoutJwtOf("""{"shop":"Retail\u200B"}""")
        val mandate = JsonObject(mapOf(
            "vct" to JsonPrimitive("mandate.checkout.1"),
            "checkout_jwt" to JsonPrimitive(checkout),
            "checkout_hash" to JsonPrimitive(digestOf(checkout)),
        ))
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.validateTransactionRequest(listOf(transactionData(single(mandate))))
        }
    }

    private fun checkoutJwtOf(payload: String) =
        "eyJhbGciOiJFUzI1NiJ9." + payload.encodeToByteString().toBase64Url() + ".c2lnbmF0dXJl"

    // The screen shows the decoded `checkout_jwt` but `checkout_hash` is what is signed, and AP2 defines
    // the hash as H(checkout_jwt): a mandate where they differ shows one cart and signs another.
    @Test
    fun aClosedCheckoutWhoseHashIsNotTheHashOfItsJwtIsRefused() = runTest {
        val jwt = checkoutJwtOf(UCP_CHECKOUT_PAYLOAD)
        fun closed(hash: String) = Json.parseToJsonElement(
            """{"vct":"mandate.checkout.1","checkout_jwt":"$jwt","checkout_hash":"$hash"}"""
        ).jsonObject
        assertEquals(1, DelegateTransaction.requireShowable(withDisclosures(closed(digestOf(jwt)), emptyList()), null).size)
        assertFailsWith<IllegalArgumentException> {
            DelegateTransaction.requireShowable(withDisclosures(closed("3WiKMabE8NRYJgveUbyAZ3pBqRfPrWwGDbOyvbO1eYA"), emptyList()), null)
        }
    }

    @Test
    // Delegate SD-JWT §5.1.4 keeps `_sd_alg` out of the Delegate Payload: a mandate carrying one
    // cannot be signed as asked, whatever it names — the hop's own `_sd_alg` names the algorithm
    // the response's digests are made with.
    fun anSdAlgIsRefused() = runTest {
        for (bad in listOf("\"md5\"", "5", "\"sha-256\"")) {
            val raw = Json.parseToJsonElement("""{"vct":"mandate.checkout.open.1","_sd_alg":$bad,"exp":1821496085}""").jsonObject
            assertFailsWith(IllegalArgumentException::class, bad) {
                DelegateTransaction.delegationFor(transactionData(withDisclosures(raw, emptyList()))).requireValid()
            }
        }
    }

    // A mandate with nothing to show would produce a blank approval.
    @Test
    fun aMandateThatCannotBeShownIsRefused() {
        val blank = Json.parseToJsonElement("""{"vct":"mandate.payment.open.1"}""").jsonObject
        val jsonString = """{"type":"delegate","format":"dSD-JWT","credential_ids":["c"],"delegate_payload_disclosure":"${disclosureOf(blank)}"}"""
        assertFailsWith(IllegalArgumentException::class) {
            DelegateTransaction.parseOpenId4VpRequest(jsonString)
        }
    }


    private val merchant =
        """{"id":"shop.example.com","name":"utopia","origin":"https://shop.example.com"}"""

    // RFC 9901 §4.2: an array disclosure, and an object property disclosure.
    private fun encode(vararg members: JsonElement) = JsonArray(members.toList()).toString().encodeToByteString().toBase64Url()

    private suspend fun digestOf(disclosure: String) =
        Crypto.digest(Algorithm.SHA256, disclosure.encodeToByteString()).toBase64Url()

    private val merchantDisclosure get() = encode(JsonPrimitive("s1"), Json.parseToJsonElement(merchant))
    private val expDisclosure = encode(JsonPrimitive("s2"), JsonPrimitive("exp"), JsonPrimitive(1821496085))

    private suspend fun selectivelyDisclosedMandate(): JsonObject = Json.parseToJsonElement(
        """{"vct":"mandate.checkout.open.1","_sd":["${digestOf(expDisclosure)}"],"constraints":[
             {"type":"checkout.allowed_merchants","allowed":[{"...":"${digestOf(merchantDisclosure)}"}]}]}"""
    ).jsonObject

    /** [DelegateTransaction.resolveMandates] under the algorithms a request names, SHA-256 when it names none. */
    private suspend fun resolve(payload: DelegateTransaction.Payload, hashAlgorithms: List<Algorithm>? = null) =
        DelegateTransaction.resolveMandates(payload, hashAlgorithms)

    private fun withDisclosures(raw: JsonObject, disclosures: List<String>) = DelegateTransaction.Payload.Ap2(
        mandates = listOf(DelegateTransaction.Mandate(disclosureOf(raw), raw)),
        delegateDisclosures = disclosures,
    )

    // Both decoders catch only IllegalArgumentException, so each malformed input must surface as one:
    // text that is not base64url, and base64url of text that is not JSON.
    @Test
    fun aMalformedMandateDisclosureIsRefused() {
        for (malformed in listOf("!!!", "bm90IGpzb24")) {
            val jsonString = """{"type":"delegate","format":"dSD-JWT","credential_ids":["c"],"delegate_payload_disclosure":"$malformed"}"""
            assertFailsWith(IllegalArgumentException::class, malformed) {
                DelegateTransaction.parseOpenId4VpRequest(jsonString)
            }
        }
    }

    @Test
    fun aMalformedDelegateDisclosureIsRefused() = runTest {
        for (malformed in listOf("!!!", "bm90IGpzb24")) {
            assertFailsWith(IllegalArgumentException::class, malformed) {
                resolve(
                    withDisclosures(selectivelyDisclosedMandate(), listOf(malformed))
                )
            }
        }
    }

    // The way a consent screen gets its summary resolves the terms behind digests; describing a
    // mandate's own content, the call it replaces, leaves them out without a word.
    @Test
    fun theSummaryFromTransactionDataIncludesTheDisclosedTerms() = runTest {
        val raw = selectivelyDisclosedMandate()
        val data = transactionData(withDisclosures(raw, listOf(merchantDisclosure, expDisclosure)))

        // The renderer reads the mandates validation resolved before the consent prompt.
        val validated = DelegateTransaction.validateTransactionRequest(listOf(data))
        val rows = DelegateMandateText.permissionSummary(validated).rows.associate { it.label to it.value }
        assertEquals("utopia", rows["At"])
        assertFalse(DelegateMandateText.describePermission(data.payload.mandates.map { it.content }).rows.any { it.label == "At" })
    }

    // What is signed is what is shown: terms behind digests are resolved from
    // `delegate_disclosures`, not displayed as the digests themselves.
    @Test
    fun selectivelyDisclosedTermsAreShown() = runTest {
        val raw = selectivelyDisclosedMandate()
        val shown = resolve(
            withDisclosures(raw, listOf(merchantDisclosure, expDisclosure))
        ).single()

        assertEquals(
            Json.parseToJsonElement(
                """{"vct":"mandate.checkout.open.1","constraints":[
                     {"type":"checkout.allowed_merchants","allowed":[$merchant]}],"exp":1821496085}"""
            ),
            shown
        )
        val rows = DelegateMandateText.describePermission(listOf(shown)).rows.associate { it.label to it.value }
        assertEquals("utopia", rows["At"])
        assertEquals("21 September 2027, 03:08:05 UTC", rows["Until"])
    }

    @Test
    fun shownMandatesResolvesEveryDelegateItem() = runTest {
        val raw = selectivelyDisclosedMandate()
        val jsonString = DelegateTransaction.serializeOpenId4VpRequest(
            withDisclosures(raw, listOf(merchantDisclosure, expDisclosure)), listOf("c")
        )
        val data = DelegateTransaction.parseJson(jsonString.encodeToByteString().toBase64Url().encodeToByteString())
        val shown = DelegateTransaction.resolveTransactionMandates(listOf(data, transactionData(payload(1))))
        assertEquals(2, shown.size)
        assertEquals(1821496085, shown[0]["exp"]!!.jsonPrimitive.long)
        assertEquals(mandates[1], shown[1])
    }

    // Delegate SD-JWT §7.1: the payload "MUST NOT contain any disclosures not provided in
    // delegate_disclosures". Anything that cannot be resolved one to one is refused.
    @Test
    fun disclosuresThatDoNotMatchAreRefused() = runTest {
        val raw = selectivelyDisclosedMandate()
        val twice = Json.parseToJsonElement(
            """{"vct":"mandate.checkout.open.1","constraints":[{"type":"checkout.allowed_merchants","allowed":[
                 {"...":"${digestOf(merchantDisclosure)}"},{"...":"${digestOf(merchantDisclosure)}"}]}]}"""
        ).jsonObject
        val wrongShape = Json.parseToJsonElement(
            """{"vct":"mandate.checkout.open.1","_sd":["${digestOf(merchantDisclosure)}"]}"""
        ).jsonObject
        for ((case, payload) in listOf(
            "a digest without its disclosure" to withDisclosures(raw, listOf(merchantDisclosure)),
            "a disclosure nothing refers to" to
                withDisclosures(raw, listOf(merchantDisclosure, expDisclosure, encode(JsonPrimitive("s3"), JsonPrimitive("x")))),
            "the same disclosure twice" to withDisclosures(raw, listOf(merchantDisclosure, expDisclosure, expDisclosure)),
            "a digest referenced twice" to withDisclosures(twice, listOf(merchantDisclosure)),
            "an array disclosure under _sd" to withDisclosures(wrongShape, listOf(merchantDisclosure)),
        )) {
            assertFailsWith(IllegalArgumentException::class, case) {
                resolve(payload)
            }
        }
    }
}
