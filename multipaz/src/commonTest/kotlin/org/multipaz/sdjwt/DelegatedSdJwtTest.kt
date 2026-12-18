package org.multipaz.sdjwt

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.SdJwtDelegation
import org.multipaz.documenttype.TransactionType
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.sdjwt.DisclosureMetadata.Companion.listOfArrayDisclosures
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.buildJwt
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Unit tests and executable examples for [DelegatedSdJwt] (`draft-ietf-oauth-delegate-sd-jwt`).
 *
 * ## Plain-English Guide: Mandates, Open vs. Closed Mandates, and Delegation Chains
 *
 * ### What is a "mandate"?
 * Imagine Erika has a digital payment card issued by her Bank (the root [SdJwt], bound to Erika's
 * phone via `cnf`). On its own, that card only proves *"Erika banks here"*. When Erika wants to
 * pay a store—or let an AI shopping assistant shop on her behalf—she creates a **mandate**: a
 * signed digital permission slip (represented as a JSON object in a delegation hop's
 * `delegate_payload` array) stapled onto her bank card that spells out *what* is authorized
 * (such as allowed merchants, maximum spend, a cart hash, and an expiration time).
 *
 * ### Closed vs. Open Mandates (and why they are different)
 * - **Closed mandate (`typ = "kb+sd-jwt"`, no `cnf` key):**
 *   Like writing and signing a check for a fixed $150.00 directly to a specific store (for
 *   example, `mandate.payment.1` or a final cart commitment `mandate.checkout.1`). Because a closed
 *   mandate does **not** name another party's key in `cnf`, authority stops right there—nobody can
 *   spend it elsewhere or pass it on to another agent.
 *
 * - **Open mandate (`typ = "kb-sd-jwt+kb"`, contains `cnf.jwk`):**
 *   Like Erika handing her AI Shopping Agent a bounded, time-limited power of attorney: *"You (the
 *   holder of key `cnf`) are allowed to buy on my behalf, but only at Demo Merchant or Other
 *   Merchant, and only until tomorrow."* Because an open mandate empowers a named delegate key,
 *   that delegate must later prove it actually possesses the corresponding private key before any
 *   merchant honors it—either by appending another `KB-SD-JWT` hop via [delegate] (for example,
 *   narrowing the open allowance into a closed cart checkout, or delegating further to a sub-agent)
 *   or by stamping a live Proof-of-Possession `KB-JWT` at checkout via [present].
 *
 * ### Why the distinction matters
 * If a merchant blindly accepted a raw open mandate without a fresh signature from the named
 * Agent, anyone who copied that permission slip off the network could impersonate Erika's Agent.
 * That is why [DelegatedSdJwt.verify] **rejects** un-bound open mandates by default
 * (`allowOpenDelegation = false`). A caller only sets `allowOpenDelegation = true` when it is
 * specifically expecting an unused allowance (for example, the Agent itself verifying the allowance
 * Erika's Wallet just granted to it over OpenID4VP).
 *
 * ## Compact Serialization Wire Formats
 *
 * - **`dSD-JWT`** (ends with `~`; no trailing Key Binding JWT):
 *   ```
 *   <root-sd-jwt>~~<kb-sd-jwt-1>~~...~~<kb-sd-jwt-n>~
 *   ```
 *   where each hop (`<sd-jwt>` or `<kb-sd-jwt>`) is `<JWS>~<D1>~...~<Dk>` and consecutive hops
 *   are separated by `~~` (an empty `~`-delimited component).
 *
 * - **`dSD-JWT+KB`** (no trailing `~`; ends with a terminal `KB-JWT`):
 *   ```
 *   <root-sd-jwt>~~<kb-sd-jwt-1>~~...~~<kb-sd-jwt-n>~<kb-jwt>
 *   ```
 *
 * ## Chain Integrity Invariants Checked at Every Hop
 *
 * 1. **Key binding across hops**: Hop `i` must be signed by the key in hop `i - 1`'s `cnf.jwk`
 *    (either top-level `cnf` or `delegate_payload[0].cnf` on the root SD-JWT).
 * 2. **Hash binding (`sd_hash` vs `issuer_jwt_hash`)**: Each `KB-SD-JWT` commits to the preceding
 *    hop using exactly one of `sd_hash` (locks all disclosures) or `issuer_jwt_hash` (commits only
 *    to the signed JWS so later delegates can redact disclosures via `filterRoot`/`filterDelegation`).
 * 3. **JOSE `typ` headers vs `cnf`**:
 *    - `"kb+sd-jwt"`: terminal hop carrying **no** `cnf` claim.
 *    - `"kb-sd-jwt+kb"`: open/intermediate hop carrying **at least one** un-disclosed `cnf` claim
 *      inside `delegate_payload` (requires either another hop, a trailing `"kb+jwt"`, or
 *      `allowOpenDelegation = true`).
 *    - `"kb+sd-jwt+kb"`: legacy `-00` alias for `"kb-sd-jwt+kb"` used by AP2 Python SDK v0.2.
 */
class DelegatedSdJwtTest {

    private object TestTransactionType : TransactionType<String>(
        displayName = "Test Transaction",
        identifier = "org.example.test",
    )

    private object IsoTestTransactionType : TransactionType<String>(
        displayName = "ISO Test Transaction",
        identifier = "org.example.iso_tx",
    ) {
        override suspend fun verifySdJwtResponse(
            transactionData: TransactionData<String>,
            responseClaims: Map<String, JsonElement>,
        ) {
            if (responseClaims["doc_request_id"] != JsonPrimitive(0)) {
                throw IllegalStateException(
                    "Missing or invalid 'doc_request_id' in ISO 18013-5 transaction response"
                )
            }
            if (responseClaims["confirmation"] != JsonPrimitive(transactionData.payload)) {
                throw IllegalStateException("Transaction confirmation mismatch")
            }
        }
    }

    private data class KeyPairWithCert(
        val privateKey: EcPrivateKey,
        val asymmetricKey: AsymmetricKey,
    )

    private data class TestActors(
        val now: Instant,
        val issuer: KeyPairWithCert,
        val holderKey: EcPrivateKey,
        val agentKey: EcPrivateKey,
        val subAgentKey: EcPrivateKey,
        val untrustedKey: EcPrivateKey,
        val rootCredential: SdJwt,
    )

    companion object {
        private val FIXED_TIME = Instant.fromEpochSeconds(1_750_000_000L)

        @OptIn(ExperimentalSerializationApi::class)
        private val prettyJson = Json {
            prettyPrint = true
            prettyPrintIndent = "  "
        }
    }

    // ── Visualization & Fixture Helpers ──────────────────────────────────

    private fun decodedDisclosures(disclosures: List<String>): List<JsonArray> =
        disclosures.map { disc ->
            Json.decodeFromString(JsonArray.serializer(), disc.fromBase64Url().decodeToString())
        }

    private fun prettyPrintDisclosures(disclosures: List<String>): String =
        prettyJson.encodeToString(decodedDisclosures(disclosures))

    private fun jwkCoords(key: EcPrivateKey): Pair<String, String> {
        val ecPub = key.publicKey as EcPublicKeyDoubleCoordinate
        return ecPub.x.toBase64Url() to ecPub.y.toBase64Url()
    }

    private suspend fun createCertifiedIssuerKey(now: Instant = FIXED_TIME): KeyPairWithCert {
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        val cert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(priv, Algorithm.ES256),
            subject = X500Name.fromName("CN=Test Issuer,C=US"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
            issuerAltNameUrl = "https://issuer.example.com",
            crlUrl = "https://issuer.example.com/crl",
        )
        return KeyPairWithCert(
            privateKey = priv,
            asymmetricKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(cert)), priv),
        )
    }

    private suspend fun issueUserCredential(
        issuer: KeyPairWithCert,
        holderKey: EcPrivateKey,
        now: Instant = FIXED_TIME,
        claims: JsonObject = buildJsonObject {
            put("given_name", "Erika")
            put("card_last_four", "4444")
        },
        digestAlgorithm: Algorithm = Algorithm.SHA256,
        random: Random = Random(1),
    ): SdJwt = SdJwt.create(
        issuerKey = issuer.asymmetricKey,
        kbKey = holderKey.publicKey,
        claims = claims,
        nonSdClaims = buildJsonObject {
            put("iss", "https://issuer.example.com")
            put("vct", "com.emvco.dpc")
        },
        digestAlgorithm = digestAlgorithm,
        random = random,
        creationTime = now - 10.seconds,
    )

    private suspend fun createActors(now: Instant = FIXED_TIME): TestActors {
        val issuer = createCertifiedIssuerKey(now)
        val holderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val agentKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val subAgentKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val untrustedKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCredential = issueUserCredential(issuer, holderKey, now)
        return TestActors(
            now = now,
            issuer = issuer,
            holderKey = holderKey,
            agentKey = agentKey,
            subAgentKey = subAgentKey,
            untrustedKey = untrustedKey,
            rootCredential = rootCredential,
        )
    }

    /**
     * Builds an **open** checkout mandate—a 24-hour signed spending allowance naming [agentKey]
     * in `cnf.jwk` and limiting purchases to Demo Merchant or Other Merchant. Because it contains
     * `cnf`, [agentKey] can later turn this allowance into a closed checkout via `delegate()`, pass
     * authority onward, or prove possession directly via `present()`.
     */
    private suspend fun openCheckoutMandate(
        agentKey: EcPrivateKey,
        now: Instant = FIXED_TIME,
    ): JsonObject {
        val agentJwk = agentKey.publicKey.toJwk()
        return buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            putJsonObject("cnf") {
                put("jwk", agentJwk)
            }
            put("iat", now.epochSeconds)
            put("exp", (now + 1.days).epochSeconds)
            putJsonArray("constraints") {
                add(buildJsonObject {
                    put("type", "checkout.allowed_merchants")
                    putJsonArray("allowed") {
                        add(buildJsonObject {
                            put("id", "merchant_1")
                            put("name", "Demo Merchant")
                        })
                        add(buildJsonObject {
                            put("id", "merchant_2")
                            put("name", "Other Merchant")
                        })
                    }
                })
            }
        }
    }

    /**
     * Builds a **closed** payment mandate—like a filled-out check authorizing one concrete
     * $150.00 USD payment (`tx-123`). Because it contains no `cnf` key, authority stops here and
     * the hop receives `typ = "kb+sd-jwt"`.
     */
    private fun closedPaymentMandate(amount: Int = 15000): JsonObject = buildJsonObject {
        put("vct", "mandate.payment.1")
        put("transaction_id", "tx-123")
        putJsonObject("payment_amount") {
            put("amount", amount)
            put("currency", "USD")
        }
    }

    /**
     * Builds a **closed** checkout commitment locking in a single concrete shopping cart
     * (`checkout_hash = "abc123"`). With no `cnf` key, it terminates the delegation chain rather
     * than creating a reusable allowance.
     */
    private fun closedCheckoutMandate(): JsonObject = buildJsonObject {
        put("vct", "mandate.checkout.1")
        put("checkout_hash", "abc123")
    }

    private fun arrayDisclosure(obj: JsonObject, salt: String = "salt-0123456789abcdef"): String =
        JsonArray(listOf(JsonPrimitive(salt), obj)).toString().encodeToByteString().toBase64Url()

    private fun objectDisclosure(
        name: String,
        value: JsonObject,
        salt: String = "salt-obj-1234567890ab",
    ): String = JsonArray(listOf(JsonPrimitive(salt), JsonPrimitive(name), value))
        .toString().encodeToByteString().toBase64Url()

    private suspend fun digestOf(str: String, algorithm: Algorithm = Algorithm.SHA256): String =
        Crypto.digest(algorithm, str.encodeToByteString()).toBase64Url()

    /**
     * Builds a raw (potentially invalid or tampered) `KB-SD-JWT` compact JWS for adversarial tests,
     * allowing each negative test to alter only the exact header/claim field under test.
     */
    private suspend fun buildRawKbSdJwt(
        type: String,
        signingKey: EcPrivateKey,
        precedingCompactSerialization: String? = null,
        sdHashOverride: String? = null,
        issuerJwtHashOverride: String? = null,
        nonce: String = "n",
        audience: String = "a",
        creationTime: Instant = FIXED_TIME,
        digestAlgorithm: Algorithm? = Algorithm.SHA256,
        delegatePayloadElements: List<JsonElement>? = null,
    ): String {
        val computedSdHash = if (sdHashOverride == null && issuerJwtHashOverride == null &&
            precedingCompactSerialization != null
        ) {
            digestOf(precedingCompactSerialization)
        } else {
            null
        }
        return buildJwt(
            type = type,
            key = AsymmetricKey.anonymous(signingKey, Algorithm.ES256),
            creationTime = creationTime,
        ) {
            put("nonce", nonce)
            put("aud", audience)
            (sdHashOverride ?: computedSdHash)?.let { put("sd_hash", it) }
            issuerJwtHashOverride?.let { put("issuer_jwt_hash", it) }
            digestAlgorithm?.let { put("_sd_alg", it.hashAlgorithmName) }
            delegatePayloadElements?.let { put("delegate_payload", JsonArray(it)) }
        }
    }

    private inline fun <reified T : Throwable> assertFailsWithMessage(
        expectedMessagePart: String,
        block: () -> Unit,
    ): T {
        val error = assertFailsWith<T>(block = block)
        val actual = error.message ?: ""
        assertTrue(
            actual.contains(expectedMessagePart),
            "Expected error message containing '$expectedMessagePart', got: '$actual'",
        )
        return error
    }

    // =====================================================================
    // Section 1: Core Delegation Flows
    // =====================================================================

    /**
     * **ELI5 — Erika pays $150 directly using a closed mandate (like signing a one-off check):**
     *
     * Erika's Bank has given her a digital payment card bound to her phone. Now she wants to pay
     * a specific merchant $150.00 USD directly, without giving any AI shopping assistant ongoing
     * permission to buy on her behalf.
     *
     * She staples a **closed** payment mandate onto her card. Because no other party's key (`cnf`)
     * is named inside it, authority stops right here (`typ = "kb+sd-jwt"`). Nobody can re-spend or
     * re-delegate this slip; the Verifier checks the Bank's signature, Erika's signature, and the
     * exact wire structure (`~~` boundary, headers, bodies, and decoded disclosures).
     */
    @Test
    fun singleHopTerminalDelegation() = runTest {
        // Flow:
        //   [Issuer] ──(root SD-JWT, cnf=Holder)──▶ [Holder]
        //   [Holder] ──(KB-SD-JWT, typ="kb+sd-jwt", closed payment mandate)──▶ [Verifier]
        val actors = createActors()

        // Step 1: Holder delegates a closed mandate (no downstream `cnf`).
        // Because no `delegatePayloads` item has `cnf`, `typ` automatically becomes `"kb+sd-jwt"`.
        val mandate = closedPaymentMandate()
        val delegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "nonce-1",
            audience = "https://verifier.example.org",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate)),
            creationTime = actors.now,
            random = Random(2),
        )

        // Step 2: Inspect the wire format: `<root-sd-jwt>~~<kb-sd-jwt>~`
        assertFalse(delegated.keyBound)
        assertNull(delegated.keyBinding)
        assertEquals(1, delegated.delegations.size)
        val hop = delegated.delegations[0]
        assertEquals(
            "${actors.rootCredential.compactSerialization}~${hop.compactSerialization}",
            delegated.compactSerialization,
        )
        assertTrue(delegated.compactSerialization.endsWith("~"))

        // Inspect KB-SD-JWT header (`typ = "kb+sd-jwt"`) and body (`sd_hash` + `delegate_payload`)
        assertEquals(
            """
                {
                  "typ": "kb+sd-jwt",
                  "alg": "ES256"
                }
            """.trimIndent(),
            prettyJson.encodeToString(hop.jwtHeader),
        )
        val expectedSdHash = digestOf(actors.rootCredential.compactSerialization)
        val expectedMandateDigest = digestOf(hop.disclosures.single())
        assertEquals(
            """
                {
                  "iat": ${actors.now.epochSeconds},
                  "nonce": "nonce-1",
                  "aud": "https://verifier.example.org",
                  "sd_hash": "$expectedSdHash",
                  "_sd_alg": "sha-256",
                  "delegate_payload": [
                    {
                      "...": "$expectedMandateDigest"
                    }
                  ]
                }
            """.trimIndent(),
            prettyJson.encodeToString(hop.jwtBody),
        )

        // Inspect the generated RFC 9901 array-element disclosure: `[salt, mandate]`
        val decodedHopDisclosures = decodedDisclosures(hop.disclosures)
        assertEquals(1, decodedHopDisclosures.size)
        assertEquals(2, decodedHopDisclosures[0].size)
        assertEquals(mandate, decodedHopDisclosures[0][1].jsonObject)

        // Step 3: Verifier re-parses from compact serialization and verifies the full chain.
        val reparsed = DelegatedSdJwt.fromCompactSerialization(delegated.compactSerialization)
        val verified = reparsed.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "nonce-1" },
            checkAudience = { it == "https://verifier.example.org" },
            checkCreationTime = { it == actors.now },
        )

        val (holderX, holderY) = jwkCoords(actors.holderKey)
        assertEquals(
            """
                {
                  "iat": ${(actors.now - 10.seconds).epochSeconds},
                  "iss": "https://issuer.example.com",
                  "vct": "com.emvco.dpc",
                  "cnf": {
                    "jwk": {
                      "crv": "P-256",
                      "kty": "EC",
                      "x": "$holderX",
                      "y": "$holderY"
                    }
                  },
                  "given_name": "Erika",
                  "card_last_four": "4444"
                }
            """.trimIndent(),
            prettyJson.encodeToString(verified.rootPayload),
        )
        assertNull(verified.keyBindingBody)
        assertEquals(
            """
                [
                  {
                    "vct": "mandate.payment.1",
                    "transaction_id": "tx-123",
                    "payment_amount": {
                      "amount": 15000,
                      "currency": "USD"
                    }
                  }
                ]
            """.trimIndent(),
            prettyJson.encodeToString(verified.finalDelegatePayloads),
        )
    }

    /**
     * **ELI5 — The permission slip is signed the way the store asked for it:**
     *
     * A verifier's `kb-jwt_alg_values` may name a JOSE algorithm by its generic name — `EdDSA`
     * rather than `Ed25519`, say. `delegate()` takes the selected name and carries it into the
     * `KB-SD-JWT` header the way `present()` carries it into a KB-JWT, so a delegation meets the
     * same allowlist an ordinary presentation does. A name the signing key cannot produce is
     * refused before anything is signed. Not every platform supports the Ed25519 curve, so that
     * half of the test runs only where `Crypto.supportedCurves` says the platform does; the
     * P-256 half, which every platform can run, exercises the parameter the same way.
     */
    @Test
    fun delegateHonorsKbJwtAlgorithmHeader() = runTest {
        val actors = createActors()
        val mandate = closedPaymentMandate()

        // Every platform exercises the parameter: a P-256 hop carries the name a verifier's
        // `kb-jwt_alg_values` selected and refuses a name the key cannot produce. A P-256 key
        // has no other name, so the override cannot show itself here — the Ed25519 half below,
        // where it can, is guarded by the curves the platform supports.
        val delegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "nonce-1",
            audience = "https://verifier.example.org",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate)),
            kbJwtAlgorithmHeader = "ES256",
            creationTime = actors.now,
            random = Random(2),
        )
        assertEquals(
            "ES256",
            delegated.delegations[0].jwtHeader["alg"]?.jsonPrimitive?.content,
        )

        val es384Error = assertFailsWith<IllegalArgumentException> {
            actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "nonce-1",
                audience = "https://verifier.example.org",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate)),
                kbJwtAlgorithmHeader = "ES384",
                creationTime = actors.now,
                random = Random(2),
            )
        }
        assertTrue(
            es384Error.message!!.contains("incompatible with signing key"),
            es384Error.message,
        )

        // An Ed25519 key names itself "Ed25519" by default, so only the override can put
        // the generic "EdDSA" into the hop's header. The platform may not support the curve.
        if (EcCurve.ED25519 in Crypto.supportedCurves) {
            val holderKey = Crypto.createEcPrivateKey(EcCurve.ED25519)
            val rootCredential = issueUserCredential(actors.issuer, holderKey, actors.now)

            val edDelegated = rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(holderKey, Algorithm.ED25519),
                nonce = "nonce-1",
                audience = "https://verifier.example.org",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate)),
                kbJwtAlgorithmHeader = "EdDSA",
                creationTime = actors.now,
                random = Random(2),
            )
            assertEquals(
                "EdDSA",
                edDelegated.delegations[0].jwtHeader["alg"]?.jsonPrimitive?.content,
            )

            val ed448Error = assertFailsWith<IllegalArgumentException> {
                rootCredential.delegate(
                    signingKey = AsymmetricKey.anonymous(holderKey, Algorithm.ED25519),
                    nonce = "nonce-1",
                    audience = "https://verifier.example.org",
                    delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate)),
                    kbJwtAlgorithmHeader = "Ed448",
                    creationTime = actors.now,
                    random = Random(2),
                )
            }
            assertTrue(
                ed448Error.message!!.contains("incompatible with signing key"),
                ed448Error.message,
            )
        }
    }

    /**
     * **ELI5 — Erika gives her Agent a store-limited allowance, then the Agent checks out:**
     *
     * Instead of buying immediately, Erika hands her AI Shopping Agent an **open** mandate saying:
     * *"You (holder of `agentKey`) may buy for me, limited to Demo Merchant or Other Merchant for
     * the next 24 hours."* Think of this as handing the assistant a signed permission slip with its
     * name on it—nobody else can use it, and even the assistant still has to prove its identity at
     * the cash register.
     *
     * At checkout, the Agent calls `present()` to attach a fresh Key Binding JWT (`kb+jwt`) signed
     * with `agentKey` for this specific merchant, nonce, and timestamp. That final live signature
     * produces a `dSD-JWT+KB` token that the Merchant accepts with default strict verification.
     */
    @Test
    fun singleHopDelegationWithFinalKeyBinding() = runTest {
        // Flow (dSD-JWT+KB):
        //   [Issuer] ──(root SD-JWT, cnf=Holder)──▶ [Holder]
        //   [Holder] ──(KB-SD-JWT, typ="kb-sd-jwt+kb", mandate w/ cnf=Agent)──▶ [Agent]
        //   [Agent]  ──(appends KB-JWT, typ="kb+jwt", signed by agentKey)──▶ [Merchant]
        val actors = createActors()

        // Step 1: Holder issues an open mandate delegating to Agent (`typ = "kb-sd-jwt+kb"`).
        val delegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "delegation-nonce",
            audience = "https://agent.example.org",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now - 5.seconds,
        )

        // Step 2: Agent attaches terminal Key Binding JWT via `present()` -> `dSD-JWT+KB`.
        val presented = delegated.present(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "merchant-nonce",
            audience = "https://merchant.example.org",
            creationTime = actors.now,
        )

        // `dSD-JWT+KB` ends directly with `<kb-jwt>` (no trailing `~`) and sets `keyBound = true`.
        assertTrue(presented.keyBound)
        assertNotNull(presented.keyBinding)
        assertFalse(presented.compactSerialization.endsWith("~"))

        // Step 3: Merchant verifies with default settings (`allowOpenDelegation = false` accepts
        // `dSD-JWT+KB` because the final delegate has proven possession via the trailing `KB-JWT`).
        val reparsed = DelegatedSdJwt.fromCompactSerialization(presented.compactSerialization)
        assertTrue(reparsed.keyBound)
        val verified = reparsed.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "merchant-nonce" },
            checkAudience = { it == "https://merchant.example.org" },
            checkCreationTime = { it == actors.now },
        )

        val expectedFinalKbSdHash = digestOf(delegated.delegations.single().compactSerialization)
        assertEquals(
            """
                {
                  "iat": ${actors.now.epochSeconds},
                  "nonce": "merchant-nonce",
                  "aud": "https://merchant.example.org",
                  "sd_hash": "$expectedFinalKbSdHash"
                }
            """.trimIndent(),
            prettyJson.encodeToString(verified.keyBindingBody!!),
        )
        val (agentX, agentY) = jwkCoords(actors.agentKey)
        assertEquals(
            """
                [
                  {
                    "vct": "mandate.checkout.open.1",
                    "cnf": {
                      "jwk": {
                        "crv": "P-256",
                        "kty": "EC",
                        "x": "$agentX",
                        "y": "$agentY"
                      }
                    },
                    "iat": ${actors.now.epochSeconds},
                    "exp": ${(actors.now + 1.days).epochSeconds},
                    "constraints": [
                      {
                        "type": "checkout.allowed_merchants",
                        "allowed": [
                          {
                            "id": "merchant_1",
                            "name": "Demo Merchant"
                          },
                          {
                            "id": "merchant_2",
                            "name": "Other Merchant"
                          }
                        ]
                      }
                    ]
                  }
                ]
            """.trimIndent(),
            prettyJson.encodeToString(verified.finalDelegatePayloads),
        )
    }

    /**
     * **ELI5 — Classic two-step AI shopping trip (Wallet → Agent → Merchant):**
     *
     * Step 1: Erika's Agent asks her Wallet over OpenID4VP for permission to shop, showing exact
     * consent details on her phone. Her Wallet signs hop 0: an **open** allowance naming the
     * Agent's key (`cnf`), restricted to Demo Merchant or Other Merchant, and stamped with the
     * consent hash (`transaction_data_hashes`).
     *
     * Step 2: Now the Agent can browse those stores, build an actual shopping cart (`abc123`), and
     * complete checkout by signing hop 1—a **closed** checkout mandate sent to the Merchant. The
     * Merchant verifies the whole Bank → Erika → Agent chain, without needing the private
     * Wallet-to-Agent `transaction_data` from step 1.
     */
    @Test
    fun twoHopAp2ChainWalletToAgentToMerchant() = runTest {
        // Flow (AP2 2-hop checkout):
        //   [Issuer] ──(root, cnf=Holder)──▶ [Wallet/Holder]
        //   [Wallet] ──(hop 0, OpenID4VP transaction_data_hashes, cnf=Agent)──▶ [Agent]
        //   [Agent]  ──(hop 1, closed checkout mandate, no cnf)──▶ [Merchant]
        val actors = createActors()

        val walletTx = TransactionData(
            type = TestTransactionType,
            payload = "delegate",
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"delegate"}""".encodeToByteArray()),
        )
        val walletTxHash = walletTx.computeHash(Algorithm.SHA256).toBase64Url()

        // Step 1: Wallet delegates to Agent inside an OpenID4VP transaction-data exchange.
        val hop0 = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "wallet-nonce",
            audience = "https://agent.example.org",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now - 5.seconds,
        ) {
            putJsonArray("transaction_data_hashes") { add(walletTxHash) }
        }

        // Step 2: Agent fulfills checkout by chaining hop 1 (closed mandate, signed by `agentKey`).
        val twoHop = hop0.delegate(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "merchant-nonce",
            audience = "https://merchant.example.org",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedCheckoutMandate())),
            creationTime = actors.now,
        )

        assertEquals(2, twoHop.delegations.size)
        assertFalse(twoHop.keyBound)

        // Step 3: Merchant verifies with `transactionData = emptyList()` because transaction data
        // and freshness (`nonce`, `aud`, `iat`) apply only to the terminal presentation hop.
        // Hop 0's OpenID4VP `transaction_data_hashes` must NOT cause a spurious failure at hop 1.
        val verified = DelegatedSdJwt.fromCompactSerialization(twoHop.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "merchant-nonce" },
            checkAudience = { it == "https://merchant.example.org" },
            checkCreationTime = { it == actors.now },
        )

        assertEquals(2, verified.delegations.size)
        assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT_KB, verified.delegations[0].type)
        assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT, verified.delegations[1].type)
        assertEquals(
            """
                [
                  {
                    "vct": "mandate.checkout.1",
                    "checkout_hash": "abc123"
                  }
                ]
            """.trimIndent(),
            prettyJson.encodeToString(verified.finalDelegatePayloads),
        )
    }

    /**
     * **ELI5 — Multi-level delegation through a helper Sub-Agent:**
     *
     * Suppose Erika authorizes her main Shopping Agent (`hop 0`), who in turn outsources a
     * specialized booking or fulfillment task to a Sub-Agent (`hop 1` naming `subAgentKey` in `cnf`).
     * The Sub-Agent can chain another hop (`hop 2`), narrowing or carrying forward its permission.
     *
     * Because the final hop is still an open mandate naming `subAgentKey`, the Sub-Agent proves
     * at the Merchant's register that it truly holds `subAgentKey` by stamping a trailing `kb+jwt`
     * via `present()`. The verifier validates every signature and binding link across all 3 hops.
     */
    @Test
    fun threeHopChainWithSubAgentAndFinalKeyBinding() = runTest {
        // Flow (3 hops + trailing KB-JWT):
        //   [Root (Holder)] ─▶ [Hop 0: Agent] ─▶ [Hop 1: SubAgent] ─▶ [Hop 2: SubAgent] ─▶ [KB-JWT]
        val actors = createActors()

        val hop0 = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "wallet-nonce",
            audience = "https://agent.example.org",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now - 5.seconds,
        )

        val subAgentJwk = actors.subAgentKey.publicKey.toJwk()
        val subAgentOpen = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            putJsonObject("cnf") { put("jwk", subAgentJwk) }
        }
        val finalHopOpen = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            putJsonObject("cnf") { put("jwk", subAgentJwk) }
        }

        val threeHop = hop0
            .delegate(
                signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
                nonce = "sub-nonce",
                audience = "https://subagent.example.org",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(subAgentOpen)),
                creationTime = actors.now - 2.seconds,
            )
            .delegate(
                signingKey = AsymmetricKey.anonymous(actors.subAgentKey, Algorithm.ES256),
                nonce = "final-hop-nonce",
                audience = "https://merchant.example.org",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(finalHopOpen)),
                creationTime = actors.now - 1.seconds,
            )
            .present(
                signingKey = AsymmetricKey.anonymous(actors.subAgentKey, Algorithm.ES256),
                nonce = "kb-nonce",
                audience = "https://merchant.example.org",
                creationTime = actors.now,
            )

        assertEquals(3, threeHop.delegations.size)
        assertTrue(threeHop.keyBound)

        val verified = DelegatedSdJwt.fromCompactSerialization(threeHop.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "kb-nonce" },
            checkAudience = { it == "https://merchant.example.org" },
            checkCreationTime = { it == actors.now },
        )

        assertEquals(3, verified.delegations.size)
        assertEquals("kb-nonce", verified.keyBindingBody!!["nonce"]!!.jsonPrimitive.content)
    }

    // =====================================================================
    // Section 2: OpenID4VP Open Delegation, Multi-Mandate & Selective Disclosure
    // =====================================================================

    /**
     * **ELI5 — Agent verifies the unused allowance Erika's Wallet just handed over:**
     *
     * When Erika approves a delegation prompt inside OpenID4VP, her Wallet hashes the exact terms
     * shown on screen into `transaction_data_hashes` inside hop 0's open mandate and sends it back
     * to her Agent.
     *
     * At this moment the Agent hasn't gone to a store yet, so there is no trailing `KB-JWT` from
     * the Agent. The Agent verifies Erika's grant by intentionally setting `allowOpenDelegation =
     * true`—confirming it really came from Erika's Bank card and covers the SHA-256 or SHA-384
     * OpenID4VP consent terms.
     */
    @Test
    fun openDelegationWithOpenId4VpTransactionDataHashes() = runTest {
        // Flow: Wallet responds to an Agent's OpenID4VP request with `transaction_data_hashes`.
        // Note: There is no KB-JWT yet because the Agent itself asked for this open mandate; the
        // Agent verifies using `allowOpenDelegation = true`.
        val actors = createActors()

        val txDataSha256 = TransactionData(
            type = TestTransactionType,
            payload = "delegate",
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"delegate"}""".encodeToByteArray()),
            hashAlgorithms = listOf(Algorithm.SHA256),
        )
        val txDataSha384 = TransactionData(
            type = TestTransactionType,
            payload = "delegate",
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"delegate"}""".encodeToByteArray()),
            hashAlgorithms = listOf(Algorithm.SHA384),
        )

        for ((alg, txData) in listOf(Algorithm.SHA256 to txDataSha256, Algorithm.SHA384 to txDataSha384)) {
            val hash = txData.computeHash(alg).toBase64Url()
            val delegated = actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "nonce-tx",
                audience = "https://agent.example.org",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
                digestAlgorithm = alg,
                creationTime = actors.now,
            ) {
                put("transaction_data_hashes_alg", alg.hashAlgorithmName)
                putJsonArray("transaction_data_hashes") { add(hash) }
            }

            assertEquals(
                DelegatedSdJwt.TYPE_KB_SD_JWT_KB,
                delegated.delegations[0].jwtHeader["typ"]!!.jsonPrimitive.content,
            )

            val verified = DelegatedSdJwt.fromCompactSerialization(delegated.compactSerialization).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "nonce-tx" },
                checkAudience = { it == "https://agent.example.org" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(txData),
                allowOpenDelegation = true,
            )
            assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT_KB, verified.delegations[0].type)
            assertEquals(1, verified.finalDelegatePayloads.size)
        }
    }

    /**
     * **ELI5 — Using ISO 18013-5 proximity transaction receipts instead of OpenID4VP hashes:**
     *
     * Over OpenID4VP, wallets confirm `transaction_data` by signing hashes (`transaction_data_hashes`).
     * Over ISO/IEC 18013-5 (in-person proximity readers), verifiers send CBOR transaction data and
     * instead check per-transaction response objects placed directly under each transaction type's
     * `kbJwtResponseClaimName` (alongside `doc_request_id`).
     *
     * `DelegatedSdJwt` supports ISO 18013-5 transaction data uniformly on **both** terminal shapes:
     * 1. A **closed** `dSD-JWT` (`typ = "kb+sd-jwt"`), where the response claim lives in the terminal
     *    `KB-SD-JWT` body.
     * 2. A **key-bound** `dSD-JWT+KB` (`typ = "kb+jwt"`), where the Agent stamps the response claim in
     *    its trailing `KB-JWT` body via `present()`.
     */
    @Test
    fun iso18013TransactionDataForDelegatedSdJwtAndKeyBound() = runTest {
        val actors = createActors()
        val isoTx = TransactionData(
            type = IsoTestTransactionType,
            payload = "approve-150",
            protocol = TransactionProtocol.ISO_18013_5,
            rawBytes = ByteString("""{"type":"org.example.iso_tx"}""".encodeToByteArray()),
        )

        // 1. Closed dSD-JWT (`KB-SD-JWT` body carries ISO 18013-5 response claim)
        val closedWithIsoTx = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-iso-1",
            audience = "aud-iso-1",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        ) {
            putJsonObject(IsoTestTransactionType.kbJwtResponseClaimName) {
                put("doc_request_id", 0)
                put("confirmation", "approve-150")
            }
        }
        val verifiedClosed = DelegatedSdJwt.fromCompactSerialization(closedWithIsoTx.compactSerialization)
            .verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-iso-1" },
                checkAudience = { it == "aud-iso-1" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        assertEquals(1, verifiedClosed.finalDelegatePayloads.size)

        // 2. Key-bound dSD-JWT+KB (`KB-JWT` body carries ISO 18013-5 response claim)
        val openDelegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-iso-open",
            audience = "aud-iso-open",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now - 5.seconds,
        )
        val keyBoundWithIsoTx = openDelegated.present(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "n-iso-2",
            audience = "aud-iso-2",
            creationTime = actors.now,
        ) {
            putJsonObject(IsoTestTransactionType.kbJwtResponseClaimName) {
                put("doc_request_id", 0)
                put("confirmation", "approve-150")
            }
        }
        val verifiedKeyBound = DelegatedSdJwt.fromCompactSerialization(keyBoundWithIsoTx.compactSerialization)
            .verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-iso-2" },
                checkAudience = { it == "aud-iso-2" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        assertNotNull(verifiedKeyBound.keyBindingBody)
    }

    /**
     * **ELI5 — Sending two permission slips together in a single tap:**
     *
     * In AP2 Wallet-to-Agent responses, one envelope can hold multiple mandates at once—for
     * example, both an **open** checkout allowance (empowering the Agent's `cnf` key at approved
     * stores) AND a **closed** $150 payment mandate.
     *
     * Because at least one slip grants ongoing authority to the Agent (`cnf`), the envelope is
     * typed `"kb-sd-jwt+kb"`. When the Agent inspects this multi-mandate response directly before
     * taking action, it passes `allowOpenDelegation = true` and `allowMultipleDelegatePayloads =
     * true` so both mandates are unpacked and verified together.
     */
    @Test
    fun multiMandateOpenDelegationCheckoutAndPayment() = runTest {
        // AP2 Wallet-to-Agent responses can return both an open checkout mandate (with `cnf=Agent`)
        // and a closed payment mandate in one hop's `delegate_payload` array.
        // Because at least one item has `cnf`, `typ` is `"kb-sd-jwt+kb"`, and verifying it directly
        // requires `allowOpenDelegation = true` and `allowMultipleDelegatePayloads = true`.
        val actors = createActors()

        val delegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "ap2-nonce",
            audience = "origin:https://agent.example.org",
            delegatePayloads = listOf(
                DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey)),
                DelegatePayload.fromJsonObject(closedPaymentMandate()),
            ),
            creationTime = actors.now,
        )

        assertEquals(
            DelegatedSdJwt.TYPE_KB_SD_JWT_KB,
            delegated.delegations[0].jwtHeader["typ"]!!.jsonPrimitive.content,
        )

        val verified = DelegatedSdJwt.fromCompactSerialization(delegated.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "ap2-nonce" },
            checkAudience = { it == "origin:https://agent.example.org" },
            checkCreationTime = { it == actors.now },
            allowOpenDelegation = true,
            allowMultipleDelegatePayloads = true,
        )

        assertEquals(2, verified.finalDelegatePayloads.size)
        assertEquals(
            "mandate.checkout.open.1",
            verified.finalDelegatePayloads[0]["vct"]!!.jsonPrimitive.content,
        )
        assertEquals(
            "mandate.payment.1",
            verified.finalDelegatePayloads[1]["vct"]!!.jsonPrimitive.content,
        )
    }

    /**
     * **ELI5 — Cutting out private details before visiting one specific store:**
     *
     * Imagine Erika authorized her Agent to shop at *Selected Shop* OR *Hidden Competitor*, and
     * also tucked in a separate payment slip. When the Agent visits *Selected Shop*, it shouldn't
     * leak where else Erika considered buying or expose unrelated mandates.
     *
     * Before appending hop 1 to *Selected Shop*, the Agent calls `filterDelegation()` to drop the
     * extra payment mandate and black out *Hidden Competitor*—leaving only *Selected Shop*'s
     * disclosure on the wire. It then signs hop 1 cleanly; *Selected Shop* verifies the whole chain
     * and sees only *Selected Shop*.
     */
    @Test
    fun filterDelegationHidesUnselectedMandateAndMerchantBeforeChaining() = runTest {
        // Privacy walkthrough:
        //   1. Wallet authorizes 2 mandates: `[0] open checkout (Shop 1 OR Shop 2), [1] payment`.
        //   2. Agent visits Shop 1, so it calls `filterDelegation` to drop mandate `[1]` and
        //      redact merchant `[1]` ("Hidden Competitor") before chaining hop 1 to Shop 1.
        //   3. Note: the final hop (hop 0 before Agent delegates) can be filtered because no
        //      subsequent hop has hashed it with `sd_hash` yet.
        val actors = createActors()

        val merchant1Disc = arrayDisclosure(
            buildJsonObject {
                put("id", "m1")
                put("name", "Selected Shop")
            },
            salt = "salt-m1-1234567890ab",
        )
        val merchant2Disc = arrayDisclosure(
            buildJsonObject {
                put("id", "m2")
                put("name", "Hidden Competitor")
            },
            salt = "salt-m2-1234567890ab",
        )
        val agentJwk = actors.agentKey.publicKey.toJwk()
        val merchant1Digest = digestOf(merchant1Disc)
        val merchant2Digest = digestOf(merchant2Disc)
        val checkoutObj = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            putJsonObject("cnf") { put("jwk", agentJwk) }
            putJsonArray("allowed_merchants") {
                add(buildJsonObject { put("...", merchant1Digest) })
                add(buildJsonObject { put("...", merchant2Digest) })
            }
        }
        val checkoutDisc = arrayDisclosure(checkoutObj, salt = "salt-chk-1234567890a")
        val paymentDisc = arrayDisclosure(closedPaymentMandate(), salt = "salt-pay-1234567890a")

        val delegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-filter",
            audience = "https://agent.example.org",
            delegatePayloads = listOf(
                DelegatePayload.fromArrayDisclosure(checkoutDisc, listOf(merchant1Disc, merchant2Disc)),
                DelegatePayload.fromArrayDisclosure(paymentDisc),
            ),
            creationTime = actors.now - 2.seconds,
        )

        // Step 2: Retain only `delegate_payload[0].allowed_merchants[0]` ("Selected Shop").
        val filtered = delegated.filterDelegation(
            listOf(
                buildJsonArray {
                    add("delegate_payload")
                    add(0)
                    add("allowed_merchants")
                    add(0)
                }
            )
        )
        assertFalse(merchant2Disc in filtered.compactSerialization)
        assertFalse(paymentDisc in filtered.compactSerialization)
        assertTrue(merchant1Disc in filtered.compactSerialization)

        // Notice that the checkout mandate itself still lists both digest placeholders (`m1` and
        // `m2`), while only the selected shop's disclosure travels alongside it on the wire.
        val (agentX, agentY) = jwkCoords(actors.agentKey)
        assertEquals(
            """
                [
                  [
                    "salt-chk-1234567890a",
                    {
                      "vct": "mandate.checkout.open.1",
                      "cnf": {
                        "jwk": {
                          "crv": "P-256",
                          "kty": "EC",
                          "x": "$agentX",
                          "y": "$agentY"
                        }
                      },
                      "allowed_merchants": [
                        {
                          "...": "$merchant1Digest"
                        },
                        {
                          "...": "$merchant2Digest"
                        }
                      ]
                    }
                  ],
                  [
                    "salt-m1-1234567890ab",
                    {
                      "id": "m1",
                      "name": "Selected Shop"
                    }
                  ]
                ]
            """.trimIndent(),
            prettyPrintDisclosures(filtered.delegations[0].disclosures),
        )

        // Step 3: Agent chains hop 1 over the filtered hop 0 (so hop 1's `sd_hash` commits to
        // the redacted hop 0).
        val chained = filtered.delegate(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "merchant-n",
            audience = "https://m1.example.org",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedCheckoutMandate())),
            creationTime = actors.now,
        )

        val verified = DelegatedSdJwt.fromCompactSerialization(chained.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "merchant-n" },
            checkAudience = { it == "https://m1.example.org" },
            checkCreationTime = { it == actors.now },
        )
        assertEquals(
            """
                [
                  {
                    "vct": "mandate.checkout.open.1",
                    "cnf": {
                      "jwk": {
                        "crv": "P-256",
                        "kty": "EC",
                        "x": "$agentX",
                        "y": "$agentY"
                      }
                    },
                    "allowed_merchants": [
                      {
                        "id": "m1",
                        "name": "Selected Shop"
                      }
                    ]
                  }
                ]
            """.trimIndent(),
            prettyJson.encodeToString(verified.delegations[0].delegatePayloads),
        )
    }

    /**
     * **ELI5 — Stapling a pre-sealed mandate with selectively hideable inner fields:**
     *
     * Sometimes another part of the wallet (like a user-consent UI) has already serialized a
     * mandate into RFC 9901 base64url disclosure slips—with inner fields like `payee` or items
     * inside `allowed_merchants` individually concealable.
     *
     * Passing those raw strings via `DelegatePayload.fromArrayDisclosure()` ensures `delegate()`
     * hashes those exact wire bytes (`RFC 9901 §7.1`) instead of re-serializing JSON, so all
     * nested disclosure digests stay 100% intact when the verifier reconstructs the mandate.
     */
    @Test
    fun encodedDelegatePayloadWithNestedDisclosures() = runTest {
        // When an external component (like a User Prompt / Transaction UI) already produced
        // RFC 9901 array/nested disclosures, pass them with `DelegatePayload.fromArrayDisclosure`.
        // Per RFC 9901 §7.1, the digest in `delegate_payload` MUST hash those exact base64url bytes.
        val actors = createActors()

        val allowedMerchant1 = buildJsonObject {
            put("id", "m1")
            put("name", "Coffee Shop")
        }
        val merchant1Disc = arrayDisclosure(allowedMerchant1, salt = "salt-merchant-1-123456")
        val merchant1Digest = digestOf(merchant1Disc)

        val payeeObj = buildJsonObject {
            put("id", "p1")
            put("name", "Payee Co")
        }
        val payeeDisc = objectDisclosure("payee", payeeObj, salt = "salt-payee-1234567890")
        val payeeDigest = digestOf(payeeDisc)

        val mandateObj = buildJsonObject {
            put("vct", "mandate.checkout.1")
            putJsonArray("_sd") { add(payeeDigest) }
            putJsonArray("allowed_merchants") {
                add(buildJsonObject { put("...", merchant1Digest) })
            }
        }
        val mandateDisc = arrayDisclosure(mandateObj, salt = "salt-mandate-123456789")
        val expectedMandateDigest = digestOf(mandateDisc)

        val delegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-71",
            audience = "aud-71",
            delegatePayloads = listOf(
                DelegatePayload.fromArrayDisclosure(
                    arrayDisclosure = mandateDisc,
                    disclosures = listOf(merchant1Disc, payeeDisc),
                )
            ),
            creationTime = actors.now,
        )

        val rawDelegateArray = delegated.delegations[0].jwtBody["delegate_payload"]!!.jsonArray
        assertEquals(expectedMandateDigest, rawDelegateArray[0].jsonObject["..."]!!.jsonPrimitive.content)

        val verified = DelegatedSdJwt.fromCompactSerialization(delegated.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-71" },
            checkAudience = { it == "aud-71" },
            checkCreationTime = { it == actors.now },
        )
        assertEquals(
            """
                [
                  {
                    "vct": "mandate.checkout.1",
                    "allowed_merchants": [
                      {
                        "id": "m1",
                        "name": "Coffee Shop"
                      }
                    ],
                    "payee": {
                      "id": "p1",
                      "name": "Payee Co"
                    }
                  }
                ]
            """.trimIndent(),
            prettyJson.encodeToString(verified.finalDelegatePayloads),
        )
    }

    /**
     * **ELI5 — Letting the SDK auto-hide sensitive mandate fields without hiding who holds it:**
     *
     * Rather than hand-crafting RFC 9901 strings, Erika can pass a plain mandate `JsonObject`
     * alongside `DisclosureMetadata` (even `DisclosureMetadata.All`) to make fields like
     * `max_amount` or individual `merchants` entries selectively redactable later.
     *
     * Crucially, `DelegatedSdJwt` always refuses to hide the delegate's identity (`cnf`) behind a
     * disclosure—just like you can't put white-out over the payee name on a power of attorney.
     * Here we verify `max_amount` and `merchants` became disclosures while `cnf` stayed in the
     * clear so the Agent can still `present()` and verify successfully.
     */
    @Test
    fun disclosureMetadataGeneratesNestedDisclosuresWhileKeepingCnfClear() = runTest {
        // Using `DelegatePayload.fromJsonObject(content, disclosureMetadata)` auto-generates
        // nested selective disclosures inside the mandate while keeping `cnf` in the clear even when
        // `DisclosureMetadata.All` is requested.
        val actors = createActors()

        val agentJwk = actors.agentKey.publicKey.toJwk()
        val mandate = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            putJsonObject("cnf") { put("jwk", agentJwk) }
            put("max_amount", 5000)
            putJsonArray("merchants") {
                add(buildJsonObject { put("id", "m1") })
                add(buildJsonObject { put("id", "m2") })
            }
        }
        val metadata = DisclosureMetadata(
            claimNames = listOf("max_amount"),
            arrayDisclosures = listOfArrayDisclosures("merchants"),
        )
        val delegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-meta",
            audience = "aud-meta",
            delegatePayloads = listOf(
                DelegatePayload.fromJsonObject(content = mandate, disclosureMetadata = metadata)
            ),
            creationTime = actors.now,
        )

        // Inspect generated disclosures: [0] = mandate array element, followed by nested disclosures.
        // Neither targeted metadata nor DisclosureMetadata.All turns `cnf` into a claim disclosure.
        val hopMetaDisclosures = decodedDisclosures(delegated.delegations[0].disclosures)
        assertEquals(4, hopMetaDisclosures.size) // mandate + max_amount + 2 merchants
        assertTrue(hopMetaDisclosures[0][1].jsonObject.containsKey("cnf"))

        val delegatedAll = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-meta-all",
            audience = "aud-meta",
            delegatePayloads = listOf(
                DelegatePayload.fromJsonObject(content = mandate, disclosureMetadata = DisclosureMetadata.All)
            ),
            creationTime = actors.now,
        )
        val hopAllDisclosures = decodedDisclosures(delegatedAll.delegations[0].disclosures)
        assertTrue(hopAllDisclosures[0][1].jsonObject.containsKey("cnf"))
        assertFalse(hopAllDisclosures.any { it.size == 3 && it[1].jsonPrimitive.content == "cnf" })

        // Verify both targeted-metadata and DisclosureMetadata.All results
        val verifiedMeta = DelegatedSdJwt.fromCompactSerialization(delegated.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-meta" },
            checkAudience = { it == "aud-meta" },
            checkCreationTime = { it == actors.now },
            allowOpenDelegation = true,
        )
        assertEquals(5000, verifiedMeta.finalDelegatePayloads[0]["max_amount"]!!.jsonPrimitive.int)
        assertEquals(2, verifiedMeta.finalDelegatePayloads[0]["merchants"]!!.jsonArray.size)

        // Agent can also present() with a KB-JWT, confirming `cnf` remained readable and verifiable.
        val presentedAll = DelegatedSdJwt.fromCompactSerialization(delegatedAll.compactSerialization)
            .present(
                signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
                nonce = "kb-n",
                audience = "kb-aud",
                creationTime = actors.now,
            )
        val verifiedAll = presentedAll.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "kb-n" },
            checkAudience = { it == "kb-aud" },
            checkCreationTime = { it == actors.now },
        )
        assertEquals(5000, verifiedAll.finalDelegatePayloads[0]["max_amount"]!!.jsonPrimitive.int)
    }

    /**
     * **ELI5 — Permanent ink (`sd_hash`) vs. removable sticky notes (`issuer_jwt_hash`):**
     *
     * Erika's Bank card carries two hideable claims: `given_name = "Erika"` and
     * `card_last_four = "4444"`. By default (`sd_hash`), delegating locks the *entire* set of
     * visible card disclosures in permanent ink—trying to hide `"Erika"` later via `filterRoot()`
     * is blocked and manual stripping fails verification.
     *
     * Switching to `useIssuerJwtHash = true` hashes only the Bank's signed JWT (`issuer_jwt_hash`),
     * leaving disclosures redactable later. A delegate can then call `filterRoot()` to hide Erika's
     * name while revealing only `"4444"`, and the verifier accepts the redacted chain.
     */
    @Test
    fun issuerJwtHashEnablesRootRedactionWhileSdHashLocksDisclosures() = runTest {
        // Contrast the two chain hash mechanisms:
        // - `useIssuerJwtHash = true`: commits to `<issuer-jwt>` only -> `filterRoot()` allowed.
        // - `useIssuerJwtHash = false` (default): commits to `<issuer-jwt>~<disclosures>~` ->
        //   `filterRoot()` is refused and manual redaction fails verification.
        val actors = createActors()

        // Part A: `issuer_jwt_hash` allows stripping `given_name` while keeping `card_last_four`.
        val withIssuerHash = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-iss",
            audience = "aud-iss",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            useIssuerJwtHash = true,
            creationTime = actors.now,
        )
        assertTrue("issuer_jwt_hash" in withIssuerHash.delegations[0].jwtBody)
        assertFalse("sd_hash" in withIssuerHash.delegations[0].jwtBody)

        val redacted = withIssuerHash.filterRoot(
            listOf(buildJsonArray { add("card_last_four") })
        )
        val verified = DelegatedSdJwt.fromCompactSerialization(redacted.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-iss" },
            checkAudience = { it == "aud-iss" },
            checkCreationTime = { it == actors.now },
        )
        val (holderX, holderY) = jwkCoords(actors.holderKey)
        assertEquals(
            """
                {
                  "iat": ${(actors.now - 10.seconds).epochSeconds},
                  "iss": "https://issuer.example.com",
                  "vct": "com.emvco.dpc",
                  "cnf": {
                    "jwk": {
                      "crv": "P-256",
                      "kty": "EC",
                      "x": "$holderX",
                      "y": "$holderY"
                    }
                  },
                  "card_last_four": "4444"
                }
            """.trimIndent(),
            prettyJson.encodeToString(verified.rootPayload),
        )

        // Part B: `sd_hash` refuses `filterRoot` up front, and manual redaction fails verification.
        val withSdHash = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-sd",
            audience = "aud-sd",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            useIssuerJwtHash = false,
            creationTime = actors.now,
        )
        assertFailsWithMessage<IllegalStateException>("unless the next hop binds with 'issuer_jwt_hash'") {
            withSdHash.filterRoot(listOf(buildJsonArray { add("card_last_four") }))
        }

        val strippedRoot = actors.rootCredential.filter(listOf(buildJsonArray { add("card_last_four") }))
        val tamperedWire =
            "${strippedRoot.compactSerialization}~${withSdHash.delegations[0].compactSerialization}"
        assertFailsWithMessage<IllegalStateException>("sd_hash") {
            DelegatedSdJwt.fromCompactSerialization(tamperedWire).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-sd" },
                checkAudience = { it == "aud-sd" },
                checkCreationTime = { it == actors.now },
            )
        }
    }

    // =====================================================================
    // Section 3: Interoperability, Edge Cases & Standalone Resolution
    // =====================================================================

    /**
     * **ELI5 — An Agent spending directly from a Trusted Agent Provider (TAP) credential:**
     *
     * Not every chain starts with a consumer's personal bank card. In the Trusted Agent Provider
     * model, an agent platform issues a root SD-JWT directly to an AI Agent, placing the Agent's
     * key inside `delegate_payload[0].cnf` instead of a top-level `cnf` claim.
     *
     * Both `SdJwt.delegate()` and `DelegatedSdJwt.verify()` automatically look inside
     * `delegate_payload[0].cnf` when top-level `cnf` is absent, letting the Agent immediately
     * authorize a checkout from its TAP root credential.
     */
    @Test
    fun trustedAgentProviderRootTokenWithoutTopLevelCnf() = runTest {
        // Trusted Agent Provider (TAP) root tokens put the Agent's `cnf` inside
        // `delegate_payload[0]` instead of top-level `jwtBody["cnf"]`. Both `SdJwt.delegate()`
        // and `DelegatedSdJwt.verify()` resolve that key automatically.
        val actors = createActors()
        val agentProvider = actors.issuer

        val openMandate = openCheckoutMandate(actors.agentKey, actors.now)
        val mandateDisc = arrayDisclosure(openMandate, salt = "salt-tap-1234567890ab")
        val mandateDigest = digestOf(mandateDisc)
        val rootJwt = buildJwt(
            type = "dc+sd-jwt",
            key = agentProvider.asymmetricKey,
            creationTime = actors.now - 5.seconds,
        ) {
            put("iss", "https://agent-provider.example.com")
            put("vct", "com.example.agent_mandate")
            put("_sd_alg", "sha-256")
            putJsonArray("delegate_payload") {
                add(buildJsonObject { put("...", mandateDigest) })
            }
        }
        val tapRoot = SdJwt.fromCompactSerialization("$rootJwt~$mandateDisc~")

        val delegated = tapRoot.delegate(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "tap-n",
            audience = "https://merchant.example.org",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedCheckoutMandate())),
            creationTime = actors.now,
        )
        val verifiedTap = DelegatedSdJwt.fromCompactSerialization(delegated.compactSerialization).verify(
            issuerKey = agentProvider.privateKey.publicKey,
            checkNonce = { it == "tap-n" },
            checkAudience = { it == "https://merchant.example.org" },
            checkCreationTime = { it == actors.now },
        )
        assertEquals(
            "https://agent-provider.example.com",
            verifiedTap.rootPayload["iss"]!!.jsonPrimitive.content,
        )
    }

    /**
     * **ELI5 — Supporting the older `-00` draft label used by AP2 Python SDK v0.2:**
     *
     * Earlier draft specifications (and AP2 Python SDK v0.2) labeled an open delegation hop with
     * `typ = "kb+sd-jwt+kb"` instead of the newer IETF draft's `"kb-sd-jwt+kb"`.
     *
     * While `delegate()` emits `"kb-sd-jwt+kb"` by default, callers can explicitly opt into
     * `TYPE_KB_SD_JWT_KB_LEGACY` for backwards compatibility—and `verify()` seamlessly validates
     * chains using either spelling.
     */
    @Test
    fun legacyKbSdJwtKbTypHeaderInterop() = runTest {
        // AP2 Python SDK v0.2 uses `typ = "kb+sd-jwt+kb"` (`draft-gco-oauth-delegate-sd-jwt-00`)
        // instead of `"kb-sd-jwt+kb"`. DelegatedSdJwt accepts both.
        val actors = createActors()

        val legacyHop = actors.rootCredential
            .delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "legacy-n",
                audience = "https://agent.example.org",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
                type = DelegatedSdJwt.TYPE_KB_SD_JWT_KB_LEGACY,
                creationTime = actors.now - 2.seconds,
            )
            .delegate(
                signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
                nonce = "merchant-n",
                audience = "https://merchant.example.org",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedCheckoutMandate())),
                creationTime = actors.now,
            )

        val verified = DelegatedSdJwt.fromCompactSerialization(legacyHop.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "merchant-n" },
            checkAudience = { it == "https://merchant.example.org" },
            checkCreationTime = { it == actors.now },
        )
        assertEquals(DelegatedSdJwt.TYPE_KB_SD_JWT_KB_LEGACY, verified.delegations[0].type)
    }

    /**
     * **ELI5 — Minimal card with zero hidden fields + Bank and Wallet using different hash sizes:**
     *
     * Suppose the Bank issues an ultra-simple card with zero selective disclosures (`J0~~J1~D1~`
     * on the wire, using SHA-384), while Erika's Wallet prefers SHA-512 when generating her
     * payment mandate.
     *
     * Each hop's chain glue (`sd_hash`) uses the *previous* token's hash algorithm (SHA-384) to
     * hash what came before, while the hop's *own* `_sd_alg` (SHA-512) governs the disclosure
     * digests inside its `delegate_payload`. Both verify together cleanly.
     */
    @Test
    fun zeroDisclosureRootWithMixedDigestAlgorithms() = runTest {
        // When the root SD-JWT has zero disclosures (`J0~~J1~D1~`), and uses SHA-384 while hop 0
        // uses SHA-512, hop 0's `sd_hash` uses the preceding hop's `_sd_alg` (SHA-384) whereas
        // hop 0's `delegate_payload` disclosure digests use hop 0's `_sd_alg` (SHA-512).
        val actors = createActors()

        val zeroDiscRoot = issueUserCredential(
            issuer = actors.issuer,
            holderKey = actors.holderKey,
            now = actors.now,
            claims = buildJsonObject {},
            digestAlgorithm = Algorithm.SHA384,
            random = Random(42),
        )
        assertEquals(emptyList(), zeroDiscRoot.disclosures)

        val hop = zeroDiscRoot.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-zero",
            audience = "aud-zero",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            digestAlgorithm = Algorithm.SHA512,
            creationTime = actors.now,
            random = Random(99),
        )
        assertTrue("~~" in hop.compactSerialization)

        val verified = DelegatedSdJwt.fromCompactSerialization(hop.compactSerialization).verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-zero" },
            checkAudience = { it == "aud-zero" },
            checkCreationTime = { it == actors.now },
        )
        assertEquals("mandate.payment.1", verified.finalDelegatePayloads.single()["vct"]!!.jsonPrimitive.content)
    }

    /**
     * **ELI5 — Writing a single mandate directly in the body instead of a separate slip:**
     *
     * While `delegate()` always wraps mandates in salted disclosures by default, RFC / §5.1.4
     * permits a single-item `KB-SD-JWT` to inline its lone mandate directly inside
     * `delegate_payload`—resulting in a `KB-SD-JWT` with zero disclosures (`J0~D0~~J1~`).
     *
     * This test verifies we can parse and verify such an inline clear-element delegation coming from
     * external implementations.
     */
    @Test
    fun singleClearDelegatePayloadElementWithoutHopDisclosures() = runTest {
        // Spec §5.1.4 allows a `KB-SD-JWT` with `delegate_payload` size 1 to inline the payload
        // directly in the clear (`J0~D0~~J1~`, zero disclosures on hop 0).
        val actors = createActors()

        val clearSingleJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = actors.rootCredential.compactSerialization,
            nonce = "n-clear",
            audience = "aud-clear",
            creationTime = actors.now,
            delegatePayloadElements = listOf(closedPaymentMandate()),
        )
        val wire = "${actors.rootCredential.compactSerialization}~$clearSingleJwt~"
        val parsed = DelegatedSdJwt.fromCompactSerialization(wire)
        assertEquals(emptyList(), parsed.delegations[0].disclosures)

        val verified = parsed.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-clear" },
            checkAudience = { it == "aud-clear" },
            checkCreationTime = { it == actors.now },
        )
        val clearPayload = verified.finalDelegatePayloads.single()
        assertEquals(
            15000,
            clearPayload["payment_amount"]!!.jsonObject["amount"]!!.jsonPrimitive.int,
        )
    }

    /**
     * **ELI5 — Unpacking a standalone permission slip to inspect what's inside:**
     *
     * Sometimes a wallet or verifier receives a standalone mandate object paired with base64url
     * disclosure strings (for instance, inside an OpenID4VP preview before any signature happens)
     * and needs to reassemble the readable JSON to show the user.
     *
     * `SdJwt.resolveDisclosures()` stitches those disclosures back in and strips `_sd`/`_sd_alg`
     * (without forbidding mandate claims like `exp`). By default it refuses hidden/unresolved
     * digests (`allowUnresolvedDigests = false`) as well as orphan, duplicate, or `~`-tainted slips.
     */
    @Test
    fun resolveDisclosuresStandalonePositiveAndNegativeCases() = runTest {
        // `SdJwt.resolveDisclosures` resolves standalone RFC 9901 objects (for example a mandate
        // outside a JWT wrapper) while allowing nested claim names like `exp`.
        val m1 = buildJsonObject { put("id", "m1") }
        val m1Disc = arrayDisclosure(m1, salt = "salt-m1-resolve-1234")
        val m1Digest = digestOf(m1Disc)
        val payeeDisc = objectDisclosure(
            "payee",
            buildJsonObject { put("name", "Shop") },
            salt = "salt-p-resolve-1234",
        )
        val payeeDigest = digestOf(payeeDisc)
        val mandateObj = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            put("_sd_alg", "sha-256")
            putJsonArray("_sd") { add(payeeDigest) }
            putJsonArray("allowed") { add(buildJsonObject { put("...", m1Digest) }) }
            put("exp", 1_800_000_000)
        }

        // Full resolution expands both object/array disclosures and removes `_sd` / `_sd_alg`.
        val resolved = SdJwt.resolveDisclosures(mandateObj, listOf(m1Disc, payeeDisc))
        assertEquals(
            """
                {
                  "vct": "mandate.checkout.open.1",
                  "allowed": [
                    {
                      "id": "m1"
                    }
                  ],
                  "exp": 1800000000,
                  "payee": {
                    "name": "Shop"
                  }
                }
            """.trimIndent(),
            prettyJson.encodeToString(resolved),
        )

        // Default `allowUnresolvedDigests = false` refuses hidden/missing digests;
        // `allowUnresolvedDigests = true` allows partial resolution.
        assertFailsWithMessage<IllegalArgumentException>("has no matching disclosure") {
            SdJwt.resolveDisclosures(mandateObj, listOf(m1Disc))
        }
        val partial = SdJwt.resolveDisclosures(mandateObj, listOf(m1Disc), allowUnresolvedDigests = true)
        assertNull(partial["payee"])
        assertEquals(1, partial["allowed"]!!.jsonArray.size)

        // Orphan, duplicate, empty, or tilde-containing disclosures are refused.
        val extraDisc = arrayDisclosure(buildJsonObject { put("id", "unused") }, salt = "salt-unused-123456")
        assertFailsWithMessage<IllegalArgumentException>("unreferenced disclosures") {
            SdJwt.resolveDisclosures(mandateObj, listOf(m1Disc, payeeDisc, extraDisc))
        }
        assertFailsWithMessage<IllegalArgumentException>("Duplicate disclosure") {
            SdJwt.resolveDisclosures(mandateObj, listOf(m1Disc, m1Disc, payeeDisc))
        }
        assertFailsWithMessage<IllegalArgumentException>("empty or contain '~'") {
            SdJwt.resolveDisclosures(mandateObj, listOf(""))
        }
        assertFailsWithMessage<IllegalArgumentException>("empty or contain '~'") {
            SdJwt.resolveDisclosures(mandateObj, listOf("abc~def"))
        }

        // Non-SHA-256 digest algorithm (SHA-384)
        val sha384Disc = arrayDisclosure(m1, salt = "salt-sha384-12345678")
        val sha384Digest = digestOf(sha384Disc, Algorithm.SHA384)
        val sha384Obj = buildJsonObject {
            putJsonArray("allowed") { add(buildJsonObject { put("...", sha384Digest) }) }
        }
        val resolved384 = SdJwt.resolveDisclosures(sha384Obj, listOf(sha384Disc), digestAlgorithm = Algorithm.SHA384)
        assertEquals("m1", resolved384["allowed"]!!.jsonArray[0].jsonObject["id"]!!.jsonPrimitive.content)
    }

    // =====================================================================
    // Section 4: Security & Validation Tests (Negative / Adversarial)
    // =====================================================================

    /**
     * **ELI5 — Turning away mangled, non-delegated, or absurdly deep envelopes at the door:**
     *
     * Before doing any expensive cryptography, `fromCompactSerialization()` strictly checks the
     * `~` and `~~` delimiters separating hops.
     *
     * It rejects empty inputs, leading `~`, ordinary non-delegated cards (`SD-JWT` / `SD-JWT+KB`
     * with no `~~` hop boundary), empty segments (`~~` tail or `~~~`), missing trailing `~`
     * without a valid trailing `KB-JWT`, and chains deeper than 32 hops to prevent DoS attacks.
     */
    @Test
    fun rejectsMalformedCompactSerializations() = runTest {
        val actors = createActors()
        val valid = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n",
            audience = "a",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        )
        val rootStr = actors.rootCredential.compactSerialization
        val hopJwt = valid.delegations[0].issuerJwt
        val hopDisc = valid.delegations[0].disclosures.single()
        val plainKb = actors.rootCredential.present(
            AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n",
            audience = "a",
            creationTime = actors.now,
        ).compactSerialization

        val cases = listOf(
            "empty string" to ("" to "Malformed Delegated SD-JWT"),
            "leading '~'" to ("~${valid.compactSerialization}" to "Malformed Delegated SD-JWT"),
            "plain SD-JWT without '~~'" to (rootStr to "at least one '~~' hop boundary"),
            "plain SD-JWT+KB without '~~'" to (plainKb to "at least one '~~' hop boundary"),
            "trailing '~~' empty segment" to ("${rootStr}~~" to "contains an empty segment"),
            "'~~~' empty segment" to ("${rootStr}~~~${hopJwt}~" to "contains an empty segment"),
            "no trailing '~' and malformed KB-JWT" to
                ("${rootStr}~${hopJwt}~${hopDisc}" to "didn't consist of three parts"),
            "no trailing '~' and 1-part last segment" to
                ("${rootStr}~${hopJwt}" to "must end with a '~'-separated KB-JWT"),
            "exceeds MAX_DELEGATION_HOPS (33 hops)" to (
                buildString {
                    append(rootStr)
                    repeat(33) {
                        append('~')
                        append(valid.delegations[0].compactSerialization)
                    }
                } to "exceeds maximum delegation hop count"
                ),
        )

        for ((label, wireAndMsg) in cases) {
            val (wire, expectedMsg) = wireAndMsg
            assertFailsWithMessage<IllegalArgumentException>(expectedMsg) {
                DelegatedSdJwt.fromCompactSerialization(wire)
            }.also { assertTrue(label.isNotEmpty()) }
        }
    }

    /**
     * **ELI5 — Stopping a thief from cashing in an open allowance without the Agent's key:**
     *
     * Imagine a thief copies Erika's open permission slip (`typ = "kb-sd-jwt+kb"` for her Agent)
     * off the network and tries to hand it directly to a store without having the Agent's private
     * key to stamp a `kb+jwt` or sign a follow-up hop. With default verification
     * (`allowOpenDelegation = false`), that Proof-of-Possession downgrade is blocked.
     *
     * It also prevents anyone from extending or binding past a **closed** mandate (`kb+sd-jwt`)
     * that forbids further hops, and rejects unexpected JWT `typ` headers like `"kb+jwt"` or
     * `"dc+sd-jwt"` sitting where a `KB-SD-JWT` belongs.
     */
    @Test
    fun rejectsProofOfPossessionDowngradeAndInvalidTypHeaders() = runTest {
        val actors = createActors()

        // 1. PoP downgrade: open delegation without trailing KB-JWT rejected when
        //    `allowOpenDelegation = false` (default).
        val open = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-open",
            audience = "aud-open",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now,
        )
        assertFailsWithMessage<IllegalStateException>("open delegation") {
            DelegatedSdJwt.fromCompactSerialization(open.compactSerialization).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-open" },
                checkAudience = { it == "aud-open" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 2. Intermediate hop must not use terminal `typ = "kb+sd-jwt"`.
        val closedDisc = arrayDisclosure(closedPaymentMandate(), salt = "salt-c-1234567890ab")
        val closedDigest = buildJsonObject { put("...", digestOf(closedDisc)) }
        val fakeHop0Jwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = actors.rootCredential.compactSerialization,
            nonce = "n0",
            audience = "a0",
            creationTime = actors.now,
            delegatePayloadElements = listOf(closedDigest),
        )
        val fakeHop0 = "$fakeHop0Jwt~$closedDisc~"
        val fakeHop1Jwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.agentKey,
            precedingCompactSerialization = fakeHop0,
            nonce = "n1",
            audience = "a1",
            creationTime = actors.now,
            delegatePayloadElements = listOf(closedDigest),
        )
        assertFailsWithMessage<IllegalStateException>("must have intermediate 'typ'") {
            DelegatedSdJwt.fromCompactSerialization(
                "${actors.rootCredential.compactSerialization}~$fakeHop0~$fakeHop1Jwt~$closedDisc~"
            ).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n1" },
                checkAudience = { it == "a1" },
                checkCreationTime = { it == actors.now },
            )
        }

        // Likewise, attaching a trailing `KB-JWT` onto a `kb+sd-jwt` hop (`dSD-JWT+KB`) fails.
        val kbJwtOnTerminalHop = buildJwt(
            type = "kb+jwt",
            key = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            creationTime = actors.now,
        ) {
            put("nonce", "kb-n")
            put("aud", "kb-a")
            put("sd_hash", digestOf(fakeHop0))
        }
        assertFailsWithMessage<IllegalStateException>("must have intermediate 'typ'") {
            DelegatedSdJwt.fromCompactSerialization(
                "${actors.rootCredential.compactSerialization}~$fakeHop0$kbJwtOnTerminalHop"
            ).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "kb-n" },
                checkAudience = { it == "kb-a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 3. Unrecognized or `kb+jwt` `typ` values on a KB-SD-JWT fail.
        for (badTyp in listOf("kb+jwt", "dc+sd-jwt", "JWT")) {
            val badTypJwt = buildRawKbSdJwt(
                type = badTyp,
                signingKey = actors.holderKey,
                precedingCompactSerialization = actors.rootCredential.compactSerialization,
                nonce = "n-bad",
                audience = "aud-bad",
                creationTime = actors.now,
                delegatePayloadElements = listOf(closedDigest),
            )
            assertFailsWithMessage<IllegalStateException>("unexpected 'typ' '$badTyp'") {
                DelegatedSdJwt.fromCompactSerialization(
                    "${actors.rootCredential.compactSerialization}~$badTypJwt~$closedDisc~"
                ).verify(
                    issuerKey = actors.issuer.privateKey.publicKey,
                    checkNonce = { it == "n-bad" },
                    checkAudience = { it == "aud-bad" },
                    checkCreationTime = { it == actors.now },
                )
            }
        }
    }

    /**
     * **ELI5 — Ensuring the envelope label matches `cnf` and nobody hides who is empowered:**
     *
     * Open and closed mandate labels must match reality: a closed `"kb+sd-jwt"` slip is forbidden
     * from sneaking in a delegate's `cnf` key, and an open `"kb-sd-jwt+kb"` slip cannot omit
     * `cnf`.
     *
     * Likewise, hiding `cnf` inside a selective `_sd` disclosure inside a mandate is rejected—the
     * identity key of the authorized delegate must always sit openly in the clear.
     */
    @Test
    fun rejectsCnfMisuseAndHiddenCnfDisclosure() = runTest {
        val actors = createActors()

        // 1. Terminal `kb+sd-jwt` must NOT contain `cnf`.
        val openDisc = arrayDisclosure(openCheckoutMandate(actors.agentKey), salt = "salt-o-1234567890ab")
        val openDigest = buildJsonObject { put("...", digestOf(openDisc)) }
        val terminalWithCnfJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = actors.rootCredential.compactSerialization,
            nonce = "n-tc",
            audience = "aud-tc",
            creationTime = actors.now,
            delegatePayloadElements = listOf(openDigest),
        )
        assertFailsWithMessage<IllegalStateException>("must not contain 'cnf'") {
            DelegatedSdJwt.fromCompactSerialization(
                "${actors.rootCredential.compactSerialization}~$terminalWithCnfJwt~$openDisc~"
            ).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-tc" },
                checkAudience = { it == "aud-tc" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 2. Open `kb-sd-jwt+kb` MUST contain `cnf`.
        val closedDisc = arrayDisclosure(closedPaymentMandate(), salt = "salt-c2-1234567890ab")
        val closedDigest = buildJsonObject { put("...", digestOf(closedDisc)) }
        val kbKbNoCnfJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT_KB,
            signingKey = actors.holderKey,
            precedingCompactSerialization = actors.rootCredential.compactSerialization,
            nonce = "n-nc",
            audience = "aud-nc",
            creationTime = actors.now,
            delegatePayloadElements = listOf(closedDigest),
        )
        assertFailsWithMessage<IllegalStateException>("must contain a 'cnf' claim") {
            DelegatedSdJwt.fromCompactSerialization(
                "${actors.rootCredential.compactSerialization}~$kbKbNoCnfJwt~$closedDisc~"
            ).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-nc" },
                checkAudience = { it == "aud-nc" },
                checkCreationTime = { it == actors.now },
                allowOpenDelegation = true,
            )
        }

        // 3. `cnf` hidden behind an `_sd` digest inside a mandate is rejected.
        val agentJwk = actors.agentKey.publicKey.toJwk()
        val cnfDisc = objectDisclosure("cnf", buildJsonObject { put("jwk", agentJwk) })
        val cnfDiscDigest = digestOf(cnfDisc)
        val hiddenCnfMandate = buildJsonObject {
            put("vct", "mandate.checkout.open.1")
            putJsonArray("_sd") { add(cnfDiscDigest) }
        }
        val hiddenCnfMandateDisc = arrayDisclosure(hiddenCnfMandate, salt = "salt-hm-1234567890a")
        val hiddenCnfMandateDigest = buildJsonObject { put("...", digestOf(hiddenCnfMandateDisc)) }
        val hiddenCnfJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT_KB,
            signingKey = actors.holderKey,
            precedingCompactSerialization = actors.rootCredential.compactSerialization,
            nonce = "n-hc",
            audience = "aud-hc",
            creationTime = actors.now,
            delegatePayloadElements = listOf(hiddenCnfMandateDigest),
        )
        assertFailsWithMessage<IllegalStateException>("'cnf' in delegate_payload cannot be selectively disclosed") {
            DelegatedSdJwt.fromCompactSerialization(
                "${actors.rootCredential.compactSerialization}~$hiddenCnfJwt~$hiddenCnfMandateDisc~$cnfDisc~"
            ).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-hc" },
                checkAudience = { it == "aud-hc" },
                checkCreationTime = { it == actors.now },
                allowOpenDelegation = true,
            )
        }
    }

    /**
     * **ELI5 — Defeating broken glue and "card-swapping" across two of Erika's cards:**
     *
     * Every hop must commit to the exact preceding hop via **either** `sd_hash` or
     * `issuer_jwt_hash`—never wrong, never both at once, and never neither.
     *
     * Even if Erika owns two separate Bank cards tied to her *same* phone key, an attacker cannot
     * peel a valid mandate off Card 1 and glue it onto Card 2, because the hop's `sd_hash` still
     * points strictly to Card 1.
     */
    @Test
    fun rejectsChainBindingTamperingAndCrossRootSplicing() = runTest {
        val actors = createActors()
        val rootStr = actors.rootCredential.compactSerialization
        val disc = arrayDisclosure(closedPaymentMandate(), salt = "salt-b-1234567890ab")
        val discElement = listOf(buildJsonObject { put("...", digestOf(disc)) })

        // 1. Wrong `sd_hash`
        val wrongSdHashJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            sdHashOverride = "wrong-hash",
            delegatePayloadElements = discElement,
        )
        assertFailsWithMessage<IllegalStateException>("Chain 'sd_hash' mismatch at KB-SD-JWT hop 0") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$wrongSdHashJwt~$disc~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 2. Wrong `issuer_jwt_hash`
        val wrongIssHashJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            issuerJwtHashOverride = "wrong-hash",
            delegatePayloadElements = discElement,
        )
        assertFailsWithMessage<IllegalStateException>("Chain 'issuer_jwt_hash' mismatch at KB-SD-JWT hop 0") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$wrongIssHashJwt~$disc~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 3. Both `sd_hash` and `issuer_jwt_hash` present simultaneously
        val bothHashJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            sdHashOverride = digestOf(rootStr),
            issuerJwtHashOverride = digestOf(actors.rootCredential.issuerJwt),
            delegatePayloadElements = discElement,
        )
        assertFailsWithMessage<IllegalStateException>("exactly one of 'sd_hash' or 'issuer_jwt_hash'") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$bothHashJwt~$disc~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 4. Neither `sd_hash` nor `issuer_jwt_hash` present
        val noHashJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = null,
            delegatePayloadElements = discElement,
        )
        assertFailsWithMessage<IllegalStateException>("exactly one of 'sd_hash' or 'issuer_jwt_hash'") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$noHashJwt~$disc~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 5. Cross-root splicing: same holderKey, different root SD-JWT fails `sd_hash` binding.
        val otherRoot = issueUserCredential(actors.issuer, actors.holderKey, actors.now, random = Random(999))
        val validForRoot = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n",
            audience = "a",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        )
        val splicedWire = "${otherRoot.compactSerialization}~${validForRoot.delegations[0].compactSerialization}"
        assertFailsWithMessage<IllegalStateException>("Chain 'sd_hash' mismatch at KB-SD-JWT hop 0") {
            DelegatedSdJwt.fromCompactSerialization(splicedWire).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }
    }

    /**
     * **ELI5 — Stopping forged signatures and altered payment amounts:**
     *
     * Checks five classic forgery attempts: (1) a card signed by an untrusted Bank, (2) a hop 0
     * mandate signed by an attacker pretending to be Erika, (3) a hop 1 mandate signed by an
     * attacker pretending to be the Agent, and (4) a trailing `KB-JWT` signed by the wrong key.
     *
     * Case (5) tests an attacker tampering with Erika's $150 disclosure slip in transit to read
     * $999,999—the altered bytes no longer match the signed digest and leave an unreferenced
     * disclosure behind, causing immediate rejection.
     */
    @Test
    fun rejectsInvalidSignaturesAndTamperedDisclosures() = runTest {
        val actors = createActors()
        val wrongIssuer = createCertifiedIssuerKey(actors.now)
        val rootStr = actors.rootCredential.compactSerialization
        val disc = arrayDisclosure(closedPaymentMandate(), salt = "salt-sig-123456789ab")
        val discElement = listOf(buildJsonObject { put("...", digestOf(disc)) })

        val valid = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n",
            audience = "a",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        )

        // 1. Untrusted issuer key
        assertFailsWith<SignatureVerificationException> {
            valid.verify(
                issuerKey = wrongIssuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 2. Hop 0 signed by wrong key instead of holderKey
        val wrongHop0Jwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.untrustedKey,
            precedingCompactSerialization = rootStr,
            delegatePayloadElements = discElement,
        )
        assertFailsWith<SignatureVerificationException> {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$wrongHop0Jwt~$disc~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 3. Hop 1 signed by wrong key instead of agentKey
        val openHop0 = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n0",
            audience = "a0",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now - 2.seconds,
        )
        val wrongHop1Jwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.untrustedKey,
            precedingCompactSerialization = openHop0.delegations[0].compactSerialization,
            nonce = "n1",
            audience = "a1",
            delegatePayloadElements = discElement,
        )
        assertFailsWith<SignatureVerificationException> {
            DelegatedSdJwt.fromCompactSerialization("${openHop0.compactSerialization}~$wrongHop1Jwt~$disc~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n1" },
                checkAudience = { it == "a1" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 4. Terminal KB-JWT signed by wrong key instead of agentKey
        val wrongKbJwt = buildJwt(
            type = "kb+jwt",
            key = AsymmetricKey.anonymous(actors.untrustedKey, Algorithm.ES256),
            creationTime = actors.now,
        ) {
            put("nonce", "kb-n")
            put("aud", "kb-a")
            put("sd_hash", digestOf(openHop0.delegations[0].compactSerialization))
        }
        assertFailsWithMessage<SignatureVerificationException>("Error validating KB signature") {
            DelegatedSdJwt.fromCompactSerialization("${openHop0.compactSerialization}$wrongKbJwt").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "kb-n" },
                checkAudience = { it == "kb-a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 5. Tampered disclosure value (amount altered from 15000 -> 999999) leaves orphan disclosure
        val tamperedDisc = arrayDisclosure(closedPaymentMandate(amount = 999999), salt = "salt-sig-123456789ab")
        val tamperedWire = "$rootStr~${valid.delegations[0].issuerJwt}~$tamperedDisc~"
        assertFailsWith<IllegalArgumentException> {
            DelegatedSdJwt.fromCompactSerialization(tamperedWire).verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }
    }

    /**
     * **ELI5 — Mandates must be well-formed objects, and middlemen cannot hold split mandates:**
     *
     * Every `KB-SD-JWT` must carry a non-empty `delegate_payload` array containing JSON objects
     * (rejecting missing arrays, empty arrays, or plain text like `"not-an-object"`).
     *
     * Per §5.1.4, when multiple mandates share one envelope they must all be disclosed via digests
     * (never raw inline objects), and verifiers reject multi-mandate envelopes unless
     * `allowMultipleDelegatePayloads = true`. Intermediate hops are **always** restricted to a
     * single mandate so the chain's active delegate stays unambiguous.
     */
    @Test
    fun rejectsInvalidDelegatePayloadStructureAndCardinality() = runTest {
        val actors = createActors()
        val rootStr = actors.rootCredential.compactSerialization
        val disc1 = arrayDisclosure(closedPaymentMandate(100), salt = "salt-1-1234567890ab")
        val disc2 = arrayDisclosure(closedPaymentMandate(200), salt = "salt-2-1234567890ab")
        val d1 = digestOf(disc1)
        val d2 = digestOf(disc2)

        // 1. Missing `delegate_payload`
        val missingDpJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = rootStr,
            digestAlgorithm = null,
            delegatePayloadElements = null,
        )
        assertFailsWithMessage<IllegalStateException>("Missing or invalid 'delegate_payload' array") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$missingDpJwt~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 2. Empty `delegate_payload`
        val emptyDpJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = rootStr,
            digestAlgorithm = null,
            delegatePayloadElements = emptyList(),
        )
        assertFailsWithMessage<IllegalStateException>("contains no disclosed payload items") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$emptyDpJwt~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 3. Disclosed non-object in `delegate_payload`
        val nonObjDisc = """["salt-str-1234567890ab","not-an-object"]""".encodeToByteString().toBase64Url()
        val nonObjDigest = digestOf(nonObjDisc)
        val nonObjJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = rootStr,
            delegatePayloadElements = listOf(buildJsonObject { put("...", nonObjDigest) }),
        )
        assertFailsWithMessage<IllegalStateException>("must be a JSON object") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$nonObjJwt~$nonObjDisc~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 4. Multiple un-disclosed clear elements (§5.1.4 forbids clear items when size > 1)
        val multiClearJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = rootStr,
            digestAlgorithm = null,
            delegatePayloadElements = listOf(closedPaymentMandate(100), closedPaymentMandate(200)),
        )
        assertFailsWithMessage<IllegalStateException>("must replace all elements with disclosures") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$multiClearJwt~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
                allowMultipleDelegatePayloads = true,
            )
        }

        // 5. Multiple disclosed elements refused when `allowMultipleDelegatePayloads = false`
        val multiMandate = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-multi",
            audience = "aud-multi",
            delegatePayloads = listOf(
                DelegatePayload.fromArrayDisclosure(disc1),
                DelegatePayload.fromArrayDisclosure(disc2),
            ),
            creationTime = actors.now,
        )
        assertFailsWithMessage<IllegalStateException>("expected 1") {
            multiMandate.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-multi" },
                checkAudience = { it == "aud-multi" },
                checkCreationTime = { it == actors.now },
                allowMultipleDelegatePayloads = false,
            )
        }

        // 6. Intermediate hop with >1 elements is rejected even when `allowMultipleDelegatePayloads = true`
        val openDisc = arrayDisclosure(openCheckoutMandate(actors.agentKey), salt = "salt-op-1234567890a")
        val twoHopMultiIntermediate = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n0",
            audience = "a0",
            delegatePayloads = listOf(
                DelegatePayload.fromArrayDisclosure(openDisc),
                DelegatePayload.fromArrayDisclosure(disc1),
            ),
            creationTime = actors.now - 2.seconds,
        )
        val hop1Jwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.agentKey,
            precedingCompactSerialization = twoHopMultiIntermediate.delegations[0].compactSerialization,
            nonce = "n1",
            audience = "a1",
            delegatePayloadElements = listOf(buildJsonObject { put("...", d2) }),
        )
        assertFailsWithMessage<IllegalStateException>("hop 0 has 2 delegate_payload item(s), expected 1") {
            DelegatedSdJwt.fromCompactSerialization("${twoHopMultiIntermediate.compactSerialization}~$hop1Jwt~$disc2~")
                .verify(
                    issuerKey = actors.issuer.privateKey.publicKey,
                    checkNonce = { it == "n1" },
                    checkAudience = { it == "a1" },
                    checkCreationTime = { it == actors.now },
                    allowMultipleDelegatePayloads = true,
                )
        }
    }

    /**
     * **ELI5 — A bare digest string is not a disclosure reference:**
     *
     * RFC 9901 §7.1 refers to a disclosed array element with an object `{"...": "<digest>"}`. A
     * `delegate_payload` holding the digest as a plain string (`["<digest>"]`) refers to nothing,
     * so even if the matching disclosure is attached it must never be accepted as a mandate.
     */
    @Test
    fun rejectsBareStringDigestInSingleElementDelegatePayload() = runTest {
        val actors = createActors()
        val rootStr = actors.rootCredential.compactSerialization
        val disc = arrayDisclosure(closedPaymentMandate(100))
        val digest = digestOf(disc)

        // 1. Bare digest string with no disclosure attached.
        val bareJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = rootStr,
            delegatePayloadElements = listOf(JsonPrimitive(digest)),
        )
        assertFailsWithMessage<IllegalStateException>("'delegate_payload' elements must be JSON objects") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$bareJwt~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }

        // 2. Same, but with the matching disclosure attached: still refused, this time because
        // the bare string references nothing, so the disclosure is unreferenced — either way,
        // a bare digest is never accepted as a mandate reference.
        assertFailsWithMessage<IllegalArgumentException>("unreferenced disclosures") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$bareJwt~$disc~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n" },
                checkAudience = { it == "a" },
                checkCreationTime = { it == actors.now },
            )
        }
    }

    /**
     * **ELI5 — Stopping replayed checkouts and mismatched OpenID4VP or ISO 18013-5 consent proofs:**
     *
     * Verifiers check that the terminal signed message was minted for *this* challenge (`nonce`),
     * for *this* recipient (`aud`), and within an acceptable time (`iat` / `checkCreationTime`).
     * Missing `iat` or failing any predicate rejects the checkout immediately.
     *
     * For OpenID4VP flows, missing `transaction_data_hashes`, unexpected extra hashes, corrupted
     * base64url encodings, and wrong hash bytes are refused. For ISO 18013-5 flows, missing or
     * mismatched transaction response claims, non-object claims, unexpected
     * `transaction_data_hashes`, and mixed OpenID4VP + ISO 18013-5 lists are refused across both
     * `dSD-JWT` and `dSD-JWT+KB`.
     */
    @Test
    fun rejectsStaleFreshnessClaimsAndInvalidTransactionData() = runTest {
        val actors = createActors()
        val rootStr = actors.rootCredential.compactSerialization
        val disc1 = arrayDisclosure(closedPaymentMandate(100), salt = "salt-f-1234567890ab")
        val d1 = digestOf(disc1)

        // 1. `nonce`, `aud`, and `creationTime` predicate failures
        val singleValid = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-ok",
            audience = "aud-ok",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        )
        assertFailsWithMessage<IllegalStateException>("Failed verification of nonce") {
            singleValid.verify(actors.issuer.privateKey.publicKey, { false }, { it == "aud-ok" }, { it == actors.now })
        }
        assertFailsWithMessage<IllegalStateException>("Failed verification of audience") {
            singleValid.verify(actors.issuer.privateKey.publicKey, { it == "n-ok" }, { false }, { it == actors.now })
        }
        assertFailsWithMessage<IllegalStateException>("Failed verification of creationTime") {
            singleValid.verify(actors.issuer.privateKey.publicKey, { it == "n-ok" }, { it == "aud-ok" }, { false })
        }

        // 2. Missing `iat` claim on KB-SD-JWT
        val missingIatJwt = buildRawKbSdJwt(
            type = DelegatedSdJwt.TYPE_KB_SD_JWT,
            signingKey = actors.holderKey,
            precedingCompactSerialization = rootStr,
            nonce = "n-ok",
            audience = "aud-ok",
            creationTime = Instant.DISTANT_PAST, // omits `iat`
            delegatePayloadElements = listOf(buildJsonObject { put("...", d1) }),
        )
        assertFailsWithMessage<IllegalStateException>("Missing 'iat' claim") {
            DelegatedSdJwt.fromCompactSerialization("$rootStr~$missingIatJwt~$disc1~").verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-ok" },
                checkAudience = { it == "aud-ok" },
                checkCreationTime = { true },
            )
        }

        // 3. OpenID4VP transaction data validation (missing, unexpected, bad encoding, mismatch)
        val txData = TransactionData(
            type = TestTransactionType,
            payload = "delegate",
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"delegate"}""".encodeToByteArray()),
        )
        assertFailsWithMessage<IllegalStateException>("Transaction data was not processed") {
            singleValid.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-ok" },
                checkAudience = { it == "aud-ok" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(txData),
            )
        }

        val withInvalidBase64TxHash = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-tx",
            audience = "aud-tx",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add("wrong-tx-hash") } // length 13 -> invalid base64url
        }
        assertFailsWithMessage<IllegalStateException>("Unexpected 'transaction_data_hashes'") {
            withInvalidBase64TxHash.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-tx" },
                checkAudience = { it == "aud-tx" },
                checkCreationTime = { it == actors.now },
                transactionData = emptyList(),
            )
        }
        assertFailsWithMessage<IllegalStateException>("Invalid transaction data hash value") {
            withInvalidBase64TxHash.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-tx" },
                checkAudience = { it == "aud-tx" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(txData),
            )
        }

        val withMismatchedTxHash = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-tx2",
            audience = "aud-tx2",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add("d3JvbmctdHgtaGFzaA") } // valid base64url, wrong bytes
        }
        assertFailsWithMessage<IllegalStateException>("Transaction data hash mismatch") {
            withMismatchedTxHash.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-tx2" },
                checkAudience = { it == "aud-tx2" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(txData),
            )
        }

        // 4. ISO 18013-5 transaction data negative checks (dSD-JWT and dSD-JWT+KB)
        val isoTx = TransactionData(
            type = IsoTestTransactionType,
            payload = "approve-150",
            protocol = TransactionProtocol.ISO_18013_5,
            rawBytes = ByteString("""{"type":"org.example.iso_tx"}""".encodeToByteArray()),
        )
        assertFailsWithMessage<IllegalStateException>("Missing or invalid 'doc_request_id'") {
            singleValid.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-ok" },
                checkAudience = { it == "aud-ok" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        }

        val badIsoConfirmationDsdJwt = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-iso-bad",
            audience = "aud-iso-bad",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        ) {
            putJsonObject(IsoTestTransactionType.kbJwtResponseClaimName) {
                put("doc_request_id", 0)
                put("confirmation", "wrong-amount")
            }
        }
        assertFailsWithMessage<IllegalStateException>("Transaction confirmation mismatch") {
            badIsoConfirmationDsdJwt.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-iso-bad" },
                checkAudience = { it == "aud-iso-bad" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        }

        val nonObjectIsoClaim = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-iso-str",
            audience = "aud-iso-str",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
            creationTime = actors.now,
        ) {
            put(IsoTestTransactionType.kbJwtResponseClaimName, "not-an-object")
        }
        assertFailsWithMessage<IllegalStateException>("Invalid '${IsoTestTransactionType.kbJwtResponseClaimName}'") {
            nonObjectIsoClaim.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-iso-str" },
                checkAudience = { it == "aud-iso-str" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        }

        assertFailsWithMessage<IllegalStateException>("Unexpected 'transaction_data_hashes' in ISO 18013-5") {
            withMismatchedTxHash.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-tx2" },
                checkAudience = { it == "aud-tx2" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        }

        val openHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-iso-kb0",
            audience = "aud-iso-kb0",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now - 5.seconds,
        )
        val badIsoKeyBound = openHop.present(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "n-iso-kb1",
            audience = "aud-iso-kb1",
            creationTime = actors.now,
        ) {
            putJsonObject(IsoTestTransactionType.kbJwtResponseClaimName) {
                put("doc_request_id", 0)
                put("confirmation", "wrong-kb-confirmation")
            }
        }
        assertFailsWithMessage<IllegalStateException>("Transaction confirmation mismatch") {
            badIsoKeyBound.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-iso-kb1" },
                checkAudience = { it == "aud-iso-kb1" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        }

        // Mixed ISO 18013-5 and OpenID4VP transaction data list refused
        assertFailsWithMessage<IllegalStateException>("Cannot mix ISO 18013-5 and OpenID4VP transaction data") {
            singleValid.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-ok" },
                checkAudience = { it == "aud-ok" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(txData, isoTx),
            )
        }
    }

    /**
     * **ELI5 — Developer guardrails so callers cannot mint broken or already-sealed chains:**
     *
     * Fail-fast checks on creation ensure callers cannot mint empty delegations, sign with the
     * wrong key, use weak <128-bit salts, put `_sd_alg` inside a mandate, pass a 3-element object
     * disclosure instead of an array disclosure, duplicate disclosures, combine conflicting payload
     * options, or overwrite reserved claims.
     *
     * They also enforce lifecycle immutability: once `present()` seals a chain into a finalized
     * `dSD-JWT+KB` (`keyBound = true`), you cannot append another hop (`delegate()`), stamp
     * another `KB-JWT` (`present()`), or redact its final hop (`filterDelegation()`).
     */
    @Test
    fun rejectsInvalidCreationAndFilterArguments() = runTest {
        val actors = createActors()

        assertFailsWithMessage<IllegalArgumentException>("must not be empty") {
            actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "n",
                audience = "a",
                delegatePayloads = emptyList(),
                creationTime = actors.now,
            )
        }
        assertFailsWithMessage<IllegalArgumentException>("does not match key in 'cnf'") {
            actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.untrustedKey, Algorithm.ES256),
                nonce = "n",
                audience = "a",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
                creationTime = actors.now,
            )
        }
        assertFailsWithMessage<IllegalArgumentException>("at least 128") {
            actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "n",
                audience = "a",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
                saltSizeNumBits = 64,
                creationTime = actors.now,
            )
        }
        assertFailsWithMessage<IllegalArgumentException>("'_sd_alg'") {
            actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "n",
                audience = "a",
                delegatePayloads = listOf(
                    DelegatePayload.fromJsonObject(
                        buildJsonObject {
                            put("vct", "mandate.payment.1")
                            put("_sd_alg", "sha-256")
                        }
                    )
                ),
                creationTime = actors.now,
            )
        }
        assertFailsWithMessage<IllegalArgumentException>("array disclosure") {
            actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "n",
                audience = "a",
                delegatePayloads = listOf(
                    DelegatePayload.fromArrayDisclosure(objectDisclosure("foo", closedPaymentMandate()))
                ),
                creationTime = actors.now,
            )
        }
        val dupDisc = arrayDisclosure(closedPaymentMandate(), salt = "salt-dup-1234567890a")
        assertFailsWithMessage<IllegalArgumentException>("Duplicate disclosure") {
            actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "n",
                audience = "a",
                delegatePayloads = listOf(
                    DelegatePayload.fromArrayDisclosure(dupDisc),
                    DelegatePayload.fromArrayDisclosure(dupDisc),
                ),
                creationTime = actors.now,
            )
        }
        // Input validation cannot detect a collision with a disclosure generated during signing.
        val generatedCollision = arrayDisclosure(closedPaymentMandate(), Random(42).getRandomSalt(128))
        val clearPayload = DelegatePayload.fromJsonObject(closedPaymentMandate())
        val encodedPayload = DelegatePayload.fromArrayDisclosure(generatedCollision)
        for (payloads in listOf(listOf(clearPayload, encodedPayload), listOf(encodedPayload, clearPayload))) {
            SdJwtDelegation(delegatePayloads = payloads).requireValid()
            assertFailsWithMessage<IllegalArgumentException>("Duplicate disclosure") {
                actors.rootCredential.delegate(
                    signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                    nonce = "n",
                    audience = "a",
                    delegatePayloads = payloads,
                    random = Random(42),
                    saltSizeNumBits = 128,
                    creationTime = actors.now,
                )
            }
        }
        assertFailsWithMessage<IllegalArgumentException>("Cannot specify both") {
            DelegatePayload.fromJsonObject(
                content = closedPaymentMandate(),
                disclosureMetadata = DisclosureMetadata.All,
                disclosures = listOf(dupDisc),
            )
        }
        assertFailsWithMessage<IllegalArgumentException>("reserved claim 'delegate_payload'") {
            actors.rootCredential.delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "n",
                audience = "a",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedPaymentMandate())),
                creationTime = actors.now,
            ) {
                put("delegate_payload", JsonArray(emptyList()))
            }
        }

        // Already `keyBound` DelegatedSdJwt rejects delegate(), present(), and filterDelegation().
        val keyBound = actors.rootCredential
            .delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "n0",
                audience = "a0",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
                creationTime = actors.now - 1.seconds,
            )
            .present(
                signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
                nonce = "n1",
                audience = "a1",
                creationTime = actors.now,
            )
        assertFailsWithMessage<IllegalArgumentException>("already has final key binding") {
            keyBound.delegate(
                signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
                nonce = "n2",
                audience = "a2",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(closedCheckoutMandate())),
                creationTime = actors.now,
            )
        }
        assertFailsWithMessage<IllegalArgumentException>("already has final key binding") {
            keyBound.present(
                signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
                nonce = "n2",
                audience = "a2",
                creationTime = actors.now,
            )
        }
        assertFailsWithMessage<IllegalStateException>("Cannot filter the final delegation hop") {
            keyBound.filterDelegation(listOf(buildJsonArray { add("delegate_payload") }))
        }
    }

    private class DelegatingOpenIdTxType(
        identifier: String = "org.example.delegate",
    ) : TransactionType<JsonObject>(
        displayName = "Delegating Transaction",
        identifier = identifier,
    ) {
        val recordedBatches = mutableListOf<List<TransactionData<JsonObject>>>()

        override val delegates: Boolean
            get() = true

        override suspend fun verifySdJwtDelegation(
            transactionData: List<TransactionData<JsonObject>>,
            delegation: VerifiedDelegatedSdJwt,
        ) {
            recordedBatches.add(transactionData)
            val expected = transactionData.map { it.payload }
            if (delegation.finalDelegatePayloads != expected) {
                throw IllegalStateException("Delegated mandates do not match requested transaction data")
            }
        }
    }

    private class DelegatingIsoTxType(
        identifier: String = "org.example.delegate_iso",
        private val expectedDocRequestId: Int = 0,
    ) : TransactionType<JsonObject>(
        displayName = "ISO Delegating Transaction",
        identifier = identifier,
    ) {
        override val delegates: Boolean
            get() = true

        override suspend fun verifySdJwtResponse(
            transactionData: TransactionData<JsonObject>,
            responseClaims: Map<String, JsonElement>,
        ) {
            if (responseClaims["doc_request_id"] != JsonPrimitive(expectedDocRequestId)) {
                throw IllegalStateException(
                    "Missing or invalid 'doc_request_id' in ISO 18013-5 transaction response"
                )
            }
        }

        override suspend fun verifySdJwtDelegation(
            transactionData: List<TransactionData<JsonObject>>,
            delegation: VerifiedDelegatedSdJwt,
        ) {
            val expected = transactionData.map { it.payload }
            if (delegation.finalDelegatePayloads != expected) {
                throw IllegalStateException("Delegated mandates do not match requested transaction data")
            }
        }
    }

    private object UnimplementedDelegatingTxType : TransactionType<String>(
        displayName = "Unimplemented Delegating Transaction",
        identifier = "org.example.unimplemented_delegate",
    ) {
        override val delegates: Boolean
            get() = true
    }

    @Test
    fun verifiesDelegatedMandateBindingAndPositiveControls() = runTest {
        val actors = createActors()
        val mandate1 = closedPaymentMandate(15000)
        val mandate2 = closedPaymentMandate(25000)
        val delegateType = DelegatingOpenIdTxType()
        val tx1 = TransactionData(
            type = delegateType,
            payload = mandate1,
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"org.example.delegate","n":1}""".encodeToByteArray()),
        )
        val tx2 = TransactionData(
            type = delegateType,
            payload = mandate2,
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"org.example.delegate","n":2}""".encodeToByteArray()),
        )
        val tx1Hash = tx1.computeHash().toBase64Url()
        val tx2Hash = tx2.computeHash().toBase64Url()

        // 1. Single-mandate OpenID4VP delegating transaction succeeds
        val singleHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-single",
            audience = "aud-single",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate1)),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add(tx1Hash) }
        }
        val singleVerified = singleHop.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-single" },
            checkAudience = { it == "aud-single" },
            checkCreationTime = { it == actors.now },
            transactionData = listOf(tx1),
        )
        assertEquals(listOf(mandate1), singleVerified.finalDelegatePayloads)

        // 2. Multi-item OpenID4VP delegating transaction passes all items in order in one call
        delegateType.recordedBatches.clear()
        val multiHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-multi",
            audience = "aud-multi",
            delegatePayloads = listOf(
                DelegatePayload.fromJsonObject(mandate1),
                DelegatePayload.fromJsonObject(mandate2),
            ),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") {
                add(tx1Hash)
                add(tx2Hash)
            }
        }
        val multiVerified = multiHop.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-multi" },
            checkAudience = { it == "aud-multi" },
            checkCreationTime = { it == actors.now },
            transactionData = listOf(tx1, tx2),
            allowMultipleDelegatePayloads = true,
        )
        assertEquals(listOf(mandate1, mandate2), multiVerified.finalDelegatePayloads)
        assertEquals(listOf(listOf(tx1, tx2)), delegateType.recordedBatches)

        // 3. Multi-hop dSD-JWT answering a delegating transaction on the final hop succeeds
        val twoHop = actors.rootCredential
            .delegate(
                signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
                nonce = "n-hop0",
                audience = "aud-hop0",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
                creationTime = actors.now - 2.seconds,
            )
            .delegate(
                signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
                nonce = "n-hop1",
                audience = "aud-hop1",
                delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate1)),
                creationTime = actors.now,
            ) {
                putJsonArray("transaction_data_hashes") { add(tx1Hash) }
            }
        val twoHopVerified = twoHop.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-hop1" },
            checkAudience = { it == "aud-hop1" },
            checkCreationTime = { it == actors.now },
            transactionData = listOf(tx1),
        )
        assertEquals(listOf(mandate1), twoHopVerified.finalDelegatePayloads)

        // 4. ISO/IEC 18013-5 delegating transaction succeeds when doc_request_id and mandates match
        val isoDelegateType = DelegatingIsoTxType()
        val isoTx = TransactionData(
            type = isoDelegateType,
            payload = mandate1,
            protocol = TransactionProtocol.ISO_18013_5,
            rawBytes = ByteString("""{"type":"org.example.delegate_iso"}""".encodeToByteArray()),
        )
        val isoDelegated = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-iso",
            audience = "aud-iso",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate1)),
            creationTime = actors.now,
        ) {
            putJsonObject(isoDelegateType.kbJwtResponseClaimName) {
                put("doc_request_id", 0)
            }
        }
        val isoVerified = isoDelegated.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-iso" },
            checkAudience = { it == "aud-iso" },
            checkCreationTime = { it == actors.now },
            transactionData = listOf(isoTx),
        )
        assertEquals(listOf(mandate1), isoVerified.finalDelegatePayloads)

        // 5. Combined delegating + non-delegating transaction in one presentation succeeds
        val plainTx = TransactionData(
            type = TestTransactionType,
            payload = "plain-ok",
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"org.example.test"}""".encodeToByteArray()),
        )
        val plainTxHash = plainTx.computeHash().toBase64Url()
        val combinedHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-comb",
            audience = "aud-comb",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate1)),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") {
                add(tx1Hash)
                add(plainTxHash)
            }
        }
        combinedHop.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-comb" },
            checkAudience = { it == "aud-comb" },
            checkCreationTime = { it == actors.now },
            transactionData = listOf(tx1, plainTx),
        )

        // 6. Downstream dSD-JWT+KB continues to succeed with empty and non-delegating transaction data
        val downstreamOpen = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-ds0",
            audience = "aud-ds0",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now - 1.seconds,
        )
        val downstreamEmpty = downstreamOpen.present(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "n-ds-empty",
            audience = "aud-ds-empty",
            creationTime = actors.now,
        )
        downstreamEmpty.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-ds-empty" },
            checkAudience = { it == "aud-ds-empty" },
            checkCreationTime = { it == actors.now },
            transactionData = emptyList(),
        )
        val downstreamPlain = downstreamOpen.present(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "n-ds-plain",
            audience = "aud-ds-plain",
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add(plainTxHash) }
        }
        downstreamPlain.verify(
            issuerKey = actors.issuer.privateKey.publicKey,
            checkNonce = { it == "n-ds-plain" },
            checkAudience = { it == "aud-ds-plain" },
            checkCreationTime = { it == actors.now },
            transactionData = listOf(plainTx),
        )
    }

    @Test
    fun rejectsUnboundTamperedInjectedAndDowngradedDelegations() = runTest {
        val actors = createActors()
        val mandate1 = closedPaymentMandate(15000)
        val mandate2 = closedPaymentMandate(25000)
        val evilMandate = closedPaymentMandate(999999)
        val delegateType = DelegatingOpenIdTxType()
        val secondDelegateType = DelegatingOpenIdTxType("org.example.delegate_second")
        val isoDelegateType = DelegatingIsoTxType()

        val tx1 = TransactionData(
            type = delegateType,
            payload = mandate1,
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"org.example.delegate","n":1}""".encodeToByteArray()),
        )
        val tx2 = TransactionData(
            type = delegateType,
            payload = mandate2,
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"org.example.delegate","n":2}""".encodeToByteArray()),
        )
        val txSecond = TransactionData(
            type = secondDelegateType,
            payload = mandate1,
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"org.example.delegate_second","n":1}""".encodeToByteArray()),
        )
        val isoTx = TransactionData(
            type = isoDelegateType,
            payload = mandate1,
            protocol = TransactionProtocol.ISO_18013_5,
            rawBytes = ByteString("""{"type":"org.example.delegate_iso"}""".encodeToByteArray()),
        )
        val unimplTx = TransactionData(
            type = UnimplementedDelegatingTxType,
            payload = "unimpl",
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = ByteString("""{"type":"org.example.unimplemented_delegate"}""".encodeToByteArray()),
        )

        val tx1Hash = tx1.computeHash().toBase64Url()
        val tx2Hash = tx2.computeHash().toBase64Url()
        val txSecondHash = txSecond.computeHash().toBase64Url()
        val unimplHash = unimplTx.computeHash().toBase64Url()

        // 1. OpenID4VP mandate substitution: valid transaction_data_hashes, different mandate terms
        val openIdSwapped = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-swap",
            audience = "aud-swap",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(evilMandate)),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add(tx1Hash) }
        }
        assertFailsWithMessage<IllegalStateException>("Delegated mandates do not match requested transaction data") {
            openIdSwapped.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-swap" },
                checkAudience = { it == "aud-swap" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(tx1),
            )
        }

        // 2. ISO 18013-5 mandate substitution: valid doc_request_id, different mandate terms
        val isoSwapped = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-iso-swap",
            audience = "aud-iso-swap",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(evilMandate)),
            creationTime = actors.now,
        ) {
            putJsonObject(isoDelegateType.kbJwtResponseClaimName) {
                put("doc_request_id", 0)
            }
        }
        assertFailsWithMessage<IllegalStateException>("Delegated mandates do not match requested transaction data") {
            isoSwapped.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-iso-swap" },
                checkAudience = { it == "aud-iso-swap" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        }

        // 3a. Extra injected mandate [requested, evil] rejected even with allowMultipleDelegatePayloads = true
        val injectedHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-inj",
            audience = "aud-inj",
            delegatePayloads = listOf(
                DelegatePayload.fromJsonObject(mandate1),
                DelegatePayload.fromJsonObject(evilMandate),
            ),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add(tx1Hash) }
        }
        assertFailsWithMessage<IllegalStateException>("Delegated mandates do not match requested transaction data") {
            injectedHop.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-inj" },
                checkAudience = { it == "aud-inj" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(tx1),
                allowMultipleDelegatePayloads = true,
            )
        }

        // 3b. Missing second mandate when two were requested
        val missingSecondHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-miss",
            audience = "aud-miss",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate1)),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") {
                add(tx1Hash)
                add(tx2Hash)
            }
        }
        assertFailsWithMessage<IllegalStateException>("Delegated mandates do not match requested transaction data") {
            missingSecondHop.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-miss" },
                checkAudience = { it == "aud-miss" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(tx1, tx2),
                allowMultipleDelegatePayloads = true,
            )
        }

        // 3c. Reordered mandates [mandate2, mandate1] when [tx1, tx2] were requested
        val reorderedHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-order",
            audience = "aud-order",
            delegatePayloads = listOf(
                DelegatePayload.fromJsonObject(mandate2),
                DelegatePayload.fromJsonObject(mandate1),
            ),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") {
                add(tx1Hash)
                add(tx2Hash)
            }
        }
        assertFailsWithMessage<IllegalStateException>("Delegated mandates do not match requested transaction data") {
            reorderedHop.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-order" },
                checkAudience = { it == "aud-order" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(tx1, tx2),
                allowMultipleDelegatePayloads = true,
            )
        }

        // 4. Fail-closed default when delegating TransactionType does not override verifySdJwtDelegation
        val unimplHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-unimpl",
            audience = "aud-unimpl",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate1)),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add(unimplHash) }
        }
        assertFailsWithMessage<IllegalStateException>("must override verifySdJwtDelegation()") {
            unimplHop.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-unimpl" },
                checkAudience = { it == "aud-unimpl" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(unimplTx),
            )
        }

        // 5. Two distinct delegating TransactionTypes in one presentation are rejected
        val twoTypesHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-two-types",
            audience = "aud-two-types",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(mandate1)),
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") {
                add(tx1Hash)
                add(txSecondHash)
            }
        }
        assertFailsWithMessage<IllegalStateException>("At most one transaction type may request a delegation") {
            twoTypesHop.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-two-types" },
                checkAudience = { it == "aud-two-types" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(tx1, txSecond),
            )
        }

        // 6. Plain SdJwtKb downgrade rejected across OpenID4VP and ISO 18013-5
        val plainOpenIdKb = actors.rootCredential.present(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-plain-oid",
            audience = "aud-plain-oid",
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add(tx1Hash) }
        }
        assertFailsWithMessage<IllegalStateException>("requires a Delegated SD-JWT presentation") {
            plainOpenIdKb.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-plain-oid" },
                checkAudience = { it == "aud-plain-oid" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(tx1),
            )
        }
        val plainIsoKb = actors.rootCredential.present(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-plain-iso",
            audience = "aud-plain-iso",
            creationTime = actors.now,
        ) {
            putJsonObject(isoDelegateType.kbJwtResponseClaimName) {
                put("doc_request_id", 0)
            }
        }
        assertFailsWithMessage<IllegalStateException>("requires a Delegated SD-JWT presentation") {
            plainIsoKb.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-plain-iso" },
                checkAudience = { it == "aud-plain-iso" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        }

        // 7. dSD-JWT+KB hop-confusion / replay rejected across OpenID4VP and ISO 18013-5
        val openHop = actors.rootCredential.delegate(
            signingKey = AsymmetricKey.anonymous(actors.holderKey, Algorithm.ES256),
            nonce = "n-open0",
            audience = "aud-open0",
            delegatePayloads = listOf(DelegatePayload.fromJsonObject(openCheckoutMandate(actors.agentKey))),
            creationTime = actors.now - 1.seconds,
        )
        val replayedOpenIdDsdJwtKb = openHop.present(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "n-replay-oid",
            audience = "aud-replay-oid",
            creationTime = actors.now,
        ) {
            putJsonArray("transaction_data_hashes") { add(tx1Hash) }
        }
        assertFailsWithMessage<IllegalStateException>(
            "must be answered by a terminal KB-SD-JWT delegation hop, not a trailing KB-JWT"
        ) {
            replayedOpenIdDsdJwtKb.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-replay-oid" },
                checkAudience = { it == "aud-replay-oid" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(tx1),
            )
        }
        val replayedIsoDsdJwtKb = openHop.present(
            signingKey = AsymmetricKey.anonymous(actors.agentKey, Algorithm.ES256),
            nonce = "n-replay-iso",
            audience = "aud-replay-iso",
            creationTime = actors.now,
        ) {
            putJsonObject(isoDelegateType.kbJwtResponseClaimName) {
                put("doc_request_id", 0)
            }
        }
        assertFailsWithMessage<IllegalStateException>(
            "must be answered by a terminal KB-SD-JWT delegation hop, not a trailing KB-JWT"
        ) {
            replayedIsoDsdJwtKb.verify(
                issuerKey = actors.issuer.privateKey.publicKey,
                checkNonce = { it == "n-replay-iso" },
                checkAudience = { it == "aud-replay-iso" },
                checkCreationTime = { it == actors.now },
                transactionData = listOf(isoTx),
            )
        }
    }
}
