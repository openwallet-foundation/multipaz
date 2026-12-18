package org.multipaz.utopia.knowntypes

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import org.multipaz.credential.Credential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.cbor.DataItem
import org.multipaz.documenttype.SdJwtDelegation
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.openid.OpenID4VP
import org.multipaz.presentment.TransactionData
import org.multipaz.util.toBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.sdjwt.Disclosure
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.DelegatePayload
import org.multipaz.sdjwt.VerifiedDelegatedSdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.requireValid

/**
 * Mandate delegation, as defined by the
 * [Agent Payments Protocol](https://github.com/google-agentic-commerce/AP2)
 * (`docs/ap2/agent_authorization.md`, "Delegation using OpenID4VP").
 *
 * A user authorizes an agent to act later, when they are no longer present — "this assistant may
 * buy groceries, up to $50 a shop, until December". The verifier puts that Mandate Content in a
 * `transaction_data` entry of type `delegate`, and the wallet binds it into a KB-SD-JWT hop;
 * the signature with the credential's key is the authorization.
 *
 * Requests come in two forms, because the documents disagree: AP2 sends the mandates in the
 * clear as `delegate_payload`, while
 * [Delegate SD-JWT](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-delegate-sd-jwt) §7.1
 * sends one array disclosure in `delegate_payload_disclosure`. Both are accepted (see
 * [Payload]) and answered alike: disclosure digests go in the hop's `delegate_payload` and
 * the disclosures follow the hop, a Delegated SD-JWT (§5.1.1),
 * `<SD-JWT>~~<KB-SD-JWT>~<disclosures>~`.
 *
 * AP2 requires the Mandate Content to be shown to the user on a Trusted Surface before it is
 * signed, and the wallet is that surface. This type only reads and answers the protocol, and
 * refuses mandates that cannot be shown; [DelegateMandateText] puts them into words. The holder
 * accepts the permission as a whole — the mandate details page carries the acceptance box — and
 * presentment is refused without that acceptance ([requiresUserAcceptance],
 * [UserInput]).
 *
 * Registered by [addUtopiaTypes]; the SDK's default Compose and SwiftUI renderers show
 * the mandates and collect acceptance. Presentment refuses types without a renderer.
 */
object DelegateTransaction : TransactionType<DelegateTransaction.Payload>(
    displayName = "Delegate authorization",
    identifier = "delegate",
) {
    /**
     * Answered by a Delegated SD-JWT (see [generateSdJwtDelegation]): the items of a request, one
     * per mandate in Delegate SD-JWT §7.1, are answered together by one hop.
     */
    override val delegates: Boolean
        get() = true

    /**
     * AP2 requires the holder to accept the Mandate Content on the Trusted Surface: presentment
     * is refused unless the wallet supplies a renderer that shows every mandate and collects
     * [UserInput] — the SDK's default renderers do, on the mandate details page.
     */
    override val requiresUserAcceptance: Boolean = true

    override fun isUserInputAccepted(userInput: TransactionUserInput?): Boolean =
        userInput is UserInput && userInput.accepted

    /**
     * Verifies that the presentation contains exactly one delegation hop and that it uses the
     * digest selected from the request. The hop must disclose the resolved mandates in request order.
     *
     * @param transactionData the delegate items from the original request, in order.
     * @param delegation the cryptographically verified delegation.
     * @throws IllegalStateException if the hop count, digest or mandates differ from the request,
     *   or if the request's mandates cannot be resolved and validated.
     * @throws CancellationException if verification is cancelled.
     */
    @Throws(IllegalStateException::class, CancellationException::class)
    override suspend fun verifySdJwtDelegation(
        transactionData: List<TransactionData<Payload>>,
        delegation: VerifiedDelegatedSdJwt,
    ) {
        check(delegation.delegations.size == 1) {
            "AP2 delegation must contain exactly one hop"
        }
        val requested = try {
            val digest = selectDelegationDigest(transactionData)
            val signedDigest = delegation.delegations.single().kbSdJwt.jwtBody[SD_ALG_CLAIM]
                ?: JsonPrimitive(Algorithm.SHA256.hashAlgorithmName)
            check(signedDigest == JsonPrimitive(digest.hashAlgorithmName)) {
                "The AP2 delegation uses a different digest than the request"
            }
            transactionData.flatMap { requireShowable(it.payload, digest) }
        } catch (err: IllegalArgumentException) {
            throw IllegalStateException("Invalid requested delegation", err)
        }
        check(requested == delegation.finalDelegatePayloads) {
            "The delegated mandates are not the ones the request asked for"
        }
    }

    /**
     * User input recording that the holder has read and accepted the mandates on the details
     * page. Not included in the response: the response carries the mandates themselves, signed,
     * which is the proof of what was approved.
     *
     * @property accepted whether the holder accepted the displayed mandates.
     */
    data class UserInput(
        val accepted: Boolean = false,
    ) : TransactionUserInput() {
        override fun generateMdocResponseElements(
            transactionData: TransactionData<*>,
            credential: Credential
        ): Map<String, DataItem> = emptyMap()

        override fun generateSdJwtResponseClaims(
            transactionData: TransactionData<*>,
            credential: Credential
        ): Map<String, JsonElement> = emptyMap()
    }

    /**
     * The KB-SD-JWT claim carrying the digest of the Mandate Content (Delegate SD-JWT §7.1).
     *
     * No leading underscore: the draft's source writes it in Markdown italics around an escaped
     * underscore, which datatracker renders as `_delegate_payload_`. §7.1's prose spells it plainly.
     */
    const val DELEGATE_PAYLOAD_CLAIM = "delegate_payload"

    /** The `format` of a request whose mandate ends the chain (§7.1). */
    const val FORMAT_DSD_JWT = "dSD-JWT"

    /** The `format` of a request whose mandate names a further key in `cnf` (§7.1). */
    const val FORMAT_DSD_JWT_KB = "dSD-JWT+KB"

    /** The values §7.1 allows for the request's `format`. */
    val FORMATS = listOf(FORMAT_DSD_JWT, FORMAT_DSD_JWT_KB)

    /** The `format` AP2 sends with mandates in the clear: the VDC format of the returned mandate. */
    const val AP2_FORMAT = "dc+sd-jwt"

    /**
     * One mandate being delegated.
     *
     * @property disclosure the Array Disclosure carrying it, `base64url(JSON([salt, content]))`;
     *   the KB-SD-JWT digest is computed over these bytes and they follow the KB-SD-JWT unchanged.
     * @property content the Mandate Content, for display.
     */
    data class Mandate(
        val disclosure: String,
        val content: JsonObject,
    ) {
        companion object {
            /**
             * A mandate for [content] given in the clear, as AP2 sends it: its Array Disclosure is
             * `base64url(JSON([salt, content]))` (RFC 9901 §4.2.4.2) with a fresh 128-bit salt, so a
             * mandate the agent later withholds cannot be guessed from its digest.
             *
             * @param content the clear mandate to disclose.
             * @param random the source of the salt; a test can seed it.
             * @return the mandate with its freshly salted disclosure.
             */
            fun fromContent(content: JsonObject, random: Random = Crypto.secureRandom): Mandate {
                val disclosure = JsonArray(
                    listOf(JsonPrimitive(ByteString(random.nextBytes(16)).toBase64Url()), content)
                ).toString().encodeToByteString().toBase64Url()
                return Mandate(disclosure, content)
            }
        }
    }

    /**
     * What a delegate transaction data item asks the wallet to sign. The two documents that define
     * it disagree on how a request carries its mandates, and verifiers send both, so there is one
     * subtype per form and each holds only what its form can carry.
     *
     * @property format the delegation format: one of [FORMATS] for [DelegateSdJwt]
     *   (Delegate SD-JWT §7.1), [AP2_FORMAT] for [Ap2].
     * @property mandates the mandates, in request order.
     * @property delegateDisclosures optional disclosures of the selectively disclosable claims
     *   within [mandates], as they arrived.
     */
    sealed class Payload {
        abstract val format: String
        abstract val mandates: List<Mandate>
        abstract val delegateDisclosures: List<String>?

        /**
         * The resolved mandates on the payload copy returned by
         * [DelegateTransaction.validateTransactionRequest]. The renderer reads these terms
         * without hashing disclosures during composition. The original payload and an ordinary
         * data class copy have `null` here and must be validated before rendering or signing.
         */
        var resolvedMandates: List<JsonObject>? = null
            private set

        internal var validatedDigest: Algorithm? = null
            private set

        internal fun validatedCopy(mandates: List<JsonObject>, digest: Algorithm): Payload {
            val result = when (this) {
                is Ap2 -> copy()
                is DelegateSdJwt -> copy()
            }
            result.resolvedMandates = mandates
            result.validatedDigest = digest
            return result
        }

        /**
         * Delegate SD-JWT §7.1: one `delegate_payload_disclosure`, made by the verifier.
         *
         * @property mandate the one mandate the disclosure carries.
         * @property format `dSD-JWT` or `dSD-JWT+KB`.
         * @throws IllegalArgumentException if [format] is not one of [FORMATS].
         */
        data class DelegateSdJwt(
            val mandate: Mandate,
            override val format: String,
            override val delegateDisclosures: List<String>? = null,
        ) : Payload() {
            init {
                require(format in FORMATS) {
                    "'format' is '$format', but §7.1 allows only ${FORMATS.joinToString(" or ")}"
                }
                require((format == FORMAT_DSD_JWT_KB) == ("cnf" in mandate.content)) {
                    "'format' must be '$FORMAT_DSD_JWT_KB' exactly when the mandate carries 'cnf'"
                }
            }

            override val mandates get() = listOf(mandate)
        }

        /**
         * AP2: `delegate_payload`, an array of mandates in the clear. The wallet makes their
         * disclosures (see [Mandate.fromContent]), so the same ones are shown, digested and
         * returned. The format is always [AP2_FORMAT].
         *
         * @property mandates one or more mandates.
         * @throws IllegalArgumentException if [mandates] is empty.
         */
        data class Ap2(
            override val mandates: List<Mandate>,
            override val delegateDisclosures: List<String>? = null,
        ) : Payload() {
            init {
                require(mandates.isNotEmpty()) { "'delegate_payload' is empty — nothing to authorize" }
            }

            override val format get() = AP2_FORMAT
        }
    }

    /**
     * The Mandate Content carried by an Array Disclosure — `base64url(JSON([salt, value]))`,
     * RFC 9901 §4.2.4.2.
     *
     * @throws IllegalArgumentException if the disclosure is not a two-element array of a JSON object.
     */
    private fun mandateFromDisclosure(disclosure: String): JsonObject {
        val parsed = Disclosure.fromDisclosureString(disclosure)
        require(parsed.isArrayElement) { "A mandate must be an array disclosure [salt, object]" }
        return parsed.claimValue as? JsonObject
            ?: throw IllegalArgumentException("A mandate disclosure must contain a JSON object")
    }

    override fun serializeOpenId4VpRequest(
        payload: Payload,
        credentialIds: List<String>,
        hashAlgorithms: List<Algorithm>?
    ): String {
        val obj = buildMap {
            put("type", JsonPrimitive(identifier))
            put("format", JsonPrimitive(payload.format))
            put("credential_ids", JsonArray(credentialIds.map { JsonPrimitive(it) }))
            joseHashAlgorithms(hashAlgorithms)?.let {
                put("transaction_data_hashes_alg", JsonArray(it.map { alg -> JsonPrimitive(alg) }))
            }
            when (payload) {
                is Payload.DelegateSdJwt ->
                    put("delegate_payload_disclosure", JsonPrimitive(payload.mandate.disclosure))
                is Payload.Ap2 ->
                    put("delegate_payload", JsonArray(payload.mandates.map { it.content }))
            }
            payload.delegateDisclosures?.let { list ->
                put("delegate_disclosures", JsonArray(list.map { JsonPrimitive(it) }))
            }
        }
        return Json.encodeToString(JsonObject.serializer(), JsonObject(obj))
    }

    /**
     * Reads either request form: Delegate SD-JWT §7.1's `delegate_payload_disclosure`, or AP2's
     * `delegate_payload` of mandates in the clear, for which the wallet makes the disclosures here,
     * with fresh salts, so the same ones are shown, digested and returned.
     *
     * Those disclosures exist only in the parsed [Payload]: parsing the same request again makes
     * different ones. A verifier that re-parses a request must therefore not compare its
     * [Mandate.disclosure] values against another parse; the mandate content is what is stable.
     *
     * @throws IllegalArgumentException if a required member is missing or malformed, the request
     *   carries both forms, or a mandate has nothing that can be shown to the user.
     */
    override fun parseOpenId4VpRequest(jsonString: String): Payload =
        parseOpenId4VpRequest(jsonString, Crypto.secureRandom)

    /**
     * [parseOpenId4VpRequest] with the source of the salts given, so a test can seed it.
     *
     * @param random the source of the salts of the disclosures made for AP2's mandates.
     */
    internal fun parseOpenId4VpRequest(jsonString: String, random: Random): Payload {
        val obj = Json.parseToJsonElementBounded(jsonString).jsonObject
        require((obj["type"] as? JsonPrimitive)?.let { it.isString && it.content == identifier } == true) {
            "Invalid transaction type"
        }
        val format = (obj["format"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw IllegalArgumentException("Missing 'format' in delegate transaction data")
        val disclosureMember = obj["delegate_payload_disclosure"]
        val plainMember = obj["delegate_payload"]
        val payload = when {
            disclosureMember != null && plainMember != null -> throw IllegalArgumentException(
                "Delegate transaction data carries both 'delegate_payload_disclosure' and 'delegate_payload'"
            )
            disclosureMember != null -> {
                if (format !in FORMATS) {
                    throw IllegalArgumentException(
                        "'format' is '$format', but §7.1 allows only ${FORMATS.joinToString(" or ")}"
                    )
                }
                val disclosure = (disclosureMember as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw IllegalArgumentException("'delegate_payload_disclosure' must be a string")
                if (disclosure.isEmpty()) {
                    throw IllegalArgumentException("'delegate_payload_disclosure' is empty — nothing to authorize")
                }
                val content = mandateFromDisclosure(disclosure)
                Payload.DelegateSdJwt(
                    mandate = Mandate(disclosure, content),
                    format = format,
                    delegateDisclosures = parseDelegateDisclosures(obj),
                )
            }
            plainMember != null -> {
                if (format != AP2_FORMAT) {
                    throw IllegalArgumentException("'format' is '$format', but AP2 sends '$AP2_FORMAT'")
                }
                val contents = (plainMember as? JsonArray)?.map {
                    it as? JsonObject
                        ?: throw IllegalArgumentException("'delegate_payload' must hold mandate objects")
                } ?: throw IllegalArgumentException("'delegate_payload' must be an array")
                if (contents.isEmpty()) {
                    throw IllegalArgumentException("'delegate_payload' is empty — nothing to authorize")
                }
                Payload.Ap2(
                    mandates = contents.map { Mandate.fromContent(it, random) },
                    delegateDisclosures = parseDelegateDisclosures(obj),
                )
            }
            else -> throw IllegalArgumentException(
                "Missing 'delegate_payload_disclosure' or 'delegate_payload' in delegate transaction data"
            )
        }
        if (!payload.mandates.all { DelegateMandateText.namesOnlyShownKeys(it.content) }) {
            throw IllegalArgumentException(
                "a mandate names a 'cnf' key that cannot be shown to the user — " +
                    "refusing to request a signature for an agent they cannot see"
            )
        }
        // A mandate the consent screen cannot show must not be signable: the signature is the
        // authorization, so it cannot cover terms the person was never shown.
        //
        // This only checks that something can be shown. Terms behind digests are still digests at
        // this point, and reading them takes a hash, which this function cannot compute. Whether a
        // person can actually read the resolved mandate is checked in validateTransactionRequest().
        if (payload.mandates.any { DelegateMandateText.summarize(it.content).isEmpty() }) {
            throw IllegalArgumentException(
                "a mandate has nothing that can be shown to the user — " +
                    "refusing to request a signature over terms they cannot read"
            )
        }
        return payload
    }

    private fun parseDelegateDisclosures(obj: JsonObject): List<String>? =
        obj["delegate_disclosures"]?.let { disclosures ->
            (disclosures as? JsonArray)?.map { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                ?.takeIf { list -> list.all { !it.isNullOrEmpty() && '~' !in it } }
                ?.filterNotNull()
                ?: throw IllegalArgumentException("'delegate_disclosures' must be an array of disclosure strings")
        }

    /**
     * Delegation is the holder's signature over the mandate, so only a key-bound SD-JWT VC can
     * carry it; Delegate SD-JWT is SD-JWT syntax and has no mdoc equivalent.
     *
     * A malformed request is refused by [validateTransactionRequest], not here: it is not a
     * property of the credential.
     */
    override suspend fun isApplicable(
        transactionData: TransactionData<Payload>,
        credential: Credential
    ): Boolean {
        if (credential !is KeyBoundSdJwtVcCredential) return false
        return super.isApplicable(transactionData, credential)
    }

    /**
     * Resolves the item's mandates (see [resolveMandates]) and refuses what the person could not be
     * shown or what AP2 would not accept after they approved:
     *
     * - a mandate with nothing readable once its terms are resolved;
     * - a key (`cnf`) this wallet cannot show, judged on the resolved mandate: one behind a digest
     *   would otherwise be signed with no row, and the hop is still typed from the `cnf` in the
     *   clear, so it is typed as the end of the chain, which AP2's verifier rejects ("Terminal
     *   KB-SD-JWT MUST NOT carry a 'cnf' claim");
     * - a closed checkout whose `checkout_hash` is not the hash of its `checkout_jwt`, which is
     *   what AP2 defines it as: the screen shows the decoded JWT but the hash is what is signed.
     *
     * @return the resolved mandates.
     * @throws IllegalArgumentException if any of the above, or if [resolveMandates] refuses.
     */
    internal suspend fun requireShowable(payload: Payload, hashAlgorithms: List<Algorithm>?): List<JsonObject> {
        return requireShowable(payload, selectDigestFromOffers(listOf(hashAlgorithms)))
    }

    private suspend fun requireShowable(payload: Payload, digest: Algorithm): List<JsonObject> {
        val shown = resolveMandates(payload, digest)
        payload.mandates.zip(shown).forEach { (mandate, resolved) ->
            DelegateMandateText.validateMandateText(resolved)
            DelegateMandateText.requireNonInvertedAmountRanges(resolved)
            require(resolved["vct"]?.let { it is JsonPrimitive && it.isString && it.content.isNotEmpty() } != false) {
                "Invalid mandate vct"
            }
            requireCheckoutHashMatches(resolved, digest)
            require(DelegateMandateText.hasReadableLine(resolved)) {
                "a mandate has nothing that can be shown to the user — " +
                    "refusing to request a signature over terms they cannot read"
            }
            require("cnf" in mandate.content || "cnf" !in resolved) {
                "a mandate's 'cnf' is behind a digest: it would be signed unseen, and the key binding would be typed " +
                    "as the end of the chain"
            }
            require(DelegateMandateText.namesOnlyShownKeys(resolved)) {
                "a mandate names a key this wallet cannot show — refusing to request a signature over it"
            }
        }
        return shown
    }

    /**
     * Checks the hash of the exact serialized checkout JWT with the carrying hop's digest.
     * The AP2 checkout schema uses `_sd_alg` when present and defaults to SHA-256 otherwise.
     * A closed checkout or a mandate with either checkout field must supply both fields.
     * The decoded checkout must be bounded, safe to display and free of nested checkout JWTs.
     */
    private suspend fun requireCheckoutHashMatches(mandate: JsonObject, digest: Algorithm) {
        val hasJwt = CHECKOUT_JWT_MEMBER in mandate
        val hasHash = CHECKOUT_HASH_MEMBER in mandate
        val closedCheckout = mandate["vct"] == JsonPrimitive("mandate.checkout.1")
        if (!hasJwt && !hasHash && !closedCheckout) return
        val jwt = (mandate[CHECKOUT_JWT_MEMBER] as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotEmpty() }?.content
            ?: throw IllegalArgumentException("Missing or invalid checkout_jwt")
        val hash = (mandate[CHECKOUT_HASH_MEMBER] as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotEmpty() }?.content
            ?: throw IllegalArgumentException("Missing or invalid checkout_hash")
        val checkout = DelegateMandateText.parseCheckoutPayload(jwt)
        DelegateMandateText.validateMandateText(checkout, allowCheckout = false)
        val expected = Crypto.digest(digest, jwt.encodeToByteString()).toBase64Url()
        require(hash == expected) {
            "A closed checkout's 'checkout_hash' is not the hash of its 'checkout_jwt': " +
                "what is shown is not what is signed"
        }
    }

    internal const val CHECKOUT_JWT_MEMBER = "checkout_jwt"
    private const val CHECKOUT_HASH_MEMBER = "checkout_hash"

    /**
     * Validates the mandate group before consent. OpenID4VP negotiates the transaction-data
     * hash. The delegation digest is selected separately from the algorithms common to the
     * delegate items, with SHA-256 preferred when all items accept it.
     *
     * @param items the delegate items for one credential query, in request order.
     * @return new items with resolved mandates and the selected digest, preserving their order
     *   and original transaction bytes. Validation leaves the inputs untouched.
     * @throws IllegalArgumentException if a mandate cannot be shown or the items cannot be
     *   answered in one hop.
     * @throws CancellationException if validation is cancelled.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    override suspend fun validateTransactionRequest(
        items: List<TransactionData<Payload>>
    ): List<TransactionData<Payload>> {
        if (items.isEmpty()) return items
        OpenID4VP.selectTransactionHashAlgorithm(items)
        val digest = selectDelegationDigest(items)
        val disclosures = HashSet<String>()
        for (item in items) {
            val own = item.payload.mandates.map { it.disclosure } + item.payload.delegateDisclosures.orEmpty()
            for (disclosure in own) {
                require(disclosures.add(disclosure)) {
                    "A disclosure is shared by more than one delegate item, so its digest would appear twice"
                }
            }
        }
        val resolved = items.map { item ->
            val shown = requireShowable(item.payload, digest)
            delegationFor(item.payload, digest).requireValid()
            shown
        }
        return items.zip(resolved).map { (item, shown) ->
            TransactionData(
                type = item.type,
                payload = item.payload.validatedCopy(shown, digest),
                protocol = item.protocol,
                rawBytes = item.rawBytes,
                hashAlgorithms = item.hashAlgorithms,
            )
        }
    }

    /**
     * The mandates of the `delegate` items in [transactionData] as a person reads them, in
     * order: each selectively disclosable claim replaced by its value from the item's
     * `delegate_disclosures` (RFC 9901 §7.1). A consent screen shows these, not
     * [Mandate.content], whose digests mean nothing to a person.
     *
     * Suspends because matching a disclosure to its digest takes a hash.
     *
     * @throws IllegalArgumentException if a digest has no disclosure, or a disclosure is not
     *   referenced exactly once; [validateTransactionRequest] refuses such a request before the consent prompt.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    internal suspend fun resolveTransactionMandates(transactionData: List<TransactionData<*>>): List<JsonObject> {
        val items = transactionData.filter { it.type == this }
        val digest = selectDelegationDigest(items)
        return items.flatMap { resolveMandates(it.payload as Payload, digest) }
    }

    /**
     * [Payload.mandates] with every selectively disclosable claim resolved from
     * [Payload.delegateDisclosures], every digest computed with the one algorithm the Key Binding
     * SD-JWT names, selected from the request algorithms.
     *
     * One algorithm for display and signature: AP2's verifier hashes every nested digest with the
     * Key Binding SD-JWT's `_sd_alg` and silently drops what does not match, so a term resolved under
     * another algorithm would be shown to the person and never enforced. A mandate carrying an
     * `_sd_alg` claim at all is refused: Delegate SD-JWT §5.1.4 keeps it out of the Delegate
     * Payload, so the mandate cannot be signed as asked.
     *
     * Delegate SD-JWT §7.1: the delegate payload "MUST NOT contain any disclosures not provided
     * in delegate_disclosures", so a digest without one is refused rather than taken for a decoy.
     *
     * @throws IllegalArgumentException if a digest has no disclosure, or a disclosure is not
     *   referenced exactly once.
     */
    internal suspend fun resolveMandates(payload: Payload, hashAlgorithms: List<Algorithm>?): List<JsonObject> =
        resolveMandates(payload, selectDigestFromOffers(listOf(hashAlgorithms)))

    private suspend fun resolveMandates(payload: Payload, digest: Algorithm): List<JsonObject> {
        payload.mandates.forEach {
            require(SD_ALG_CLAIM !in it.content) { "Delegate payload must not contain '_sd_alg'" }
            require(it.content.keys != setOf("...")) {
                "A mandate must be an object, not an array disclosure placeholder"
            }
            require(mandateFromDisclosure(it.disclosure) == it.content) {
                "The mandate disclosure must contain the mandate being shown"
            }
        }
        val resolved = SdJwt.resolveDisclosures(
            jsonObject = JsonObject(payload.mandates.mapIndexed { index, mandate -> "m$index" to mandate.content }.toMap()),
            disclosures = payload.delegateDisclosures.orEmpty(),
            digestAlgorithm = digest,
            allowUnresolvedDigests = false,
        )
        return payload.mandates.indices.map { resolved.getValue("m$it").jsonObject }
    }

    private fun selectDelegationDigest(items: List<TransactionData<*>>): Algorithm =
        selectDigestFromOffers(items.map { it.hashAlgorithms })

    private fun selectDigestFromOffers(listOfAlgorithms: List<List<Algorithm>?>): Algorithm {
        val accepted = listOfAlgorithms.map { it ?: listOf(Algorithm.SHA256) }
        if (accepted.all { Algorithm.SHA256 in it }) return Algorithm.SHA256
        return accepted.first().firstOrNull { choice ->
            choice.hashAlgorithmName != null && accepted.all { choice in it }
        } ?: throw IllegalArgumentException("No delegation digest is accepted by all delegate items")
    }

    /**
     * Answers with a Delegated SD-JWT (Delegate SD-JWT §5.1.1): each mandate's disclosure, whose
     * digest goes in `delegate_payload`, follows the Key Binding SD-JWT unchanged, with the
     * disclosures of the claims selectively disclosable within them. A verifier resolves the
     * mandates from the presentation itself, not from the request it sent.
     *
     * The digests use the common delegation digest selected during validation, named by `_sd_alg`
     * (RFC 9901 defaults to SHA-256 when this claim is absent). The
     * key binding is typed from the mandates: it continues the chain when any of them names a
     * further key in `cnf`, as AP2's own example pairs a checkout mandate that does with a payment
     * mandate that does not, in either order.
     *
     * The nested disclosures are given once, with the last mandate, so they follow the disclosures of
     * all the mandates. Each disclosure appears once after the Key Binding SD-JWT.
     *
     * @param transactionData the item returned by [validateTransactionRequest].
     * @param credential the credential being presented.
     * @param userInput the acceptance recorded for the transaction group.
     * @return the contribution of this item to the signed delegation hop.
     * @throws IllegalStateException if the item has not been validated.
     */
    override suspend fun generateSdJwtDelegation(
        transactionData: TransactionData<Payload>,
        credential: Credential,
        userInput: TransactionUserInput?,
    ): SdJwtDelegation {
        val digest = checkNotNull(transactionData.payload.validatedDigest) {
            "Delegate transaction must be validated before signing"
        }
        return delegationFor(transactionData.payload, digest)
    }

    internal fun delegationFor(transactionData: TransactionData<Payload>): SdJwtDelegation =
        delegationFor(
            transactionData.payload,
            transactionData.payload.validatedDigest ?: selectDelegationDigest(listOf(transactionData)),
        )

    private fun delegationFor(payload: Payload, digest: Algorithm): SdJwtDelegation {
        val nested = payload.delegateDisclosures.orEmpty()
        return SdJwtDelegation(
            delegatePayloads = payload.mandates.mapIndexed { index, mandate ->
                DelegatePayload.fromArrayDisclosure(
                    arrayDisclosure = mandate.disclosure,
                    disclosures = if (index == payload.mandates.lastIndex) nested else emptyList(),
                )
            },
            digestAlgorithm = digest,
        )
    }

    /** The RFC 9901 claim naming the algorithm of the digests in a (KB-)SD-JWT. */
    private const val SD_ALG_CLAIM = "_sd_alg"

}
