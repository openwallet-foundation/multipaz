package org.multipaz.sdjwt

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.documenttype.SdJwtDelegation
import org.multipaz.documenttype.TransactionType
import org.multipaz.presentment.TransactionData
import org.multipaz.sdjwt.DisclosureUtil.toArrayDigestElement
import org.multipaz.sdjwt.DisclosureUtil.toArrayDisclosure
import org.multipaz.util.toBase64Url
import org.multipaz.util.toNumericDateInstant
import org.multipaz.webtoken.buildJwt
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * A delegated payload entry to include in a `KB-SD-JWT`'s `delegate_payload` array.
 *
 * Each entry is either a clear [JsonObject] (from which [DelegatedSdJwt] constructs an RFC 9901
 * array-element disclosure `[salt, content]`, optionally generating nested selective disclosures)
 * or an already-encoded RFC 9901 array-element disclosure `[salt, object]` with any associated
 * nested disclosures.
 */
sealed class DelegatePayload {

    /**
     * Nested selective disclosures associated with this payload entry that follow the `KB-SD-JWT`.
     */
    abstract val disclosures: List<String>

    /**
     * A delegated payload supplied in the clear as a [JsonObject].
     *
     * When creating a delegation hop, [DelegatedSdJwt] wraps the payload object into a fresh
     * RFC 9901 array-element disclosure `[salt, content]` (applying [disclosureMetadata] first when
     * provided) and emits its digest in `delegate_payload`.
     *
     * @property content the JSON object representing the delegated payload.
     * @property disclosureMetadata optional metadata specifying which claims or array elements
     *   inside [content] should become selectively disclosable; `cnf` is always kept in the clear.
     *   Cannot be combined with pre-encoded [disclosures].
     * @property disclosures optional pre-encoded nested disclosures referenced inside [content].
     */
    data class Clear(
        val content: JsonObject,
        val disclosureMetadata: DisclosureMetadata? = null,
        override val disclosures: List<String> = emptyList(),
    ) : DelegatePayload() {
        init {
            require(disclosureMetadata == null || disclosures.isEmpty()) {
                "Cannot specify both 'disclosureMetadata' and pre-encoded 'disclosures'"
            }
        }
    }

    /**
     * A delegated payload supplied as a pre-encoded RFC 9901 array-element disclosure.
     *
     * The digest in `delegate_payload` is computed over the exact bytes of [arrayDisclosure].
     *
     * @property arrayDisclosure base64url-encoded RFC 9901 array-element disclosure
     *   `[salt, object]`.
     * @property disclosures optional nested disclosures referenced inside the disclosed object.
     */
    data class Encoded(
        val arrayDisclosure: String,
        override val disclosures: List<String> = emptyList(),
    ) : DelegatePayload()

    companion object {
        /**
         * Creates a [DelegatePayload.Clear] entry from a [JsonObject].
         *
         * @param content the JSON object representing the delegated payload.
         * @param disclosureMetadata optional selective disclosure metadata to apply to [content].
         * @param disclosures optional pre-encoded nested disclosures referenced by [content].
         * @return a [Clear] payload entry.
         * @throws IllegalArgumentException if both [disclosureMetadata] and [disclosures] are given.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJsonObject(
            content: JsonObject,
            disclosureMetadata: DisclosureMetadata? = null,
            disclosures: List<String> = emptyList(),
        ): Clear = Clear(
            content = content,
            disclosureMetadata = disclosureMetadata,
            disclosures = disclosures,
        )

        /**
         * Creates a [DelegatePayload.Encoded] entry from an array-element disclosure string.
         *
         * @param arrayDisclosure base64url-encoded RFC 9901 array-element disclosure
         *   `[salt, object]`.
         * @param disclosures optional nested disclosures referenced inside the disclosed object.
         * @return an [Encoded] payload entry.
         */
        fun fromArrayDisclosure(
            arrayDisclosure: String,
            disclosures: List<String> = emptyList(),
        ): Encoded = Encoded(
            arrayDisclosure = arrayDisclosure,
            disclosures = disclosures,
        )
    }
}

/**
 * Result of verifying one `KB-SD-JWT` delegation hop within a [DelegatedSdJwt].
 *
 * @property kbSdJwt the parsed `KB-SD-JWT` for this hop.
 * @property processedPayload the full RFC 9901 processed payload of [kbSdJwt].
 * @property delegatePayloads the resolved JSON objects from `delegate_payload`.
 * @property type the JOSE `typ` header of this `KB-SD-JWT` (for example `"kb+sd-jwt"` or
 *   `"kb-sd-jwt+kb"`).
 */
data class VerifiedDelegation(
    val kbSdJwt: SdJwt,
    val processedPayload: JsonObject,
    val delegatePayloads: List<JsonObject>,
    val type: String,
)

/**
 * Result of verifying a complete [DelegatedSdJwt] chain.
 *
 * @property rootPayload the RFC 9901 processed payload of the initial Issuer-signed [SdJwt].
 * @property delegations the verified `KB-SD-JWT` hops in chain order (from root toward leaf).
 * @property keyBindingBody the body of the final `KB-JWT` when the presentation is a `dSD-JWT+KB`,
 *   or `null` when it is a `dSD-JWT`.
 */
data class VerifiedDelegatedSdJwt(
    val rootPayload: JsonObject,
    val delegations: List<VerifiedDelegation>,
    val keyBindingBody: JsonObject?,
) {
    /**
     * The resolved `delegate_payload` objects from the final `KB-SD-JWT` hop in the chain.
     */
    val finalDelegatePayloads: List<JsonObject>
        get() = delegations.last().delegatePayloads
}

/**
 * Checks that this delegation's payloads meet the rules a `KB-SD-JWT` hop enforces when it is
 * built — [DelegatedSdJwt] enforces them again at signing time — so a mandate that cannot be
 * signed as asked is refused before the person approves it, not after:
 *
 * - a digest algorithm with a registered hash algorithm name and at least one delegate payload;
 * - no `_sd_alg` in a payload: Delegate SD-JWT §5.1.4 keeps it out of the Delegate Payload, where
 *   it would name the hop's own digest algorithm;
 * - well-formed disclosures, none repeated, within or across payloads;
 * - a payload carrying a `cnf` claim carries a usable one, and the `typ` agrees with whether any
 *   payload does — `null` selects the type from that, an explicit one must agree with it.
 *
 * A [TransactionType] that delegates runs this in its `validateTransactionRequest()`, before any
 * consent is shown.
 *
 * @throws IllegalArgumentException if a rule is violated.
 */
@Throws(IllegalArgumentException::class)
fun SdJwtDelegation.requireValid() {
    require(digestAlgorithm.hashAlgorithmName != null) { "Delegation digest algorithm must be a hash algorithm" }
    require(delegatePayloads.isNotEmpty()) {
        "'delegatePayloads' must not be empty"
    }
    val seenDisclosures = mutableSetOf<String>()
    var hasAnyCnf = false
    for (payload in delegatePayloads) {
        when (payload) {
            is DelegatePayload.Clear -> {
                require("_sd_alg" !in payload.content) {
                    "Delegate payload must not contain '_sd_alg'"
                }
                if ("cnf" in payload.content) {
                    DelegatedSdJwt.extractCnfPublicKey(payload.content, asIllegalArgument = true)
                    hasAnyCnf = true
                }
                for (discStr in payload.disclosures) {
                    DelegatedSdJwt.validateChildDisclosure(discStr)
                    require(seenDisclosures.add(discStr)) {
                        "Duplicate disclosure in delegation hop"
                    }
                }
            }

            is DelegatePayload.Encoded -> {
                val arrayDiscStr = payload.arrayDisclosure
                require(arrayDiscStr.isNotEmpty() && '~' !in arrayDiscStr) {
                    "Delegate array disclosure cannot be empty or contain '~'"
                }
                val parsedArrayDisc = Disclosure.fromDisclosureString(arrayDiscStr)
                require(parsedArrayDisc.isArrayElement) {
                    "Delegate payload disclosure must be an array disclosure [salt, object]"
                }
                val payloadObj = parsedArrayDisc.claimValue as? JsonObject
                    ?: throw IllegalArgumentException(
                        "Delegate array disclosure value must be a JSON object"
                    )
                require("_sd_alg" !in payloadObj) {
                    "Delegate payload must not contain '_sd_alg'"
                }
                if ("cnf" in payloadObj) {
                    DelegatedSdJwt.extractCnfPublicKey(payloadObj, asIllegalArgument = true)
                    hasAnyCnf = true
                }
                require(seenDisclosures.add(arrayDiscStr)) {
                    "Duplicate disclosure in delegation hop"
                }
                for (discStr in payload.disclosures) {
                    DelegatedSdJwt.validateChildDisclosure(discStr)
                    require(seenDisclosures.add(discStr)) {
                        "Duplicate disclosure in delegation hop"
                    }
                }
            }
        }
    }
    val effectiveType = type ?: if (hasAnyCnf) DelegatedSdJwt.TYPE_KB_SD_JWT_KB else DelegatedSdJwt.TYPE_KB_SD_JWT
    when (effectiveType) {
        DelegatedSdJwt.TYPE_KB_SD_JWT -> require(!hasAnyCnf) {
            "KB-SD-JWT with typ '${DelegatedSdJwt.TYPE_KB_SD_JWT}' cannot carry a 'cnf' claim"
        }
        in DelegatedSdJwt.KB_SD_JWT_KB_TYPES -> require(hasAnyCnf) {
            "KB-SD-JWT with typ '$effectiveType' requires at least one 'cnf' claim"
        }
        else -> throw IllegalArgumentException("Unsupported KB-SD-JWT type '$effectiveType'")
    }
}


/**
 * A Delegated SD-JWT (`dSD-JWT` or `dSD-JWT+KB`) according to
 * [draft-ietf-oauth-delegate-sd-jwt](https://datatracker.ietf.org/doc/draft-ietf-oauth-delegate-sd-jwt/).
 *
 * A `dSD-JWT` chains an initial [SdJwt] (`rootSdJwt`) with one or more Key Binding SD-JWTs
 * (`KB-SD-JWT`, held in [delegations]) separated by `~~`:
 * ```
 * <SD-JWT>~~<KB-SD-JWT 1>~~...~~<KB-SD-JWT n>~
 * ```
 * When the final `KB-SD-JWT` carries a `cnf` confirmation key and is further key-bound by a
 * trailing Key Binding JWT (`dSD-JWT+KB`), [keyBinding] holds that terminal [SdJwtKb] and
 * [keyBound] is `true`:
 * ```
 * <SD-JWT>~~<KB-SD-JWT 1>~~...~~<KB-SD-JWT n>~<KB-JWT>
 * ```
 *
 * This class is immutable.
 *
 * @property compactSerialization the compact serialization of the `dSD-JWT` or `dSD-JWT+KB`.
 * @property rootSdJwt the initial Issuer-signed [SdJwt].
 * @property delegations the `KB-SD-JWT` delegation hops in chain order (non-empty).
 * @property keyBinding the terminal [SdJwtKb] wrapping the final `KB-SD-JWT` and trailing `KB-JWT`
 *   for a `dSD-JWT+KB`, or `null` for a `dSD-JWT`.
 */
class DelegatedSdJwt private constructor(
    val compactSerialization: String,
    val rootSdJwt: SdJwt,
    val delegations: List<SdJwt>,
    val keyBinding: SdJwtKb?,
) {
    /**
     * `true` if this presentation is a `dSD-JWT+KB` with a trailing `KB-JWT`, `false` if it is a
     * `dSD-JWT` without final key binding.
     */
    val keyBound: Boolean
        get() = keyBinding != null

    /**
     * Appends another `KB-SD-JWT` delegation hop signed by the private key corresponding to the
     * single `cnf` claim in the final `KB-SD-JWT`'s `delegate_payload`.
     *
     * @param signingKey private key matching the `cnf` key of the final delegation hop.
     * @param nonce the nonce, obtained from the verifier or next delegate.
     * @param audience the audience, obtained from the verifier or next delegate.
     * @param delegatePayloads one or more delegated payload entries for the new hop.
     * @param digestAlgorithm digest algorithm for `_sd_alg` and `delegate_payload` disclosure
     *   digests; defaults to [Algorithm.SHA256].
     * @param useIssuerJwtHash if `true`, binds using `issuer_jwt_hash` over the preceding
     *   `KB-SD-JWT`'s JWS only so subsequent delegates may redact its disclosures; if `false`
     *   (default), binds using `sd_hash` over the preceding `KB-SD-JWT` and its disclosures.
     * @param type optional `typ` header override (`"kb+sd-jwt"`, `"kb-sd-jwt+kb"`, or
     *   `"kb+sd-jwt+kb"`). When `null` (default), selects `"kb-sd-jwt+kb"` if any payload in
     *   [delegatePayloads] contains `cnf`, or `"kb+sd-jwt"` otherwise.
     * @param kbJwtAlgorithmHeader optional explicit JOSE `alg` header override for the new
     *   `KB-SD-JWT`, or `null` to use the signing key's default JOSE algorithm.
     * @param creationTime timestamp (`iat`) for the new `KB-SD-JWT`.
     * @param random [Random] source used to generate disclosure salts for clear payloads.
     * @param saltSizeNumBits salt size in bits (at least 128 and a multiple of 8).
     * @param additionalClaimBuilderAction optional builder to add extra claims to the new
     *   `KB-SD-JWT` body.
     * @return a new [DelegatedSdJwt] with the appended `KB-SD-JWT` hop.
     * @throws IllegalArgumentException if this [DelegatedSdJwt] is already [keyBound], the maximum
     *   hop limit is exceeded, the preceding hop does not endorse a single `cnf` key, [signingKey]
     *   does not match it, [delegatePayloads] is empty or malformed, [type] is incompatible with
     *   `cnf`, [kbJwtAlgorithmHeader] is incompatible with [signingKey], or extra claims collide
     *   with reserved claims.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun delegate(
        signingKey: AsymmetricKey,
        nonce: String,
        audience: String,
        delegatePayloads: List<DelegatePayload>,
        digestAlgorithm: Algorithm = Algorithm.SHA256,
        useIssuerJwtHash: Boolean = false,
        type: String? = null,
        kbJwtAlgorithmHeader: String? = null,
        creationTime: Instant = Clock.System.now(),
        random: Random = Crypto.secureRandom,
        saltSizeNumBits: Int = 128,
        additionalClaimBuilderAction: JsonObjectBuilder.() -> Unit = {},
    ): DelegatedSdJwt {
        require(!keyBound) {
            "Cannot delegate from a DelegatedSdJwt that already has final key binding"
        }
        require(delegations.size < MAX_DELEGATION_HOPS) {
            "Maximum delegation hop count ($MAX_DELEGATION_HOPS) exceeded"
        }
        val lastHop = delegations.last()
        val expectedKey = extractSingleDelegateCnfKey(lastHop)
        val newHop = createHop(
            precedingSdJwt = lastHop,
            expectedSigningKey = expectedKey,
            signingKey = signingKey,
            nonce = nonce,
            audience = audience,
            delegatePayloads = delegatePayloads,
            digestAlgorithm = digestAlgorithm,
            useIssuerJwtHash = useIssuerJwtHash,
            type = type,
            kbJwtAlgorithmHeader = kbJwtAlgorithmHeader,
            creationTime = creationTime,
            random = random,
            saltSizeNumBits = saltSizeNumBits,
            additionalClaimBuilderAction = additionalClaimBuilderAction,
        )
        val updatedDelegations = delegations + newHop
        return DelegatedSdJwt(
            compactSerialization = buildCompactSerialization(rootSdJwt, updatedDelegations, null),
            rootSdJwt = rootSdJwt,
            delegations = updatedDelegations,
            keyBinding = null,
        )
    }

    /**
     * Appends a terminal Key Binding JWT (`typ = "kb+jwt"`) signed by the final delegate key,
     * converting this `dSD-JWT` into a `dSD-JWT+KB`.
     *
     * @param signingKey private key matching the single `cnf` key in the final `KB-SD-JWT`'s
     *   `delegate_payload`.
     * @param nonce the nonce, obtained from the verifier.
     * @param audience the audience, obtained from the verifier.
     * @param creationTime timestamp (`iat`) for the terminal Key Binding JWT.
     * @param additionalClaimBuilderAction optional builder to add extra claims to the terminal
     *   Key Binding JWT body.
     * @return a [DelegatedSdJwt] with [keyBound] set to `true`.
     * @throws IllegalArgumentException if this [DelegatedSdJwt] is already [keyBound], the final
     *   `KB-SD-JWT` does not carry an intermediate `typ` with a single `cnf` key, [signingKey]
     *   does not match it, or extra claims collide with reserved KB-JWT claims.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun present(
        signingKey: AsymmetricKey,
        nonce: String,
        audience: String,
        creationTime: Instant = Clock.System.now(),
        additionalClaimBuilderAction: JsonObjectBuilder.() -> Unit = {},
    ): DelegatedSdJwt {
        require(!keyBound) {
            "DelegatedSdJwt already has final key binding"
        }
        val lastHop = delegations.last()
        val expectedKey = extractSingleDelegateCnfKey(lastHop)
        require(signingKey.publicKey == expectedKey) {
            "Public part of signing key does not match key in final delegate `cnf` claim"
        }
        val extraClaims = buildJsonObject { additionalClaimBuilderAction() }
        for (claimName in extraClaims.keys) {
            require(claimName !in RESERVED_KB_JWT_OWN_CLAIMS) {
                "Additional KB-JWT claims cannot set reserved claim '$claimName'"
            }
        }
        val sdHash = Crypto.digest(
            lastHop.digestAlg,
            lastHop.compactSerialization.encodeToByteString(),
        ).toBase64Url()
        val kbJwt = buildJwt(
            type = "kb+jwt",
            key = signingKey,
            creationTime = creationTime,
        ) {
            put("nonce", nonce)
            put("aud", audience)
            put("sd_hash", sdHash)
            for ((name, value) in extraClaims) {
                put(name, value)
            }
        }
        val kb = SdJwtKb.fromCompactSerialization(lastHop.compactSerialization + kbJwt)
        return DelegatedSdJwt(
            compactSerialization = buildCompactSerialization(rootSdJwt, delegations, kb),
            rootSdJwt = rootSdJwt,
            delegations = delegations,
            keyBinding = kb,
        )
    }

    /**
     * Filters disclosures in [rootSdJwt] according to [pathsToInclude].
     *
     * Only permitted when the first `KB-SD-JWT` hop binds using `issuer_jwt_hash` rather than
     * `sd_hash`, because `sd_hash` commits to the exact root disclosures.
     *
     * Note that keeping an ancestor disclosure whose value contains plain (non-selectively-disclosable)
     * object members or array elements reveals all of those plain members or elements on the wire;
     * callers needing the complete set of revealed claims can inspect [SdJwt.getRevealedClaims] on
     * the filtered [rootSdJwt] or use [SdJwt.filterWithRevealedClaims].
     *
     * @param pathsToInclude list of JSON claim paths to retain in [rootSdJwt].
     * @return a new [DelegatedSdJwt] with filtered [rootSdJwt].
     * @throws IllegalStateException if the first delegation hop binds with `sd_hash` instead of
     *   `issuer_jwt_hash`.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalStateException::class, CancellationException::class)
    suspend fun filterRoot(pathsToInclude: List<JsonArray>): DelegatedSdJwt {
        requireIssuerJwtHashBinding(delegations.first(), "root SD-JWT")
        val filteredRoot = rootSdJwt.filter(pathsToInclude)
        return DelegatedSdJwt(
            compactSerialization = buildCompactSerialization(filteredRoot, delegations, keyBinding),
            rootSdJwt = filteredRoot,
            delegations = delegations,
            keyBinding = keyBinding,
        )
    }

    /**
     * Filters disclosures in [rootSdJwt] using [includeDisclosure].
     *
     * Only permitted when the first `KB-SD-JWT` hop binds using `issuer_jwt_hash` rather than
     * `sd_hash`, because `sd_hash` commits to the exact root disclosures.
     *
     * Note that keeping an ancestor disclosure whose value contains plain (non-selectively-disclosable)
     * object members or array elements reveals all of those plain members or elements on the wire;
     * callers needing the complete set of revealed claims can inspect [SdJwt.getRevealedClaims] on
     * the filtered [rootSdJwt] or use [SdJwt.filterWithRevealedClaims].
     *
     * @param includeDisclosure predicate determining which root disclosures to keep.
     * @return a new [DelegatedSdJwt] with filtered [rootSdJwt].
     * @throws IllegalStateException if the first delegation hop binds with `sd_hash` instead of
     *   `issuer_jwt_hash`.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalStateException::class, CancellationException::class)
    suspend fun filterRoot(
        includeDisclosure: (path: JsonArray, value: JsonElement) -> Boolean,
    ): DelegatedSdJwt {
        requireIssuerJwtHashBinding(delegations.first(), "root SD-JWT")
        val filteredRoot = rootSdJwt.filter(includeDisclosure)
        return DelegatedSdJwt(
            compactSerialization = buildCompactSerialization(filteredRoot, delegations, keyBinding),
            rootSdJwt = filteredRoot,
            delegations = delegations,
            keyBinding = keyBinding,
        )
    }

    /**
     * Filters disclosures in the `KB-SD-JWT` hop at [hopIndex] according to [pathsToInclude].
     *
     * Filtering an intermediate hop (`hopIndex < delegations.lastIndex`) requires the following
     * hop to bind via `issuer_jwt_hash`. Filtering the final hop requires `!keyBound`.
     *
     * Note that keeping an ancestor disclosure whose value contains plain (non-selectively-disclosable)
     * object members or array elements reveals all of those plain members or elements on the wire;
     * callers needing the complete set of revealed claims can inspect [SdJwt.getRevealedClaims] on
     * the filtered hop or use [SdJwt.filterWithRevealedClaims].
     *
     * @param pathsToInclude list of JSON claim paths to retain in the `KB-SD-JWT` (for example,
     *   `["delegate_payload", 0]`).
     * @param hopIndex index in [delegations] to filter; defaults to the last hop.
     * @return a new [DelegatedSdJwt] with the filtered delegation hop.
     * @throws IllegalArgumentException if [hopIndex] is out of bounds for [delegations].
     * @throws IllegalStateException if a subsequent hop or terminal `KB-JWT` binds its
     *   disclosures via `sd_hash`.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class,
    )
    suspend fun filterDelegation(
        pathsToInclude: List<JsonArray>,
        hopIndex: Int = delegations.lastIndex,
    ): DelegatedSdJwt {
        validateFilterDelegationTarget(hopIndex)
        val filteredHop = delegations[hopIndex].filter(pathsToInclude)
        val updatedDelegations = delegations.toMutableList().apply { set(hopIndex, filteredHop) }
        return DelegatedSdJwt(
            compactSerialization = buildCompactSerialization(rootSdJwt, updatedDelegations, keyBinding),
            rootSdJwt = rootSdJwt,
            delegations = updatedDelegations,
            keyBinding = keyBinding,
        )
    }

    /**
     * Filters disclosures in the `KB-SD-JWT` hop at [hopIndex] using [includeDisclosure].
     *
     * Filtering an intermediate hop (`hopIndex < delegations.lastIndex`) requires the following
     * hop to bind via `issuer_jwt_hash`. Filtering the final hop requires `!keyBound`.
     *
     * Note that keeping an ancestor disclosure whose value contains plain (non-selectively-disclosable)
     * object members or array elements reveals all of those plain members or elements on the wire;
     * callers needing the complete set of revealed claims can inspect [SdJwt.getRevealedClaims] on
     * the filtered hop or use [SdJwt.filterWithRevealedClaims].
     *
     * @param hopIndex index in [delegations] to filter; defaults to the last hop.
     * @param includeDisclosure predicate determining which disclosures in the hop to keep.
     * @return a new [DelegatedSdJwt] with the filtered delegation hop.
     * @throws IllegalArgumentException if [hopIndex] is out of bounds for [delegations].
     * @throws IllegalStateException if a subsequent hop or terminal `KB-JWT` binds its
     *   disclosures via `sd_hash`.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class,
    )
    suspend fun filterDelegation(
        hopIndex: Int = delegations.lastIndex,
        includeDisclosure: (path: JsonArray, value: JsonElement) -> Boolean,
    ): DelegatedSdJwt {
        validateFilterDelegationTarget(hopIndex)
        val filteredHop = delegations[hopIndex].filter(includeDisclosure)
        val updatedDelegations = delegations.toMutableList().apply { set(hopIndex, filteredHop) }
        return DelegatedSdJwt(
            compactSerialization = buildCompactSerialization(rootSdJwt, updatedDelegations, keyBinding),
            rootSdJwt = rootSdJwt,
            delegations = updatedDelegations,
            keyBinding = keyBinding,
        )
    }

    private fun validateFilterDelegationTarget(hopIndex: Int) {
        require(hopIndex in delegations.indices) {
            "hopIndex $hopIndex out of bounds for ${delegations.size} delegation hop(s)"
        }
        if (hopIndex < delegations.lastIndex) {
            requireIssuerJwtHashBinding(delegations[hopIndex + 1], "delegation hop $hopIndex")
        } else {
            check(!keyBound) {
                "Cannot filter the final delegation hop after a KB-JWT has been attached"
            }
        }
    }

    /**
     * Verifies the entire delegation chain according to Section 6 of
     * `draft-ietf-oauth-delegate-sd-jwt`.
     *
     * Verification validates:
     * 1. [rootSdJwt] signature and disclosures via [SdJwt.verify].
     * 2. Each `KB-SD-JWT` hop in [delegations]: its `typ` header (`"kb-sd-jwt+kb"` /
     *    `"kb+sd-jwt+kb"` for intermediate or key-bound hops; `"kb+sd-jwt"` for a terminal
     *    un-key-bound hop unless [allowOpenDelegation] is `true`), the [checkKbAlg] check when
     *    given, signature under the preceding hop's `cnf.jwk`, binding hash (`sd_hash` or
     *    `issuer_jwt_hash`), RFC 9901 disclosure
     *    integrity, `delegate_payload` cardinality and non-disclosed `cnf` invariant, and `iat`.
     * 3. Freshness (`nonce`, `aud`, `iat`) and [transactionData] on either the terminal
     *    `KB-SD-JWT` (for `dSD-JWT`) or the final `KB-JWT` (for `dSD-JWT+KB`). Requests containing
     *    a delegating [TransactionType] (`delegates == true`) allow at most one delegating type
     *    and reject `dSD-JWT+KB` presentations where transaction data is bound only to a trailing
     *    `KB-JWT`.
     * 4. Delegated mandate binding via [TransactionType.verifySdJwtDelegation], invoked once per
     *    distinct [TransactionType] in [transactionData], so delegating types verify that
     *    [VerifiedDelegatedSdJwt.finalDelegatePayloads] (and hop metadata/disclosures) match the
     *    requested terms.
     *
     * Note that when verifying a downstream delegated presentation without a delegating
     * [TransactionType] in [transactionData] (such as an Agent-to-Merchant `dSD-JWT+KB`), this
     * method proves cryptographic chain integrity and freshness only; the caller must inspect the
     * returned [VerifiedDelegatedSdJwt] (`delegations` and `finalDelegatePayloads`) against its own
     * authorization policy.
     *
     * @param issuerKey the issuer's key to verify [rootSdJwt].
     * @param checkNonce predicate checking the `nonce` claim of the terminal signed presentation.
     * @param checkAudience predicate checking the `aud` claim of the terminal signed presentation.
     * @param checkCreationTime predicate checking the `iat` claim of the terminal signed
     *   presentation.
     * @param transactionData transaction data (OpenID4VP or ISO 18013-5) expected in the terminal
     *   presentation.
     * @param allowOpenDelegation whether a `dSD-JWT` ending in an open delegation (`kb-sd-jwt+kb`
     *   or `kb+sd-jwt+kb` without a trailing `KB-JWT`, such as a Wallet-to-Agent delegation
     *   response) is accepted; defaults to `false`.
     * @param allowMultipleDelegatePayloads whether the final `dSD-JWT` hop (without a trailing
     *   `KB-JWT`) may carry multiple disclosed items in `delegate_payload`; defaults to `false`.
     * @param checkKbAlg optional check invoked before each key-binding segment's signature is
     *   verified, with a segment name (such as `"KB-SD-JWT hop 0"` or `"KB-JWT"`), the `alg`
     *   from the segment's JOSE header, and the exact key that signs the segment: for each hop
     *   the key the preceding verified segment names in `cnf` — the root's for the first hop,
     *   whether in its top-level `cnf` or, when the root itself delegates through a disclosed
     *   `delegate_payload` element, in that element's `cnf` — and for a trailing `KB-JWT` the key
     *   the final hop names. A hop carries its `cnf` inside a disclosed `delegate_payload`
     *   element, never at the top level of its body, so a check must take the key from this
     *   callback and not from [SdJwt.kbKey]. Throwing from the check refuses the presentation.
     * @return a [VerifiedDelegatedSdJwt] containing the verified root payload, per-hop delegation
     *   results, and optional final `KB-JWT` body.
     * @throws SignatureVerificationException if any signature in the chain fails validation.
     * @throws IllegalStateException if chain binding, `typ`, `cnf`, cardinality, `nonce`, `aud`,
     *   `iat`, transaction data, or [checkKbAlg] checks fail.
     * @throws IllegalArgumentException if any SD-JWT or disclosure structure in the chain is
     *   malformed.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(
        SignatureVerificationException::class,
        IllegalStateException::class,
        IllegalArgumentException::class,
        CancellationException::class,
    )
    suspend fun verify(
        issuerKey: PublicKey,
        checkNonce: (nonce: String) -> Boolean,
        checkAudience: (audience: String) -> Boolean,
        checkCreationTime: (creationTime: Instant) -> Boolean,
        transactionData: List<TransactionData<*>> = emptyList(),
        allowOpenDelegation: Boolean = false,
        allowMultipleDelegatePayloads: Boolean = false,
        checkKbAlg: ((alg: String, signerKey: PublicKey, segmentName: String) -> Unit)? = null,
    ): VerifiedDelegatedSdJwt {
        val rootPayload = rootSdJwt.verify(issuerKey)
        var currentKey = resolveRootDelegationKey(rootSdJwt, rootPayload)

        val verifiedDelegations = mutableListOf<VerifiedDelegation>()
        for (i in delegations.indices) {
            val hop = delegations[i]
            val prevSdJwt = if (i == 0) rootSdJwt else delegations[i - 1]
            val isLastHop = i == delegations.lastIndex
            val needsFurtherKey = !isLastHop || keyBinding != null

            val typ = (hop.jwtHeader["typ"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw IllegalStateException("KB-SD-JWT hop $i is missing 'typ' header")
            if (needsFurtherKey) {
                check(typ in KB_SD_JWT_KB_TYPES) {
                    "KB-SD-JWT hop $i must have intermediate 'typ' (${KB_SD_JWT_KB_TYPES.joinToString()}), " +
                        "got '$typ'"
                }
            } else {
                check(typ == TYPE_KB_SD_JWT || typ in KB_SD_JWT_KB_TYPES) {
                    "Terminal KB-SD-JWT has unexpected 'typ' '$typ'"
                }
                if (typ in KB_SD_JWT_KB_TYPES && !allowOpenDelegation) {
                    throw IllegalStateException(
                        "Delegated SD-JWT carries open delegation '$typ' without final key binding"
                    )
                }
            }

            if (checkKbAlg != null) {
                val alg = (hop.jwtHeader["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw IllegalStateException("Missing or invalid 'alg' header in KB-SD-JWT hop $i")
                checkKbAlg(alg, currentKey, "KB-SD-JWT hop $i")
            }

            val hopPayload = hop.verify(currentKey)
            val hopCreationTime = hop.jwtBody["iat"]?.toNumericDateInstant("iat")
                ?: throw IllegalStateException("Missing 'iat' claim in KB-SD-JWT hop $i")

            verifyChainBindingHash(hop, prevSdJwt, hopIndex = i)

            val delegatePayloads = extractVerifiedDelegatePayloads(
                sdJwt = hop,
                processedPayload = hopPayload,
                enforceMultipleDisclosedRule = true,
                asIllegalArgument = false,
            )
            if (needsFurtherKey || !allowMultipleDelegatePayloads) {
                check(delegatePayloads.size == 1) {
                    "KB-SD-JWT hop $i has ${delegatePayloads.size} delegate_payload item(s), expected 1"
                }
            }

            val cnfKeys = delegatePayloads.mapNotNull { payload ->
                if ("cnf" in payload) extractCnfPublicKey(payload, asIllegalArgument = false) else null
            }
            if (typ == TYPE_KB_SD_JWT) {
                check(cnfKeys.isEmpty()) {
                    "Terminal KB-SD-JWT with typ '$TYPE_KB_SD_JWT' must not contain 'cnf'"
                }
            } else {
                check(cnfKeys.isNotEmpty()) {
                    "KB-SD-JWT with typ '$typ' must contain a 'cnf' claim in delegate_payload"
                }
                if (needsFurtherKey) {
                    currentKey = cnfKeys.single()
                }
            }

            if (isLastHop && keyBinding == null) {
                val nonce = (hop.jwtBody["nonce"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw IllegalStateException("Missing or invalid 'nonce' claim in terminal KB-SD-JWT")
                if (!checkNonce(nonce)) {
                    throw IllegalStateException("Failed verification of nonce")
                }
                val audience = (hop.jwtBody["aud"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw IllegalStateException("Missing or invalid 'aud' claim in terminal KB-SD-JWT")
                if (!checkAudience(audience)) {
                    throw IllegalStateException("Failed verification of audience")
                }
                if (!checkCreationTime(hopCreationTime)) {
                    throw IllegalStateException("Failed verification of creationTime")
                }
                verifySdJwtTransactionData(
                    jwtBody = hop.jwtBody,
                    transactionData = transactionData,
                    transactionContext = SdJwtTransactionContext.DELEGATED_TERMINAL_HOP,
                )
            }

            verifiedDelegations.add(
                VerifiedDelegation(
                    kbSdJwt = hop,
                    processedPayload = hopPayload,
                    delegatePayloads = delegatePayloads,
                    type = typ,
                )
            )
        }

        if (keyBinding != null) {
            if (checkKbAlg != null) {
                val alg = (keyBinding.jwtHeader["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw IllegalStateException("Missing or invalid 'alg' header in KB-JWT")
                checkKbAlg(alg, currentKey, "KB-JWT")
            }
            keyBinding.verifyKbJwt(
                kbKey = currentKey,
                checkNonce = checkNonce,
                checkAudience = checkAudience,
                checkCreationTime = checkCreationTime,
                transactionData = transactionData,
                transactionContext = SdJwtTransactionContext.DELEGATED_KB,
            )
        }

        val verified = VerifiedDelegatedSdJwt(
            rootPayload = rootPayload,
            delegations = verifiedDelegations,
            keyBindingBody = keyBinding?.jwtBody,
        )
        if (transactionData.isNotEmpty()) {
            for ((type, items) in transactionData.groupBy { it.type }) {
                @Suppress("UNCHECKED_CAST")
                (type as TransactionType<Any>).verifySdJwtDelegation(
                    transactionData = items as List<TransactionData<Any>>,
                    delegation = verified,
                )
            }
        }
        return verified
    }

    companion object {
        /** JOSE `typ` header for a terminal Key Binding SD-JWT without `cnf` (§5.1.4). */
        const val TYPE_KB_SD_JWT = "kb+sd-jwt"

        /** JOSE `typ` header for a Key Binding SD-JWT+KB carrying `cnf` (§5.1.4). */
        const val TYPE_KB_SD_JWT_KB = "kb-sd-jwt+kb"

        /**
         * Legacy JOSE `typ` header from `draft-gco-oauth-delegate-sd-jwt-00` (used by AP2 v0.2
         * Python SDK) for a Key Binding SD-JWT+KB carrying `cnf`.
         */
        const val TYPE_KB_SD_JWT_KB_LEGACY = "kb+sd-jwt+kb"

        internal val KB_SD_JWT_KB_TYPES = setOf(TYPE_KB_SD_JWT_KB, TYPE_KB_SD_JWT_KB_LEGACY)
        private const val MAX_DELEGATION_HOPS = 32
        private val RESERVED_KB_JWT_OWN_CLAIMS = setOf("iat", "aud", "nonce", "sd_hash")
        private val RESERVED_KB_SD_JWT_CLAIMS = setOf(
            "iat",
            "aud",
            "nonce",
            "sd_hash",
            "issuer_jwt_hash",
            "_sd_alg",
            "delegate_payload",
        )

        /**
         * Parses a compact-serialized `dSD-JWT` or `dSD-JWT+KB` according to
         * `draft-ietf-oauth-delegate-sd-jwt` §5.1.1.
         *
         * @param compactSerialization compact serialization of a `dSD-JWT` or `dSD-JWT+KB`.
         * @return a parsed [DelegatedSdJwt] instance.
         * @throws IllegalArgumentException if [compactSerialization] is malformed, is not a
         *   delegated presentation (no `~~` boundary), contains empty segments (`~~~`), or exceeds
         *   the maximum delegation chain depth.
         * @throws CancellationException if the coroutine is cancelled.
         */
        @Throws(IllegalArgumentException::class, CancellationException::class)
        suspend fun fromCompactSerialization(compactSerialization: String): DelegatedSdJwt {
            require(compactSerialization.isNotEmpty() && !compactSerialization.startsWith('~')) {
                "Malformed Delegated SD-JWT compact serialization"
            }
            val hasTrailingTilde = compactSerialization.endsWith('~')
            val rawParts = compactSerialization.split('~')
            val bodyParts = if (hasTrailingTilde) rawParts.dropLast(1) else rawParts

            // Partition on empty components (which mark `~~` boundaries between hops).
            val segments = mutableListOf<List<String>>()
            var current = mutableListOf<String>()
            for (part in bodyParts) {
                if (part.isEmpty()) {
                    segments.add(current)
                    current = mutableListOf()
                } else {
                    current.add(part)
                }
            }
            segments.add(current)

            require(segments.size >= 2) {
                "Delegated SD-JWT must contain at least one '~~' hop boundary"
            }
            require(segments.all { it.isNotEmpty() }) {
                "Delegated SD-JWT contains an empty segment"
            }
            val hopCount = segments.size - 1
            require(hopCount <= MAX_DELEGATION_HOPS) {
                "Delegated SD-JWT exceeds maximum delegation hop count ($MAX_DELEGATION_HOPS)"
            }

            val rootSdJwt = SdJwt.fromCompactSerialization(segments[0].joinToString("~") + "~")
            val delegations = mutableListOf<SdJwt>()
            val intermediateEnd = if (hasTrailingTilde) segments.size else segments.size - 1
            for (i in 1 until intermediateEnd) {
                delegations.add(SdJwt.fromCompactSerialization(segments[i].joinToString("~") + "~"))
            }
            val keyBinding = if (hasTrailingTilde) {
                null
            } else {
                val lastSegment = segments.last()
                require(lastSegment.size >= 2) {
                    "Delegated SD-JWT without trailing '~' must end with a '~'-separated KB-JWT"
                }
                val kb = SdJwtKb.fromCompactSerialization(lastSegment.joinToString("~"))
                delegations.add(kb.sdJwt)
                kb
            }

            return DelegatedSdJwt(
                compactSerialization = compactSerialization,
                rootSdJwt = rootSdJwt,
                delegations = delegations,
                keyBinding = keyBinding,
            )
        }

        internal suspend fun createFirstHop(
            rootSdJwt: SdJwt,
            signingKey: AsymmetricKey,
            nonce: String,
            audience: String,
            delegatePayloads: List<DelegatePayload>,
            digestAlgorithm: Algorithm,
            useIssuerJwtHash: Boolean,
            type: String?,
            kbJwtAlgorithmHeader: String?,
            creationTime: Instant,
            random: Random,
            saltSizeNumBits: Int,
            additionalClaimBuilderAction: JsonObjectBuilder.() -> Unit,
        ): DelegatedSdJwt {
            val expectedKey = resolveRootCreationKey(rootSdJwt)
            val hop = createHop(
                precedingSdJwt = rootSdJwt,
                expectedSigningKey = expectedKey,
                signingKey = signingKey,
                nonce = nonce,
                audience = audience,
                delegatePayloads = delegatePayloads,
                digestAlgorithm = digestAlgorithm,
                useIssuerJwtHash = useIssuerJwtHash,
                type = type,
                kbJwtAlgorithmHeader = kbJwtAlgorithmHeader,
                creationTime = creationTime,
                random = random,
                saltSizeNumBits = saltSizeNumBits,
                additionalClaimBuilderAction = additionalClaimBuilderAction,
            )
            val delegations = listOf(hop)
            return DelegatedSdJwt(
                compactSerialization = buildCompactSerialization(rootSdJwt, delegations, null),
                rootSdJwt = rootSdJwt,
                delegations = delegations,
                keyBinding = null,
            )
        }

        private suspend fun createHop(
            precedingSdJwt: SdJwt,
            expectedSigningKey: PublicKey,
            signingKey: AsymmetricKey,
            nonce: String,
            audience: String,
            delegatePayloads: List<DelegatePayload>,
            digestAlgorithm: Algorithm,
            useIssuerJwtHash: Boolean,
            type: String?,
            kbJwtAlgorithmHeader: String?,
            creationTime: Instant,
            random: Random,
            saltSizeNumBits: Int,
            additionalClaimBuilderAction: JsonObjectBuilder.() -> Unit,
        ): SdJwt {
            require(saltSizeNumBits >= 128 && saltSizeNumBits % 8 == 0) {
                "saltSizeNumBits must be at least 128 and a multiple of 8, got $saltSizeNumBits"
            }
            // The same rules `requireValid()` gives the type before consent, enforced again on
            // what is actually being signed.
            SdJwtDelegation(
                delegatePayloads = delegatePayloads,
                type = type,
                digestAlgorithm = digestAlgorithm,
            ).requireValid()
            require(signingKey.publicKey == expectedSigningKey) {
                "Public part of signing key does not match key in 'cnf' claim"
            }
            if (kbJwtAlgorithmHeader != null) {
                val pubKey = signingKey.publicKey
                val isCompatible = if (pubKey is EcPublicKey && pubKey.curve.supportsSigning) {
                    val fullySpecified = pubKey.curve.defaultSigningAlgorithmFullySpecified.joseAlgorithmIdentifier
                    val generic = pubKey.curve.defaultSigningAlgorithm.joseAlgorithmIdentifier
                    kbJwtAlgorithmHeader == fullySpecified || kbJwtAlgorithmHeader == generic
                } else {
                    signingKey.algorithm.isSigning &&
                        kbJwtAlgorithmHeader == signingKey.algorithm.joseAlgorithmIdentifier
                }
                require(isCompatible) {
                    "kbJwtAlgorithmHeader '$kbJwtAlgorithmHeader' is incompatible with signing key"
                }
            }

            val digestObjects = mutableListOf<JsonObject>()
            val allDisclosures = mutableListOf<String>()
            // Unlike requireValid(), this also checks newly generated disclosures for collisions
            // with each other and with caller-supplied disclosures.
            val seenDisclosures = mutableSetOf<String>()
            for (payload in delegatePayloads) {
                seenDisclosures.addAll(payload.disclosures)
                if (payload is DelegatePayload.Encoded) {
                    seenDisclosures.add(payload.arrayDisclosure)
                }
            }
            var hasAnyCnf = false

            for (payload in delegatePayloads) {
                when (payload) {
                    is DelegatePayload.Clear -> {
                        val generatedDisclosures = mutableListOf<JsonArray>()
                        val preparedContent = if (payload.disclosureMetadata != null) {
                            SdJwt.applyDisclosureMetadata(
                                claims = payload.content,
                                disclosureMetadata = payload.disclosureMetadata,
                                digestAlgorithm = digestAlgorithm,
                                random = random,
                                saltSizeNumBits = saltSizeNumBits,
                                disclosures = generatedDisclosures,
                            )
                        } else {
                            payload.content
                        }
                        if ("cnf" in preparedContent) {
                            hasAnyCnf = true
                        }
                        val arrayDisclosureJson = preparedContent.toArrayDisclosure(
                            random.getRandomSalt(saltSizeNumBits)
                        )
                        val arrayDisclosureStr = arrayDisclosureJson.toString()
                            .encodeToByteString()
                            .toBase64Url()
                        digestObjects.add(arrayDisclosureJson.toArrayDigestElement(digestAlgorithm))
                        if (!seenDisclosures.add(arrayDisclosureStr)) {
                            throw IllegalArgumentException("Duplicate disclosure in delegation hop")
                        }
                        allDisclosures.add(arrayDisclosureStr)
                        for (disc in generatedDisclosures) {
                            val discStr = disc.toString().encodeToByteString().toBase64Url()
                            if (!seenDisclosures.add(discStr)) {
                                throw IllegalArgumentException("Duplicate disclosure in delegation hop")
                            }
                            allDisclosures.add(discStr)
                        }
                        allDisclosures.addAll(payload.disclosures)
                    }

                    is DelegatePayload.Encoded -> {
                        val arrayDiscStr = payload.arrayDisclosure
                        val parsedArrayDisc = Disclosure.fromDisclosureString(arrayDiscStr)
                        val payloadObj = parsedArrayDisc.claimValue as JsonObject
                        if ("cnf" in payloadObj) {
                            hasAnyCnf = true
                        }
                        val digest = Crypto.digest(
                            digestAlgorithm,
                            arrayDiscStr.encodeToByteString(),
                        ).toBase64Url()
                        digestObjects.add(buildJsonObject { put("...", digest) })
                        allDisclosures.add(arrayDiscStr)
                        allDisclosures.addAll(payload.disclosures)
                    }
                }
            }

            val effectiveType = type ?: if (hasAnyCnf) TYPE_KB_SD_JWT_KB else TYPE_KB_SD_JWT
            val extraClaims = buildJsonObject { additionalClaimBuilderAction() }
            for (claimName in extraClaims.keys) {
                require(claimName !in RESERVED_KB_SD_JWT_CLAIMS) {
                    "Additional KB-SD-JWT claims cannot set reserved claim '$claimName'"
                }
            }

            val bindingClaimName = if (useIssuerJwtHash) "issuer_jwt_hash" else "sd_hash"
            val bindingInput = if (useIssuerJwtHash) {
                precedingSdJwt.issuerJwt
            } else {
                precedingSdJwt.compactSerialization
            }
            val bindingHash = Crypto.digest(
                precedingSdJwt.digestAlg,
                bindingInput.encodeToByteString(),
            ).toBase64Url()

            val kbSdJwtToken = buildJwt(
                type = effectiveType,
                key = signingKey,
                header = {
                    kbJwtAlgorithmHeader?.let { put("alg", it) }
                },
                creationTime = creationTime,
            ) {
                put("nonce", nonce)
                put("aud", audience)
                put(bindingClaimName, bindingHash)
                put("_sd_alg", digestAlgorithm.hashAlgorithmName)
                put("delegate_payload", JsonArray(digestObjects))
                for ((name, value) in extraClaims) {
                    put(name, value)
                }
            }
            val compact = buildString {
                append(kbSdJwtToken)
                append('~')
                for (disclosure in allDisclosures) {
                    append(disclosure)
                    append('~')
                }
            }
            return SdJwt.fromCompactSerialization(compact)
        }

        internal fun validateChildDisclosure(disclosureString: String) {
            require(disclosureString.isNotEmpty() && '~' !in disclosureString) {
                "Disclosure cannot be empty or contain '~'"
            }
            val disclosure = Disclosure.fromDisclosureString(disclosureString)
            if (!disclosure.isArrayElement) {
                require(disclosure.claimName != "cnf") {
                    "Claim 'cnf' cannot be selectively disclosed in a delegate payload"
                }
                require(disclosure.claimName != "_sd_alg") {
                    "Claim '_sd_alg' cannot be selectively disclosed in a delegate payload"
                }
            }
        }

        private suspend fun resolveRootCreationKey(rootSdJwt: SdJwt): PublicKey {
            if ("cnf" in rootSdJwt.jwtBody) {
                return extractCnfPublicKey(rootSdJwt.jwtBody, asIllegalArgument = true)
            }
            if ("delegate_payload" in rootSdJwt.jwtBody) {
                val rootPayload = rootSdJwt.parseUnverifiedClaims()
                val payloads = extractVerifiedDelegatePayloads(
                    sdJwt = rootSdJwt,
                    processedPayload = rootPayload,
                    enforceMultipleDisclosedRule = true,
                    asIllegalArgument = true,
                )
                require(payloads.size == 1 && "cnf" in payloads.single()) {
                    "Root SD-JWT does not contain a single 'cnf' key"
                }
                return extractCnfPublicKey(payloads.single(), asIllegalArgument = true)
            }
            throw IllegalArgumentException("SD-JWT does not contain a key-binding key in 'cnf'")
        }

        private fun resolveRootDelegationKey(rootSdJwt: SdJwt, rootPayload: JsonObject): PublicKey {
            if ("cnf" in rootSdJwt.jwtBody) {
                return extractCnfPublicKey(rootSdJwt.jwtBody, asIllegalArgument = false)
            }
            if ("delegate_payload" in rootSdJwt.jwtBody) {
                val payloads = extractVerifiedDelegatePayloads(
                    sdJwt = rootSdJwt,
                    processedPayload = rootPayload,
                    enforceMultipleDisclosedRule = true,
                    asIllegalArgument = false,
                )
                check(payloads.size == 1 && "cnf" in payloads.single()) {
                    "Root SD-JWT does not contain a key-binding key in 'cnf'"
                }
                return extractCnfPublicKey(payloads.single(), asIllegalArgument = false)
            }
            throw IllegalStateException("Root SD-JWT does not contain a key-binding key in 'cnf'")
        }

        private suspend fun extractSingleDelegateCnfKey(sdJwt: SdJwt): PublicKey {
            val typ = (sdJwt.jwtHeader["typ"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            require(typ in KB_SD_JWT_KB_TYPES) {
                "KB-SD-JWT must have 'typ' in ${KB_SD_JWT_KB_TYPES.joinToString()}, got '$typ'"
            }
            val payload = sdJwt.parseUnverifiedClaims()
            val payloads = extractVerifiedDelegatePayloads(
                sdJwt = sdJwt,
                processedPayload = payload,
                enforceMultipleDisclosedRule = true,
                asIllegalArgument = true,
            )
            require(payloads.size == 1 && "cnf" in payloads.single()) {
                "KB-SD-JWT must disclose a single delegate_payload item with a 'cnf' claim"
            }
            return extractCnfPublicKey(payloads.single(), asIllegalArgument = true)
        }

        private fun failValidation(asIllegalArgument: Boolean, message: String): Nothing {
            if (asIllegalArgument) {
                throw IllegalArgumentException(message)
            } else {
                throw IllegalStateException(message)
            }
        }

        private fun extractVerifiedDelegatePayloads(
            sdJwt: SdJwt,
            processedPayload: JsonObject,
            enforceMultipleDisclosedRule: Boolean,
            asIllegalArgument: Boolean,
        ): List<JsonObject> {
            val rawArray = sdJwt.jwtBody["delegate_payload"] as? JsonArray
                ?: failValidation(asIllegalArgument, "Missing or invalid 'delegate_payload' array")
            val rawMandateObjects = mutableListOf<JsonObject>()
            if (enforceMultipleDisclosedRule && rawArray.size > 1) {
                for (elem in rawArray) {
                    val obj = elem as? JsonObject
                    val digestStr = (obj?.takeIf { it.size == 1 }?.get("...") as? JsonPrimitive)
                        ?.takeIf { it.isString }
                        ?.content
                        ?: failValidation(
                            asIllegalArgument,
                            "'delegate_payload' with multiple elements must replace all elements with disclosures",
                        )
                    val discStr = sdJwt.disclosureStringForDigest(digestStr)
                    if (discStr != null) {
                        val disc = Disclosure.fromDisclosureString(discStr)
                        val rawObj = disc.claimValue as? JsonObject
                            ?: failValidation(
                                asIllegalArgument,
                                "Disclosed 'delegate_payload' element must be a JSON object",
                            )
                        rawMandateObjects.add(rawObj)
                    }
                }
            } else {
                for (elem in rawArray) {
                    val obj = elem as? JsonObject
                        ?: failValidation(asIllegalArgument, "'delegate_payload' elements must be JSON objects")
                    if (obj.size == 1 && "..." in obj) {
                        val digestStr = (obj["..."] as? JsonPrimitive)?.takeIf { it.isString }?.content
                            ?: failValidation(asIllegalArgument, "Digest in '...' must be a string")
                        val discStr = sdJwt.disclosureStringForDigest(digestStr)
                        if (discStr != null) {
                            val disc = Disclosure.fromDisclosureString(discStr)
                            val rawObj = disc.claimValue as? JsonObject
                                ?: failValidation(
                                    asIllegalArgument,
                                    "Disclosed 'delegate_payload' element must be a JSON object",
                                )
                            rawMandateObjects.add(rawObj)
                        }
                    } else {
                        rawMandateObjects.add(obj)
                    }
                }
            }

            val resolvedArray = processedPayload["delegate_payload"] as? JsonArray
                ?: failValidation(asIllegalArgument, "Missing or invalid processed 'delegate_payload' array")
            if (resolvedArray.isEmpty()) {
                failValidation(asIllegalArgument, "KB-SD-JWT 'delegate_payload' contains no disclosed payload items")
            }
            val resolvedObjects = resolvedArray.map { elem ->
                elem as? JsonObject
                    ?: failValidation(
                        asIllegalArgument,
                        "Resolved 'delegate_payload' elements must be JSON objects",
                    )
            }
            if (resolvedObjects.size != rawMandateObjects.size) {
                failValidation(
                    asIllegalArgument,
                    "Mismatch between raw and resolved 'delegate_payload' element counts",
                )
            }

            // Ensure `cnf` was never selectively disclosed inside a mandate object via `_sd`.
            for (index in resolvedObjects.indices) {
                val resolved = resolvedObjects[index]
                val raw = rawMandateObjects[index]
                if ("cnf" in resolved) {
                    if ("cnf" !in raw) {
                        failValidation(
                            asIllegalArgument,
                            "Claim 'cnf' in delegate_payload cannot be selectively disclosed",
                        )
                    }
                    if (extractCnfPublicKey(raw, asIllegalArgument) !=
                        extractCnfPublicKey(resolved, asIllegalArgument)
                    ) {
                        failValidation(
                            asIllegalArgument,
                            "Claim 'cnf.jwk' in delegate_payload cannot be selectively disclosed",
                        )
                    }
                }
            }

            return resolvedObjects
        }

        internal fun extractCnfPublicKey(obj: JsonObject, asIllegalArgument: Boolean): PublicKey {
            val cnf = obj["cnf"] as? JsonObject
                ?: failValidation(asIllegalArgument, "Invalid 'cnf' claim: expected JSON object")
            val jwk = cnf["jwk"] as? JsonObject
                ?: failValidation(asIllegalArgument, "Invalid 'cnf' claim: missing 'jwk' JSON object")
            return try {
                PublicKey.fromJwk(jwk)
            } catch (e: IllegalArgumentException) {
                failValidation(asIllegalArgument, "Invalid 'cnf.jwk' claim: ${e.message}")
            }
        }

        private suspend fun verifyChainBindingHash(
            hop: SdJwt,
            prevSdJwt: SdJwt,
            hopIndex: Int,
        ) {
            val sdHashElem = hop.jwtBody["sd_hash"]
            val issuerJwtHashElem = hop.jwtBody["issuer_jwt_hash"]
            check((sdHashElem != null) xor (issuerJwtHashElem != null)) {
                "KB-SD-JWT hop $hopIndex must contain exactly one of 'sd_hash' or 'issuer_jwt_hash'"
            }
            if (sdHashElem != null) {
                val actual = (sdHashElem as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw IllegalStateException("Invalid 'sd_hash' claim in KB-SD-JWT hop $hopIndex")
                val expected = Crypto.digest(
                    prevSdJwt.digestAlg,
                    prevSdJwt.compactSerialization.encodeToByteString(),
                ).toBase64Url()
                check(actual == expected) {
                    "Chain 'sd_hash' mismatch at KB-SD-JWT hop $hopIndex"
                }
            } else {
                val actual = (issuerJwtHashElem as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw IllegalStateException(
                        "Invalid 'issuer_jwt_hash' claim in KB-SD-JWT hop $hopIndex"
                    )
                val expected = Crypto.digest(
                    prevSdJwt.digestAlg,
                    prevSdJwt.issuerJwt.encodeToByteString(),
                ).toBase64Url()
                check(actual == expected) {
                    "Chain 'issuer_jwt_hash' mismatch at KB-SD-JWT hop $hopIndex"
                }
            }
        }

        private fun requireIssuerJwtHashBinding(nextHop: SdJwt, targetLabel: String) {
            check("issuer_jwt_hash" in nextHop.jwtBody && "sd_hash" !in nextHop.jwtBody) {
                "Cannot filter $targetLabel unless the next hop binds with 'issuer_jwt_hash'"
            }
        }

        private fun buildCompactSerialization(
            rootSdJwt: SdJwt,
            delegations: List<SdJwt>,
            keyBinding: SdJwtKb?,
        ): String = buildString {
            append(rootSdJwt.compactSerialization)
            if (keyBinding == null) {
                for (hop in delegations) {
                    append('~')
                    append(hop.compactSerialization)
                }
            } else {
                for (i in 0 until delegations.lastIndex) {
                    append('~')
                    append(delegations[i].compactSerialization)
                }
                append('~')
                append(keyBinding.compactSerialization)
            }
        }
    }
}
