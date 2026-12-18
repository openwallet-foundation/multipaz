package org.multipaz.documenttype

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.toDataItem
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.Algorithm
import org.multipaz.document.Document
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.sdjwt.DelegatedSdJwt
import org.multipaz.sdjwt.VerifiedDelegatedSdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.util.Logger
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import kotlin.coroutines.cancellation.CancellationException

/**
 * Namespace defined by ISO/IEC 18013-5 for transaction data signing.
 */
const val ISO_18013_TRANSACTION_DATA_NAMESPACE = "org.iso.transactiondata"

/**
 * Represents a transaction data type used for dynamic linking and transaction authorization in
 * digital credential presentations.
 *
 * Dynamic linking cryptographically binds a presentation to a specific transaction context
 * (such as payment amount, currency, payee, or nonce) and optional user input (such as tip amount),
 * ensuring the credential holder explicitly authorizes the transaction and protecting against
 * relay, replay, and man-in-the-middle attacks.
 *
 * ### Supported Protocols and Credential Formats
 *
 * Transaction processing supports both major presentment protocols and credential formats across four
 * distinct combinations:
 *
 * 1. **ISO/IEC 18013-5 with ISO mdoc (`mso_mdoc`)**: The verifier sends transaction data inside the
 *    `requestInfo.transactionData` map of an ISO 18013-5 `DeviceRequest`. The wallet returns transaction
 *    response elements (e.g. `amount`, `currency`, and `tipAmount`) nested inside a CBOR map under the
 *    transaction [identifier] within the standard namespace ([ISO_18013_TRANSACTION_DATA_NAMESPACE]) in
 *    `DeviceSigned.nameSpaces`, bound to the request via `docRequestId`.
 *
 * 2. **ISO/IEC 18013-5 with SD-JWT VC (`dc+sd-jwt`)**: The verifier requests an SD-JWT VC within an
 *    ISO 18013-5 `DeviceRequest`. The wallet generates a Key Binding JWT (KB-JWT) where transaction
 *    processing response claims are placed under [kbJwtResponseClaimName] (along with `doc_request_id`).
 *
 * 3. **OpenID4VP with SD-JWT VC (`dc+sd-jwt`)**: The verifier supplies `transaction_data` in the
 *    OpenID4VP authorization request. The wallet hashes the transaction payload and inserts
 *    `transaction_data_hashes_alg` and `transaction_data_hashes` (along with user input claims) directly
 *    into the SD-JWT KB-JWT payload.
 *
 * 4. **OpenID4VP with ISO mdoc (`mso_mdoc`)**: The verifier supplies `transaction_data` in the
 *    OpenID4VP authorization request. The wallet places transaction evidence directly in
 *    `DeviceSigned.nameSpaces` under [openId4VpMdocResponseNamespace] (defaulting to [identifier]),
 *    returning top-level data elements for the computed hash (`transactionDataHash`), hash algorithm
 *    (`transactionDataHashAlg`), and user input (`tipAmount`).
 *
 * ### Lifecycle & Verification
 *
 * All transaction types expected to be processed or rejected must be registered in a
 * [DocumentTypeRepository].
 * - **Applicability ([isApplicable])**: Validates that candidate credentials authorize the device key to
 *   sign under the protocol's designated namespace ([ISO_18013_TRANSACTION_DATA_NAMESPACE] for ISO 18013-5, or
 *   [openId4VpMdocResponseNamespace] for OpenID4VP) in the Mobile Security Object (MSO).
 * - **Generation ([generateMdocResponseElements], [generateSdJwtResponseClaims])**: Invoked during wallet
 *   presentment to populate device-signed elements or KB-JWT claims based on the transaction payload and
 *   optional [TransactionUserInput].
 * - **Verification ([verifyMdocResponse], [verifySdJwtResponse], [verifySdJwtDelegation])**: Invoked on the
 *   verifier side during document authentication to validate that returned amounts, currencies, user inputs,
 *   transaction hashes, and delegated mandates match the requested transaction.
 *
 * ### Rendering
 *
 * The consent prompts in multipaz-compose and multipaz-swiftui never draw a transaction type's
 * data with a built-in screen: only a [TransactionDataRenderer] made for the prompt's UI toolkit
 * does, and a prompt is refused before it is shown when there is none for a type. A wallet
 * registers a renderer for every type it wants approved and passes the repository to the
 * presentment source:
 * ```
 * // Once, where the wallet creates its presentment source (for example at app start-up):
 * val renderers = TransactionDataRendererRepository().apply {
 *     addDefaultComposeRenderers() // the SDK's renderers for the SDK's own transaction types
 *     // Your own transaction types: addRenderer(MyTransaction.identifier, MyRenderer())
 * }
 * val source = SimplePresentmentSource(
 *     documentStore = documentStore,
 *     documentTypeRepository = documentTypeRepository,
 *     transactionDataRendererRepository = renderers,
 * )
 * ```
 * The SDK draws `PaymentTransaction` with `PaymentTransactionRendererCompose` in
 * `multipaz-compose` and `PaymentTransactionRendererSwiftUi` in `multipaz-swiftui`, and
 * `PingTransaction` with `PingTransactionRendererCompose` and `PingTransactionRendererSwiftUi`;
 * `addDefaultComposeRenderers()` / `addDefaultSwiftUiRenderers()` registers all of them at once.
 * The samples register their own renderer for the SDK's payment type as well, for their own
 * look and the other payload fields on a details page: `TestAppTransactionDataRenderers.kt`,
 * used in `App.kt`, and for SwiftUI `SwiftTestAppTransactionDataRenderers.swift`, held in
 * `ViewModel.swift`.
 *
 * @param PayloadT type of the transaction-specific payload data.
 * @param displayName human-readable transaction name.
 * @param identifier unique transaction type identifier, corresponds to the `type` property in
 *  transaction data in OpenID4VP; all [TransactionType] objects must have distinct identifiers.
 * @param kbJwtResponseClaimName if transaction processing results in any data, it will be inserted
 *  in key binding JWT using this claim name; all [TransactionType] objects must have distinct values.
 * @param iso18013RequestInfoIdentifier transaction type to use in `transactionData` map in
 *  `requestInfo` map in ISO/IEC 18013-5 document request to represent this transaction data;
 *  all [TransactionType] objects must have distinct values.
 * @param openId4VpMdocResponseNamespace namespace to use in `deviceSigned` namespace map in
 *  OpenID4VP response; defaults to [identifier].
 */
abstract class TransactionType<PayloadT: Any>(
    val displayName: String,
    val identifier: String,
    val kbJwtResponseClaimName: String = identifier,
    val iso18013RequestInfoIdentifier: String = identifier,
    val openId4VpMdocResponseNamespace: String = identifier,
) {
    /**
     * Returns the DeviceSigned namespace to use for the given presentment protocol.
     *
     * @param protocol the presentment protocol.
     * @return the DeviceSigned namespace to use for [protocol].
     */
    fun getMdocResponseNamespace(protocol: TransactionProtocol): String = when (protocol) {
        TransactionProtocol.ISO_18013_5 -> ISO_18013_TRANSACTION_DATA_NAMESPACE
        TransactionProtocol.OPENID4VP -> openId4VpMdocResponseNamespace
    }

    /**
     * Serializes transaction data for use in OpenID4VP protocol.
     *
     * @param payload transaction-specific data
     * @param credentialIds list of DCQL credential ids to which this transaction should be applied
     * @param hashAlgorithms optional list of hash algorithms that are accepted by the verifier
     * @return JSON-serialized (but **not** Base64Url-encoded!) transaction data
     * @throws UnsupportedOperationException by default if not overridden for OpenID4VP.
     */
    open fun serializeOpenId4VpRequest(
        payload: PayloadT,
        credentialIds: List<String>,
        hashAlgorithms: List<Algorithm>? = null
    ): String = throw UnsupportedOperationException("serializeOpenId4VpRequest not implemented for '$identifier'")

    /**
     * Serializes transaction data for use in ISO/IEC 18013 protocols.
     *
     * @param payload transaction-specific data
     * @return serialized transaction data as a CBOR map (TransactionDataContent)
     * @throws UnsupportedOperationException by default if not overridden for ISO/IEC 18013.
     */
    open fun serializeIso18013Request(payload: PayloadT): DataItem =
        throw UnsupportedOperationException("serializeIso18013Request not implemented for '$identifier'")

    /**
     * Parses transaction data serialized for use in OpenID4VP protocol.
     *
     * @param jsonString parsed JSON string from base64url-encoded OpenID4VP transaction_data
     * @return transaction payload
     * @throws UnsupportedOperationException by default if not overridden for OpenID4VP.
     */
    open fun parseOpenId4VpRequest(jsonString: String): PayloadT =
        throw UnsupportedOperationException("parseOpenId4VpRequest not implemented for '$identifier'")

    /**
     * Parses transaction data serialized for use in ISO/IEC 18013 protocols.
     *
     * @param dataItem value of the transaction data item in `transactionData` inside `requestInfo`
     * @return transaction payload
     * @throws UnsupportedOperationException by default if not overridden for ISO/IEC 18013.
     */
    open fun parseIso18013Request(dataItem: DataItem): PayloadT =
        throw UnsupportedOperationException("parseIso18013Request not implemented for '$identifier'")


    /**
     * Parses transaction data serialized for use in OpenID4VP protocol.
     *
     * The payload comes from [parseOpenId4VpRequest]. The hash algorithms the verifier accepts
     * come from `transaction_data_hashes_alg`, so a type that does not override this function
     * still hashes its transaction data with the algorithm the verifier asked for.
     *
     * If `transaction_data_hashes_alg` is absent or `null`, [TransactionData.hashAlgorithms] is
     * left `null` and the default algorithm applies.
     *
     * @param serialized the base64url-encoded JSON transaction data item.
     * @return transaction data wrapping the parsed payload.
     * @throws IllegalArgumentException if `transaction_data_hashes_alg` is present but not an
     *  array of strings, or names no known hash algorithm.
     */
    open fun parseJson(serialized: ByteString): TransactionData<PayloadT> {
        val jsonString = serialized.decodeToString().fromBase64Url().decodeToString()
        val jsonObject = Json.parseToJsonElementBounded(jsonString).jsonObject
        return TransactionData(
            type = this,
            payload = parseOpenId4VpRequest(jsonString),
            protocol = TransactionProtocol.OPENID4VP,
            rawBytes = serialized,
            hashAlgorithms = parseJoseHashAlgorithms(
                jsonObject["transaction_data_hashes_alg"]
                    ?.takeIf { it != JsonNull }
                    ?.also {
                        require(it is JsonArray) {
                            "'transaction_data_hashes_alg' must be an array of strings: $it"
                        }
                    }
                    ?.jsonArray
                    ?.map { alg ->
                        require(alg is JsonPrimitive && alg.isString) {
                            "Hash algorithm in 'transaction_data_hashes_alg' must be a string: $alg"
                        }
                        alg.content
                    }
            ),
        )
    }

    /**
     * Parses transaction data serialized for use in ISO/IEC 18013-5 presentment.
     *
     * @param serialized the CBOR data item representing the transaction request.
     * @return transaction data wrapping the parsed payload.
     */
    open fun parseCbor(serialized: DataItem): TransactionData<PayloadT> {
        return TransactionData(
            type = this,
            payload = parseIso18013Request(serialized),
            protocol = TransactionProtocol.ISO_18013_5,
            rawBytes = Cbor.encode(serialized),
        )
    }

    /**
     * Determines if this transaction is applicable to the given credential.
     *
     * When transaction cannot be processed, it removes a particular "use case" or credential
     * set option from consideration. If other options are available, presentment still may
     * succeed.
     *
     * When [delegates] is `true`, only [KeyBoundSdJwtVcCredential] credentials are applicable.
     * For mdoc credentials this method checks whether the MSO authorizes the device key for
     * [ISO_18013_TRANSACTION_DATA_NAMESPACE] in [MobileSecurityObject.deviceKeyAuthorizedNamespaces] or
     * for [identifier] in [MobileSecurityObject.deviceKeyAuthorizedDataElements].
     *
     * @param transactionData transaction data being considered
     * @param credential one of the credentials in the [Document] being considered
     * @return true if transaction can be processed false if it cannot
     */
    open suspend fun isApplicable(
        transactionData: TransactionData<PayloadT>,
        credential: Credential
    ): Boolean {
        if (credential !is SecureAreaBoundCredential) {
            return false
        }
        if (delegates && credential !is KeyBoundSdJwtVcCredential) {
            return false
        }
        return if (credential is MdocCredential) {
            // For mdoc there is a per-credential KeyAuthorizations section. We need to check
            // it to determine if this transaction can be applied to this credential
            val expectedNamespace = getMdocResponseNamespace(transactionData.protocol)
            when (transactionData.protocol) {
                TransactionProtocol.ISO_18013_5 -> {
                    credential.mso.deviceKeyAuthorizedNamespaces.contains(expectedNamespace) ||
                        credential.mso.deviceKeyAuthorizedDataElements[expectedNamespace]?.contains(identifier) == true
                }
                TransactionProtocol.OPENID4VP -> {
                    credential.mso.deviceKeyAuthorizedNamespaces.contains(expectedNamespace) ||
                        credential.mso.deviceKeyAuthorizedDataElements[expectedNamespace] != null
                }
            }
        } else {
            true
        }
    }

    /**
     * Whether presenting this transaction requires the holder to explicitly accept it.
     *
     * When `true`, presentment is refused unless [isUserInputAccepted] accepts the user input
     * collected by the wallet. A wallet must therefore only offer such a type when it has an
     * application-provided renderer that shows the complete payload and collects the acceptance;
     * without one, the request is refused rather than approved blind.
     *
     * The default is `false`, because most transaction types do not depend on the holder
     * approving their contents (for example, a transaction that only carries a receipt).
     */
    open val requiresUserAcceptance: Boolean = false

    /**
     * Determines whether [userInput] approves this transaction.
     *
     * Only consulted when [requiresUserAcceptance] is `true`. The default rejects every input,
     * including `null`, so a type that overrides [requiresUserAcceptance] must also override this
     * to say which input counts as acceptance. A missing override therefore refuses presentment
     * instead of silently signing a transaction the holder never accepted.
     *
     * @param userInput the input the wallet collected for this transaction, or `null` if none was
     *  collected (for example, because consent was silent).
     * @return `true` if the input is sufficient to present the transaction.
     */
    open fun isUserInputAccepted(userInput: TransactionUserInput?): Boolean = false

    /**
     * Determines whether this transaction may be included in a response.
     *
     * This is the check presentment uses before generating transaction response elements. It is
     * fail-closed: a transaction that [requiresUserAcceptance] is refused unless
     * [isUserInputAccepted] accepts the collected input, which means a wallet that cannot render
     * the transaction (and therefore cannot collect an acceptance) refuses to present it.
     *
     * Also see [checkPresentationAllowed] and [checkTransactionsPresentable], the throwing forms
     * used by presentment.
     *
     * @param userInput the input the wallet collected for this transaction, or `null`.
     * @return `true` if the transaction may be presented.
     */
    fun isPresentationAllowed(userInput: TransactionUserInput?): Boolean =
        !requiresUserAcceptance || isUserInputAccepted(userInput)

    /**
     * Checks that this transaction may be included in a response, throwing if it may not.
     *
     * Presentment calls this before generating any transaction evidence, and
     * [generateMdocResponseElements] and [generateSdJwtResponseClaims] call it too, so a caller
     * building a response itself is gated the same way instead of silently signing a transaction
     * the holder never accepted.
     *
     * @param userInput the input the wallet collected for this transaction, or `null`.
     * @throws IllegalStateException if the transaction requires acceptance and none was collected.
     */
    fun checkPresentationAllowed(userInput: TransactionUserInput?) {
        check(isPresentationAllowed(userInput)) {
            "Can't present transaction '$identifier': it requires the holder to accept its " +
                "contents, but no acceptance was collected. The application may be out of " +
                "date or have no transaction data renderer for this type."
        }
    }

    /**
     * Generates device-signed data elements for an Mdoc credential.
     *
     * Used for Case 1 (ISO 18013-5) and Case 4 (OpenID4VP). A transaction that
     * [requiresUserAcceptance] without the input accepting it is refused here as well, so a
     * caller building a response itself cannot sign it.
     *
     * @param transactionData transaction data
     * @param credential credential being presented
     * @param userInput additional data specified by the user
     * @param docRequestId document request index in ISO 18013-5, null in OpenID4VP
     * @return map of data elements for `DeviceSigned.nameSpaces["org.iso.transactiondata"][identifier]`
     */
    open suspend fun generateMdocResponseElements(
        transactionData: TransactionData<PayloadT>,
        credential: Credential,
        userInput: TransactionUserInput?,
        docRequestId: Int? = null
    ): Map<String, DataItem> = buildMap {
        checkPresentationAllowed(userInput)
        userInput?.generateMdocResponseElements(transactionData, credential)?.let { putAll(it) }
        if (transactionData.protocol == TransactionProtocol.OPENID4VP) {
            val alg = transactionData.hashAlgorithms?.first()?.also {
                put("transactionDataHashAlg", it.coseAlgorithmIdentifier!!.toDataItem())
            }
            put("transactionDataHash",
                transactionData.computeHash(alg ?: Algorithm.SHA256).toDataItem())
        } else {
            docRequestId?.let { put("docRequestId", it.toDataItem()) }
        }
    }

    /**
     * Generates Key Binding JWT claims for an SD-JWT credential.
     *
     * Used for Case 2 (ISO 18013-5) and Case 3 (OpenID4VP). A transaction that
     * [requiresUserAcceptance] without the input accepting it is refused here as well, so a
     * caller building a response itself cannot sign it.
     *
     * @param transactionData transaction data
     * @param credential credential being presented
     * @param userInput additional data specified by the user
     * @param docRequestId document request index in ISO 18013-5, null in OpenID4VP
     * @return map of claims to include in the KB-JWT payload
     */
    open suspend fun generateSdJwtResponseClaims(
        transactionData: TransactionData<PayloadT>,
        credential: Credential,
        userInput: TransactionUserInput?,
        docRequestId: Int? = null
    ): Map<String, JsonElement> = buildMap {
        checkPresentationAllowed(userInput)
        userInput?.generateSdJwtResponseClaims(transactionData, credential)?.let { putAll(it) }
        if (transactionData.protocol == TransactionProtocol.ISO_18013_5) {
            docRequestId?.let { put("doc_request_id", JsonPrimitive(it)) }
        }
    }

    /**
     * Whether this transaction type delegates authority via a [DelegatedSdJwt] rather than an
     * ordinary SD-JWT+KB or ISO mdoc presentation.
     *
     * When `true`:
     * - Multiple items share one acceptance and one delegation hop. Only one item may
     *   return non-empty SD-JWT response claims for [kbJwtResponseClaimName]. Response
     *   generation rejects duplicate claims. Put the authorized data in the delegation payloads.
     * - [isApplicable] returns `false` for credentials other than [KeyBoundSdJwtVcCredential].
     * - The wallet answers with a Delegated SD-JWT: [generateSdJwtDelegation] must return a
     *   delegation for each item of this type, or the request is refused when the response is
     *   generated — after the person approved, but before anything is signed and before the
     *   credential's use is counted.
     * - Verification rejects non-delegated SD-JWT+KB presentations, ISO mdoc presentations, and
     *   `dSD-JWT+KB` presentations where transaction data is bound only to a trailing `KB-JWT`
     *   rather than the terminal `KB-SD-JWT` hop.
     * - [verifySdJwtDelegation] must be overridden to validate the delegated mandates against the
     *   request; its default implementation fails closed with [IllegalStateException].
     *
     * A type that returns a delegation from [generateSdJwtDelegation] must set this to `true`:
     * the presentment refuses a request whose type does not declare it. A request in which more
     * than one transaction type sets this is refused before any consent is shown.
     */
    open val delegates: Boolean
        get() = false

    /**
     * Generates a delegation for an SD-JWT credential.
     *
     * If this returns non-`null`, the response is a Delegated SD-JWT where the returned
     * mandates are appended as a new `KB-SD-JWT` hop, instead of an ordinary SD-JWT+KB.
     * Types that don't delegate keep the default and use [generateSdJwtResponseClaims].
     *
     * This is asked for OpenID4VP and ISO/IEC 18013-5 requests alike. In an OpenID4VP
     * request the Delegated SD-JWT takes the place of the ordinary presentation. In an
     * ISO/IEC 18013-5 request it is carried in an [org.multipaz.mdoc.response.OtherDocument],
     * in the clear or in [org.multipaz.mdoc.response.EncryptedDocuments] as the request
     * asks, with the `nonce` and `aud` set to the session transcript hash.
     *
     * @param transactionData transaction data
     * @param credential credential being presented
     * @param userInput additional data specified by the user
     * @return the delegation to perform or `null` if this transaction doesn't delegate
     */
    open suspend fun generateSdJwtDelegation(
        transactionData: TransactionData<PayloadT>,
        credential: Credential,
        userInput: TransactionUserInput?,
    ): SdJwtDelegation? {
        checkPresentationAllowed(userInput)
        return null
    }

    /**
     * Verifies transaction response returned in an Mdoc presentation.
     *
     * @param transactionData transaction data that was sent with the request
     * @param responseElements device-signed response elements for this transaction
     * @throws IllegalStateException if verification fails or if [delegates] is `true`
     */
    open suspend fun verifyMdocResponse(
        transactionData: TransactionData<PayloadT>,
        responseElements: Map<String, DataItem>
    ) {
        if (delegates) {
            throw IllegalStateException(
                "Transaction type '$identifier' delegates and cannot be verified in an ISO mdoc presentation"
            )
        }
        if (transactionData.protocol == TransactionProtocol.OPENID4VP) {
            val hashAlg = responseElements["transactionDataHashAlg"]?.let {
                Algorithm.fromCoseAlgorithmIdentifier(it.asNumber.toInt())
            }
            val hash = responseElements["transactionDataHash"] as? Bstr
                ?: throw IllegalStateException("Invalid response for transaction '$identifier'")
            val expectedHash = transactionData.computeHash(hashAlg ?: Algorithm.SHA256)
            if (hash.asBstr != expectedHash) {
                throw IllegalStateException("Transaction hash failed to verify for '$identifier'")
            }
        }
    }

    /**
     * Verifies transaction response returned in an SD-JWT presentation.
     *
     * @param transactionData transaction data that was sent with the request
     * @param responseClaims KB-JWT response claims for this transaction
     */
    open suspend fun verifySdJwtResponse(
        transactionData: TransactionData<PayloadT>,
        responseClaims: Map<String, JsonElement>
    ) {
    }

    /**
     * Verifies a Delegated SD-JWT presentation (`draft-ietf-oauth-delegate-sd-jwt`) against all
     * requested items of this transaction type.
     *
     * [DelegatedSdJwt.verify] invokes this once per distinct [TransactionType] present in the
     * request's transaction data, passing every [TransactionData] item of this type in request
     * order. Delegating transaction types (where [delegates] is `true`) must override this method
     * to verify that [VerifiedDelegatedSdJwt.finalDelegatePayloads] (along with final hop metadata
     * and disclosures) matches the requested terms in count, order, and content, and contains no
     * unrequested mandates.
     *
     * By default, this fails closed with [IllegalStateException] when [delegates] is `true`, and
     * is a no-op when [delegates] is `false`.
     *
     * @param transactionData all transaction data items of this type from the request, in request
     *   order.
     * @param delegation the cryptographically verified delegation chain.
     * @throws IllegalStateException if the delegated mandates or hop metadata do not match the
     *   request, or if [delegates] is `true` and this method is not overridden.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalStateException::class, CancellationException::class)
    open suspend fun verifySdJwtDelegation(
        transactionData: List<TransactionData<PayloadT>>,
        delegation: VerifiedDelegatedSdJwt,
    ) {
        if (delegates) {
            throw IllegalStateException(
                "Transaction type '$identifier' delegates and must override verifySdJwtDelegation()"
            )
        }
    }

    /**
     * Validates the transaction data items of this type in a request, before any consent is
     * shown, whether it is an OpenID4VP or an ISO/IEC 18013-5 one.
     *
     * For OpenID4VP this is called once per credential query, with every item of this type that
     * targets that credential. For ISO/IEC 18013-5 it is called once per matching candidate
     * credential, so possibly several times for one request — or not at all, when no credential
     * matches — and an implementation should be idempotent across those calls. Unlike
     * [parseOpenId4VpRequest] this is `suspend`, so it can do work such as hashing disclosures.
     * A type that resolves something here, to show it to the person, can return items holding
     * it, and those are the ones the rest of the presentment uses.
     *
     * @param items the transaction data items of this type for one credential query
     * @return the items to go on with, one for each of [items] in the same order, each the same
     *   as the one it replaces except for what the type resolved onto it; [items] itself by
     *   default
     * @throws IllegalArgumentException if the request is malformed, which aborts it.
     * @throws CancellationException if the coroutine is cancelled.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    open suspend fun validateTransactionRequest(
        items: List<TransactionData<PayloadT>>
    ): List<TransactionData<PayloadT>> = items

    companion object {
        private const val TAG = "TransactionType"

        /**
         * Converts the list of algorithms for use in ISO/IEC 18013 protocols.
         *
         * Only algorithms with well-defined COSE identifiers are passed through
         *
         * @param transactionDataHashesAlg optional list of hash algorithms, or `null`.
         * @return list of algorithms as COSE identifiers
         * @throws IllegalArgumentException if no algorithms can be represented
         */
        fun coseHashAlgorithms(transactionDataHashesAlg: List<Algorithm>?): List<Long>? =
            transactionDataHashesAlg
                ?.mapNotNull { it.coseAlgorithmIdentifier?.toLong() }
                ?.ifEmpty { throw IllegalArgumentException("No valid hash algorithms") }

        /**
         * Converts the list of algorithms for use in OpenID4VP protocol.
         *
         * Only algorithms with well-defined JOSE identifiers are passed through
         *
         * @param transactionDataHashesAlg optional list of hash algorithms, or `null`.
         * @return list of algorithms as JOSE identifiers
         * @throws IllegalArgumentException if no algorithms can be represented
         */
        fun joseHashAlgorithms(transactionDataHashesAlg: List<Algorithm>?): List<String>? =
            transactionDataHashesAlg
                ?.mapNotNull { it.hashAlgorithmName ?: it.joseAlgorithmIdentifier }
                ?.ifEmpty { throw IllegalArgumentException("No valid hash algorithms") }

        /**
         * Parses the list of JOSE algorithm identifiers.
         *
         * Unknown algorithm identifiers are skipped (and logged).
         *
         * @param transactionDataHashesAlg optional list of JOSE hash algorithm identifiers, or `null`.
         * @return list of algorithms
         * @throws IllegalArgumentException if there are no known algorithms in the list
         */
        fun parseJoseHashAlgorithms(transactionDataHashesAlg: List<String>?): List<Algorithm>? =
            transactionDataHashesAlg?.mapNotNull {
                try {
                    Algorithm.fromHashAlgorithmIdentifier(it)
                } catch (err: IllegalArgumentException) {
                    Logger.e(TAG, "Unknown hash algorithm '$it'", err)
                    null
                }
            }?.ifEmpty {
                throw IllegalArgumentException("No valid hash algorithms")
            }

        /**
         * Parses the list of COSE algorithm identifiers.
         *
         * Unknown algorithm identifiers are skipped (and logged).
         *
         * @param transactionDataHashesAlg optional list of COSE hash algorithm identifiers, or `null`.
         * @return list of algorithms
         * @throws IllegalArgumentException if there are no known algorithms in the list
         */
        fun parseCoseHashAlgorithms(transactionDataHashesAlg: List<Long>?): List<Algorithm>? =
            transactionDataHashesAlg?.mapNotNull {
                try {
                    Algorithm.fromCoseAlgorithmIdentifier(it.toInt())
                } catch (err: IllegalArgumentException) {
                    Logger.e(TAG, "Unknown hash algorithm '$it'", err)
                    null
                }
            }?.ifEmpty {
                throw IllegalArgumentException("No valid hash algorithms")
            }
    }
}

/**
 * Checks that the transactions of one credential may be presented, before any transaction
 * evidence is generated.
 *
 * Every transaction that requires user acceptance must have collected it, and a credential may
 * carry at most one transaction of such a type. Acceptance is recorded once per type, so
 * individual statements of the same type cannot be approved separately. A
 * [TransactionType.delegates] type is the exception: its items are answered together in one
 * Delegated SD-JWT hop, and the holder accepts the permission as a whole.
 *
 * @param transactions the transaction data of the credential.
 * @param transactionUserInput the user input the wallet collected, keyed by
 * [TransactionType.identifier], or `null` if none was collected.
 * @throws IllegalStateException if a transaction requires an acceptance that was not collected,
 * or if more than one transaction of an acceptance-requiring, non-delegating type is present.
 */
fun checkTransactionsPresentable(
    transactions: List<TransactionData<*>>,
    transactionUserInput: Map<String, TransactionUserInput>?,
) {
    for (transaction in transactions) {
        transaction.type.checkPresentationAllowed(
            transactionUserInput?.get(transaction.type.identifier)
        )
        if (transaction.type.requiresUserAcceptance && !transaction.type.delegates) {
            check(transactions.count { it.type == transaction.type } == 1) {
                "Can't present more than one transaction '${transaction.type.identifier}': it " +
                    "requires the holder to accept its contents, and only one acceptance and " +
                    "response per transaction type is collected and returned."
            }
        }
    }
}
