package org.multipaz.verification

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.trustmanagement.TrustManagerInterface
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Data that describes the self-contained result of presentation in a way that can be stored
 * and verified (immediately or at a later time).
 */
@CborSerializable
sealed class PresentmentRecord() : AutoCloseable {
    /**
     * Verifies that the presentation was bound to the expected nonce.
     *
     * NB: nonce is only used for certain request types, specifically DC API and OpenID4VP requests.
     *
     * @param nonce the expected nonce (e.g. the one returned by
     *     [PaymentProcessor.createTransaction]).
     * @throws org.multipaz.rpc.handler.InvalidRequestException if the nonce does not match.
     */
    abstract suspend fun verifyNonce(nonce: ByteString)

    /**
     * Verifies the cryptographic validity of the presentment.
     * This includes verifying that the credential holder approved all transactions that apply to
     * the presented credentials, even if no data was sent as a response for a given transaction.
     *
     * Note that this method does not verify whether the issuer is trusted; callers must verify
     * [VerifiedPresentation.documentSignerCertChain] against an appropriate
     * [TrustManagerInterface] (passing [MdocVerifiedPresentation.docType] as `docType` for ISO
     * mdoc presentations, and checking revocation status if applicable).
     *
     * @param atTime the time at which to evaluate validity.
     * @param documentTypeRepository optional [DocumentTypeRepository] for resolving claim metadata
     *     and transaction types.
     * @param zkSystemRepository optional [ZkSystemRepository] for verifying Zero-Knowledge Proofs.
     * @param delegation whether the presentation may be a Delegated SD-JWT, and what kinds of one
     *     are accepted; `null` (the default) refuses delegation. A record of a delegated
     *     presentation cannot be verified without one. A non-`null` policy applies to every
     *     SD-JWT credential in the record, not only ones answering a delegating type — check
     *     [JsonVerifiedPresentation.delegation] on each returned presentation if delegation is
     *     expected only for some of them.
     * @return a list of verification results, one per document/credential in the presentation.
     */
    abstract suspend fun verify(
        atTime: Instant = Clock.System.now(),
        documentTypeRepository: DocumentTypeRepository? = null,
        zkSystemRepository: ZkSystemRepository? = null,
        delegation: DelegationPolicy? = null
    ): List<VerifiedPresentation>

    override fun close() {}

    companion object
}
