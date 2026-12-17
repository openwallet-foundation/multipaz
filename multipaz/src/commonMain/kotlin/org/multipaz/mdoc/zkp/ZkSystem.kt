package org.multipaz.mdoc.zkp

import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import org.multipaz.cbor.DataItem
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.request.RequestedClaim

/**
 * Interface representing a Zero-Knowledge Proof system that can generate and verify proofs
 * for identity documents according to the ISO/IEC 18013-5 standard.
 */
interface ZkSystem {
    /**
     * The unique name identifying this ZK system implementation.
     */
    val name: String

    /**
     * A list of all [ZkSystemSpec]s supported by this ZK system. Each spec describes
     * the parameters and configuration for a supported circuit or proof scheme.
     */
    val systemSpecs: List<ZkSystemSpec>

    /**
     * Generates a zero-knowledge proof for a given document using the specified [zkSystemSpec]
     * and session context.
     *
     * @param zkSystemSpec the system spec indicating which ZK circuit or rules to use
     * @param document the [MdocDocument] to generate a proof for.
     * @param sessionTranscript the Session Transcript used for the document.
     * @param timestamp the timestamp to record in the generated proof.
     * @return a [ZkDocument] containing the resulting proof and metadata
     */
    fun generateProof(
        zkSystemSpec: ZkSystemSpec,
        document: MdocDocument,
        sessionTranscript: DataItem,
        timestamp: Instant = Clock.System.now()
    ): ZkDocument

    /**
     * Verifies a zero-knowledge proof in the given [zkDocument] using the provided session context.
     *
     * @param zkDocument the document containing the proof and associated metadata
     * @param zkSystemSpec the system spec used to generate the proof
     * @param sessionTranscript the Session Transcript used for the document.
     * @param atTime the point in time against which [ZkDocumentData.timestamp] is verified.
     * @param maxTimestampDrift maximum allowed difference between [atTime] and [ZkDocumentData.timestamp].
     * @throws ProofVerificationFailureException if the proof is invalid or cannot be verified
     */
    fun verifyProof(
        zkDocument: ZkDocument,
        zkSystemSpec: ZkSystemSpec,
        sessionTranscript: DataItem,
        atTime: Instant = Clock.System.now(),
        maxTimestampDrift: Duration = 5.minutes,
    )

    /**
     * Searches through the provided [zkSystemSpecs] and returns the first one that is
     * compatible with the given document.
     *
     * This is used during proof generation to select the correct spec for a document instance.
     *
     * @param zkSystemSpecs the list of specs available from the device request
     * @param requestedClaims the requested claims.
     * @return a compatible [ZkSystemSpec], or null if none match
     */
    fun getMatchingSystemSpec(
        zkSystemSpecs: List<ZkSystemSpec>,
        requestedClaims: List<RequestedClaim>
    ): ZkSystemSpec?
}
