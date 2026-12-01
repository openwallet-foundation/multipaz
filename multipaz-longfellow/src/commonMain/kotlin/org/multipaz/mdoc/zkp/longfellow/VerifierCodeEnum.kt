package org.multipaz.mdoc.zkp.longfellow

/** Enum for the MDocVerifierErrorCode in mdoc_zk.h. */
internal enum class VerifierCodeEnum(val value: Int) {
    MDOC_VERIFIER_SUCCESS(0),
    MDOC_VERIFIER_CIRCUIT_PARSING_FAILURE(1),
    MDOC_VERIFIER_PROOF_TOO_SMALL(2),
    MDOC_VERIFIER_HASH_PARSING_FAILURE(3),
    MDOC_VERIFIER_SIGNATURE_PARSING_FAILURE(4),
    MDOC_VERIFIER_GENERAL_FAILURE(5),
    MDOC_VERIFIER_NULL_INPUT(6),
    MDOC_VERIFIER_INVALID_INPUT(7),
    MDOC_VERIFIER_ARGUMENTS_TOO_SMALL(8),
    MDOC_VERIFIER_ATTRIBUTE_NUMBER_MISMATCH(9),
    MDOC_VERIFIER_INVALID_ZK_SPEC_VERSION(10),
    MDOC_VERIFIER_INVALID_CBOR(11);

    companion object {
        private val map = entries.associateBy(VerifierCodeEnum::value)
        fun fromInt(value: Int): VerifierCodeEnum? = map[value]
    }
}
