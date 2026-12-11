package org.multipaz.revocation

/**
 * Result of checking a document's revocation status.
 *
 * @property state high-level state of the revocation status check.
 * @property isTrusted indicates if revocation data was validated to be trusted (including signature
 *  verification), for non-[RevocationCheckState.UNKNOWN] state this can only be `false` when
 *  `onlyTrusted` [RevocationChecker.check] parameter was set to `false`.
 * @property error when non-`null` explains why the check failed (when [state]
 *  is [RevocationCheckState.UNKNOWN]) or stale (for other [state] values).
 * @property aggregationUri optional status list aggregation URI discovered from the verified
 *  revocation list token (`aggregation_uri`) or issuer certificate extension `1.0.23220.4.2.1`,
 *  or `null` if unavailable.
 */
data class RevocationCheckResult(
    val state: RevocationCheckState,
    val isTrusted: Boolean,
    val error: Throwable? = null,
    val aggregationUri: String? = null,
)