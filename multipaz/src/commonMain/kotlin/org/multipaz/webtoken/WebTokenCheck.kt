package org.multipaz.webtoken

/**
 * Defines a specific type of JWT validation.
 *
 * @param webTokenClaim if present, checks that the specific property is of the given value
 */
enum class WebTokenCheck(
    val webTokenClaim: WebTokenClaim<String>? = null
) {
    /** Checks that `jti` (or `cti`) is fresh within the partition/namespace given as the check value. */
    IDENT,

    /** Verifies the signature against a trusted key from the configuration key given as the check value. */
    TRUST,

    /** Validates the nonce/challenge claim named by the check value (typically `"nonce"` or `"challenge"`). */
    CHALLENGE,

    /**
     * When set to `"required"` alongside [TRUST], checks that `iss` matches the leaf certificate's
     * subject `CN` when an `x5c` or `x5chain` certificate chain is present (ignored when validating
     * without [TRUST] or when no `x5c`/`x5chain` header is present).
     */
    X5C_CN_ISS_MATCH,

    /** Checks that the `nonce` claim equals the check value (prefer [CHALLENGE] for stateful validation). */
    NONCE(WebTokenClaim.Nonce),

    /** Checks that the header `typ` parameter equals the check value. */
    TYP(WebTokenClaim.Typ),

    /** Checks that the `aud` claim equals the check value. */
    AUD(WebTokenClaim.Aud),

    /** Checks that the `iss` claim equals the check value. */
    ISS(WebTokenClaim.Iss),

    /** Checks that the `sub` claim equals the check value. */
    SUB(WebTokenClaim.Sub),

    /** Checks that the `htu` claim (HTTP target URI) equals the check value. */
    HTU(WebTokenClaim.Htu),

    /** Checks that the `htm` claim (HTTP method) equals the check value. */
    HTM(WebTokenClaim.Htm),

    /** Checks that the `ath` claim (access token hash) equals the check value. */
    ATH(WebTokenClaim.Ath),
}