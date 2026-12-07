package org.multipaz.prompt

/**
 * Options controlling the behavior and presentation of the consent prompt.
 *
 * @property showRequestInDetails developer option; if `true`, the consent prompt's requester
 *   information details view will allow inspecting the raw request (pretty-printed CBOR
 *   Concise Diagnostic Notation for ISO/IEC 18013-5, or for OpenID4VP either decoded JWT /
 *   JWS JSON Serialization headers and claims when signed or pretty-printed JSON when unsigned)
 *   when available on [org.multipaz.presentment.PresentmentData.request]. Defaults to `false`.
 * @property platformSpecific optional [PlatformConsentOptions] with platform-specific consent
 *   options, or `null` to use platform defaults.
 */
data class ConsentOptions(
    val showRequestInDetails: Boolean = false,
    val platformSpecific: PlatformConsentOptions? = null,
) {
    /**
     * Companion object for [ConsentOptions].
     */
    companion object {
        /**
         * Default consent options.
         */
        val Default = ConsentOptions()
    }
}
