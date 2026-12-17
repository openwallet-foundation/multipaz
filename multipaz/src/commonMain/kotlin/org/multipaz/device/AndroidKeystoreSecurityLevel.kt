package org.multipaz.device

/**
 * Security levels reported by Android Keystore / KeyMint key attestation.
 */
enum class AndroidKeystoreSecurityLevel {
    /** Key material is protected in software without dedicated hardware isolation. */
    SOFTWARE,

    /** Key material is protected in a Trusted Execution Environment (TEE). */
    TRUSTED_ENVIRONMENT,

    /** Key material is protected in a dedicated hardware security chip (StrongBox). */
    STRONG_BOX
}