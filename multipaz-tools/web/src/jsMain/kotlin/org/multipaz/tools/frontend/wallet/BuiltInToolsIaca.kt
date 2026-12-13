@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.wallet

import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain

/**
 * Built-in P-384 `"Multipaz Tools IACA"` issuer authority used by default for self-signed
 * test credentials issued inside the opt-in Web Wallet (`/wallet`).
 *
 * WARNING: This keypair is intentionally bundled in public source code purely for developer
 * testing and interoperability experiments — never use it to issue credentials that represent
 * real identities or rely on its signatures in production.
 */
object BuiltInToolsIaca {
    const val DISPLAY_NAME = "Multipaz Tools IACA"
    const val SUBJECT_NAME = "C=US,ST=MA,O=Multipaz,CN=Multipaz Tools IACA"
    const val SKI_HEX = "de6d33d42a80339c5159983120b5ba0c66a72797"

    /** Public X.509 certificate for `"Multipaz Tools IACA"` (valid 2025-01-01 to 2036-01-01 UTC). */
    val IACA_CERT_PEM: String = """
        -----BEGIN CERTIFICATE-----
        MIICkTCCAhigAwIBAgIQGhun0nS8W9DBlKdf8vtUCzAKBggqhkjOPQQDAzBLMRwwGgYDVQQDDBNN
        dWx0aXBheiBUb29scyBJQUNBMREwDwYDVQQKDAhNdWx0aXBhejELMAkGA1UECAwCTUExCzAJBgNV
        BAYTAlVTMB4XDTI1MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowSzEcMBoGA1UEAwwTTXVsdGlw
        YXogVG9vbHMgSUFDQTERMA8GA1UECgwITXVsdGlwYXoxCzAJBgNVBAgMAk1BMQswCQYDVQQGEwJV
        UzB2MBAGByqGSM49AgEGBSuBBAAiA2IABBKuXikYDnMFzfWIXT2GD6NuNxqtRrsPMUoeXGayy4tL
        SM1DWuyJvrwu/Io5/+zuOPzcMwCC/LC2W4lI6ZweMsbz8E2LL+5OxkIGhKnCuDAsKooCIfX0HG+y
        Dn8KP9oUyaOBwDCBvTAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAmBgNVHRIE
        HzAdhhtodHRwczovL3Rvb2xzLm11bHRpcGF6Lm9yZy8wLwYDVR0fBCgwJjAkoCKgIIYeaHR0cHM6
        Ly90b29scy5tdWx0aXBhei5vcmcvY3JsMB0GA1UdDgQWBBTebTPUKoAznFFZmDEgtboMZqcnlzAf
        BgNVHSMEGDAWgBTebTPUKoAznFFZmDEgtboMZqcnlzAKBggqhkjOPQQDAwNnADBkAjAVQtkraoED
        AZm5xGJxCIzkOsn7T6pfilGbxdfNaEovRj7hq2Ay1QpRPOrK4BJ+m6gCMC+f2NmPYPuyjst3I9h/
        31QGpteyXF0/tTwvgoPRRbckQb9gakFG74KmR9dN512I1w==
        -----END CERTIFICATE-----
    """.trimIndent()

    /** Test-only PKCS#8 private key paired with [IACA_CERT_PEM] on P-384. */
    val IACA_PRIVATE_KEY_PEM: String = """
        -----BEGIN PRIVATE KEY-----
        MFcCAQAwEAYHKoZIzj0CAQYFK4EEACIEQDA+AgEBBDDCFFgSZTusCG832sjGb6RpkDX1FtTEV4h4
        n2l+Cs+Mk6XVfSETl/ppj4VOy+VDxJKgBwYFK4EEACI=
        -----END PRIVATE KEY-----
    """.trimIndent()

    /** Parsed built-in IACA [X509Cert]. */
    val cert: X509Cert by lazy { X509Cert.fromPem(IACA_CERT_PEM) }

    /** Parsed built-in test-only P-384 [EcPrivateKey]. */
    val privateKey: EcPrivateKey by lazy {
        EcPrivateKey.fromPem(IACA_PRIVATE_KEY_PEM, cert.ecPublicKey)
    }

    /** Ready-to-sign [AsymmetricKey.X509CertifiedExplicit] for the built-in test IACA. */
    val asymmetricKey: AsymmetricKey.X509CertifiedExplicit by lazy {
        AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = privateKey,
            algorithm = Algorithm.ESP384,
        )
    }
}
