package org.multipaz.issuer.openid4vci

import kotlinx.coroutines.CancellationException
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toHex
import kotlin.time.Instant

/**
 * Identity of a wallet authenticated during OpenID4VCI client attestation verification.
 *
 * @property id Stable identifier used to bind sessions and verify same-wallet key attestation.
 * @property displayName Human-readable wallet name for logging and authorization screens.
 */
data class VerifiedWallet(
    val id: String,
    val displayName: String,
)

/**
 * Trust policy hook authenticating OpenID4VCI wallet client attestation chains and key attestation
 * chains.
 *
 * Implementations MUST fail closed (return `null` or `false`) when a chain is missing, expired,
 * malformed, or fails signature validation.
 */
interface WalletTrustVerifier {
    /**
     * Verifies the `x5c` certificate chain from an `OAuth-Client-Attestation` JWT.
     *
     * @param chain Certificate chain extracted from the JWT `x5c` header.
     * @param atTime Instant at which certificate validity is evaluated.
     * @return The [VerifiedWallet] if trusted and valid, or `null` to reject.
     */
    suspend fun verifyWalletAttestation(chain: X509CertChain, atTime: Instant): VerifiedWallet?

    /**
     * Verifies the `x5c` certificate chain from a `key-attestation+jwt` credential proof against
     * the exact wallet identified by [walletId] that authenticated the issuance session.
     *
     * @param chain Certificate chain extracted from the key attestation JWT `x5c` header.
     * @param walletId [VerifiedWallet.id] recorded on the issuance session.
     * @param atTime Instant at which certificate validity is evaluated.
     * @return `true` if the chain is trusted for [walletId], `false` to reject.
     */
    suspend fun verifyKeyAttestation(chain: X509CertChain, walletId: String, atTime: Instant): Boolean

    /**
     * Checks whether the wallet identified by [walletId] is still trusted and active.
     *
     * Called on `/credential` so removed or suspended wallets lose access even with an unexpired
     * access token.
     *
     * @param walletId [VerifiedWallet.id] recorded on the issuance session.
     * @return `true` if active, `false` to reject credential issuance.
     */
    suspend fun isWalletActive(walletId: String): Boolean
}

/**
 * Registered trusted wallet entry holding pinned X.509 certificates for wallet attestation and
 * key attestation verification.
 *
 * @property id Stable unique identifier (for example, normalized lowercase wallet name).
 * @property displayName Human-readable wallet name.
 * @property walletAttestationCert Pinned leaf or CA certificate for `OAuth-Client-Attestation`.
 * @property keyAttestationCert Pinned leaf or CA certificate for `key-attestation+jwt`.
 */
data class TrustedWalletEntry(
    val id: String,
    val displayName: String,
    val walletAttestationCert: X509Cert,
    val keyAttestationCert: X509Cert,
)

/**
 * Strict [WalletTrustVerifier] enforcing exact leaf pinning or X.509 chain validation against an
 * explicit allowlist of [TrustedWalletEntry] records.
 *
 * Key attestation chains are strictly bound to the exact wallet ID that authenticated the session
 * (same-wallet binding).
 *
 * @param walletsProvider Suspending supplier returning the current trusted wallet allowlist.
 */
class X509WalletTrustVerifier(
    private val walletsProvider: suspend () -> List<TrustedWalletEntry>,
) : WalletTrustVerifier {

    /**
     * Creates an [X509WalletTrustVerifier] backed by a static list of [wallets].
     *
     * @param wallets Trusted wallet entries to allow.
     */
    constructor(wallets: List<TrustedWalletEntry>) : this({ wallets.toList() })

    override suspend fun verifyWalletAttestation(
        chain: X509CertChain,
        atTime: Instant,
    ): VerifiedWallet? {
        for (entry in walletsProvider()) {
            if (matchesTrustedCertificate(chain, entry.walletAttestationCert, atTime)) {
                return VerifiedWallet(id = entry.id, displayName = entry.displayName)
            }
        }
        return null
    }

    override suspend fun verifyKeyAttestation(
        chain: X509CertChain,
        walletId: String,
        atTime: Instant,
    ): Boolean {
        val entry = walletsProvider().firstOrNull { it.id == walletId } ?: return false
        return matchesTrustedCertificate(chain, entry.keyAttestationCert, atTime)
    }

    override suspend fun isWalletActive(walletId: String): Boolean =
        walletsProvider().any { it.id == walletId }

    @Serializable
    private data class JsonWalletEntry(
        val name: String,
        @SerialName("wallet_attestation_cert_pem") val walletAttestationCertPem: String,
        @SerialName("key_attestation_cert_pem") val keyAttestationCertPem: String,
    )

    @Serializable
    private data class JsonWalletsEnvelope(
        @SerialName("trusted_wallets") val trustedWallets: List<JsonWalletEntry>,
    )

    companion object {
        private const val MAX_CERT_INPUT_CHARS = 32 * 1024
        private const val MAX_WALLET_NAME_LENGTH = 80
        private const val MAX_JSON_CHARS = 4 * 1024 * 1024
        private const val MAX_JSON_ENTRIES = 200
        private val json = Json { ignoreUnknownKeys = false }

        /**
         * Parses a JSON allowlist (`{"trusted_wallets": [...]}` or `[...]`) containing PEM-encoded
         * wallet and key attestation certificates into an [X509WalletTrustVerifier].
         *
         * @param rawJson UTF-8 JSON document string (bounded to 4 MiB and 200 entries).
         * @return Configured [X509WalletTrustVerifier].
         * @throws IllegalArgumentException if the JSON structure, names, or certificates are invalid,
         *   or if duplicate wallet names are present.
         */
        suspend fun fromJson(rawJson: String): X509WalletTrustVerifier {
            require(rawJson.length <= MAX_JSON_CHARS) {
                "Trusted wallets JSON exceeds maximum size of $MAX_JSON_CHARS characters"
            }
            val parsed = Json.parseToJsonElementBounded(rawJson)
            val entries = when (parsed) {
                is JsonObject -> json.decodeFromString(JsonWalletsEnvelope.serializer(), rawJson).trustedWallets
                is JsonArray -> json.decodeFromString(ListSerializer(JsonWalletEntry.serializer()), rawJson)
                else -> throw IllegalArgumentException(
                    "Trusted wallets JSON must be an object with 'trusted_wallets' or an array"
                )
            }
            require(entries.size <= MAX_JSON_ENTRIES) {
                "Trusted wallets JSON exceeds maximum of $MAX_JSON_ENTRIES entries"
            }
            val seenIds = mutableSetOf<String>()
            val prepared = entries.map { entry ->
                val displayName = entry.name.trim()
                require(displayName.isNotEmpty() && displayName.length <= MAX_WALLET_NAME_LENGTH) {
                    "Wallet name must be between 1 and $MAX_WALLET_NAME_LENGTH characters"
                }
                require(displayName.none { it.code < 0x20 || it.code == 0x7F }) {
                    "Wallet name must not contain control characters"
                }
                val id = displayName.lowercase()
                require(seenIds.add(id)) {
                    "Duplicate wallet '$displayName' in trusted wallets JSON"
                }
                TrustedWalletEntry(
                    id = id,
                    displayName = displayName,
                    walletAttestationCert = parseSingleX509Cert(
                        entry.walletAttestationCertPem,
                        "walletAttestationCert",
                    ),
                    keyAttestationCert = parseSingleX509Cert(
                        entry.keyAttestationCertPem,
                        "keyAttestationCert",
                    ),
                )
            }
            return X509WalletTrustVerifier(prepared)
        }

        /**
         * Parses and validates exactly one PEM-encoded X.509 certificate, rejecting private key
         * material, multi-certificate bundles, oversized inputs, malformed public keys, inverted
         * validity windows, and invalid self-signatures.
         *
         * @param rawPem PEM text containing a single `CERTIFICATE` block.
         * @param fieldName Label included in error messages.
         * @return Parsed and validated [X509Cert].
         * @throws IllegalArgumentException if [rawPem] is not a single valid X.509 certificate.
         */
        suspend fun parseSingleX509Cert(rawPem: String, fieldName: String = "certificate"): X509Cert {
            require(rawPem.length <= MAX_CERT_INPUT_CHARS) {
                "$fieldName exceeds maximum allowed length"
            }
            val trimmed = rawPem.trim()
            require(trimmed.isNotEmpty()) { "$fieldName is required" }
            require(!trimmed.contains("PRIVATE KEY", ignoreCase = true)) {
                "$fieldName must not contain private key material"
            }
            val nonEmptyLines = trimmed.lines()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
            require(
                nonEmptyLines.size >= 3 &&
                    nonEmptyLines.first() == "-----BEGIN CERTIFICATE-----" &&
                    nonEmptyLines.last() == "-----END CERTIFICATE-----" &&
                    nonEmptyLines.subList(1, nonEmptyLines.size - 1).none {
                        it.startsWith("-----") || it.contains("-----BEGIN ") || it.contains("-----END ")
                    },
            ) {
                "$fieldName must contain exactly one PEM CERTIFICATE block"
            }
            return try {
                val cert = X509Cert.fromPem(trimmed)
                // Eagerly parse SubjectPublicKeyInfo so unsupported/malformed keys fail immediately.
                cert.publicKey
                require(cert.validityNotAfter >= cert.validityNotBefore) {
                    "validityNotAfter precedes validityNotBefore"
                }
                if (cert.subject == cert.issuer) {
                    cert.verify(cert.publicKey)
                }
                cert
            } catch (e: CancellationException) {
                throw e
            } catch (e: IllegalArgumentException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException("Invalid X.509 certificate in $fieldName: ${e.message}", e)
            }
        }

        /**
         * Verifies that [chain] either exactly matches [trustedCert] as a pinned leaf certificate
         * or validates cleanly up to [trustedCert] as a CA trust anchor at [atTime].
         *
         * @param chain Presented X.509 certificate chain.
         * @param trustedCert Pinned leaf certificate or CA anchor certificate.
         * @param atTime Instant at which certificate validity is evaluated.
         * @return `true` if [chain] matches and validates against [trustedCert], `false` otherwise.
         */
        suspend fun matchesTrustedCertificate(
            chain: X509CertChain,
            trustedCert: X509Cert,
            atTime: Instant,
        ): Boolean {
            if (chain.certificates.isEmpty()) return false
            if (atTime < trustedCert.validityNotBefore || atTime > trustedCert.validityNotAfter) {
                return false
            }
            if (chain.certificates.size == 1 && chain.certificates.first().encoded == trustedCert.encoded) {
                val leaf = chain.certificates.first()
                if (atTime < leaf.validityNotBefore || atTime > leaf.validityNotAfter) {
                    return false
                }
                return try {
                    if (leaf.subject == leaf.issuer) {
                        leaf.verify(leaf.publicKey)
                    }
                    true
                } catch (e: CancellationException) {
                    throw e
                } catch (_: SignatureVerificationException) {
                    false
                } catch (_: IllegalArgumentException) {
                    false
                }
            }
            val combined = if (chain.certificates.last().encoded == trustedCert.encoded) {
                chain
            } else {
                X509CertChain(chain.certificates + trustedCert)
            }
            return try {
                combined.validate(validateAt = atTime)
                if (trustedCert.subject == trustedCert.issuer) {
                    trustedCert.verify(trustedCert.publicKey)
                }
                true
            } catch (e: CancellationException) {
                throw e
            } catch (_: X509CertChainValidationException) {
                false
            } catch (_: SignatureVerificationException) {
                false
            } catch (_: IllegalArgumentException) {
                false
            }
        }
    }
}

/**
 * **Development and testing only — NEVER use in production.**
 *
 * Accepts wallet attestation and key attestation certificate chains from any issuer without
 * checking a pre-registered CA trust anchor list, while still enforcing basic cryptographic
 * self-consistency:
 * - Rejects empty certificate chains and unparseable leaf public keys.
 * - Enforces leaf `validityNotBefore..validityNotAfter` against `atTime`.
 * - Verifies self-signed leaf signatures (`subject == issuer`).
 * - Validates full chain signatures and validity windows when multiple certificates are present
 *   (and verifies the top certificate's self-signature when it is self-signed).
 *
 * Note that a single non-self-signed leaf certificate has no parent certificate in `x5c` to verify
 * its issuer signature against; the enclosing JWT and PoP signatures are still cryptographically
 * verified by [OpenId4VciServer].
 */
class PermissiveWalletTrustVerifier : WalletTrustVerifier {

    override suspend fun verifyWalletAttestation(
        chain: X509CertChain,
        atTime: Instant,
    ): VerifiedWallet? {
        if (!validateSelfConsistency(chain, atTime)) {
            return null
        }
        val leaf = chain.certificates.first()
        val fp16 = Crypto.digest(Algorithm.SHA256, leaf.encoded).toHex().take(16)
        val cn = leaf.subject.commonName?.trim()?.takeIf { it.isNotEmpty() }?.take(64)
        val label = if (cn != null) "Untrusted Wallet ($cn)" else "Untrusted Wallet ($fp16)"
        return VerifiedWallet(
            id = "untrusted:$fp16",
            displayName = label,
        )
    }

    override suspend fun verifyKeyAttestation(
        chain: X509CertChain,
        walletId: String,
        atTime: Instant,
    ): Boolean = validateSelfConsistency(chain, atTime)

    override suspend fun isWalletActive(walletId: String): Boolean = true

    private suspend fun validateSelfConsistency(
        chain: X509CertChain,
        atTime: Instant,
    ): Boolean {
        if (chain.certificates.isEmpty()) return false
        return try {
            val leaf = chain.certificates.first()
            if (atTime < leaf.validityNotBefore || atTime > leaf.validityNotAfter) {
                return false
            }
            // Eagerly parse public key to reject malformed SPKI.
            leaf.publicKey
            chain.validate(validateAt = atTime)
            val top = chain.certificates.last()
            if (top.subject == top.issuer) {
                top.verify(top.publicKey)
            }
            true
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
    }
}
