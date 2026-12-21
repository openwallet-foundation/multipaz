@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Uint
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.Pkcs12
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.secureZero
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.jdbc.JdbcStorage
import org.multipaz.tools.server.TrustedIssuerEntryDto
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.security.Security
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

/**
 * Purpose tag embedded as authenticated associated data (AAD) in encrypted opaque tokens.
 */
enum class OpaqueCodeType(val tag: Byte) {
    PAR_CODE(1),
    AUTHORIZATION_CODE(2),
    PRE_AUTHORIZED_CODE(3),
    ACCESS_TOKEN(4),
    REFRESH_TOKEN(5),
    ADMIN_SESSION(6),
}

private val bcLock = Any()

/**
 * Registers `BouncyCastleProvider` at JCA position 1 idempotently so Brainpool curves and
 * post-quantum algorithms are available across the JVM issuer server and its unit tests.
 */
internal fun ensureBouncyCastleProviderRegistered() {
    synchronized(bcLock) {
        if (Security.getProviders().firstOrNull()?.name != BouncyCastleProvider.PROVIDER_NAME) {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.insertProviderAt(BouncyCastleProvider(), 1)
        }
    }
}

/**
 * Supported issuer IACA root CA profiles served by `/issuer`.
 */
enum class IacaRootProfile(
    val id: String,
    val displayName: String,
    val algorithm: Algorithm,
    val envPrefix: String,
    val storageKey: String,
    val defaultDsAlgorithm: Algorithm,
    val trustedIssuerDisplayName: String,
    val subjectCommonName: String,
) {
    P384(
        id = "p384",
        displayName = "Classical EC (P-384)",
        algorithm = Algorithm.ESP384,
        envPrefix = "ISSUER_IACA_P384",
        storageKey = "iaca_pkcs12",
        defaultDsAlgorithm = Algorithm.ESP256,
        trustedIssuerDisplayName = "Multipaz Tools Issuer",
        subjectCommonName = "Multipaz Tools Issuer IACA",
    ),
    ML_DSA_65(
        id = "mldsa65",
        displayName = "Post-Quantum (ML-DSA-65)",
        algorithm = Algorithm.ML_DSA_65,
        envPrefix = "ISSUER_IACA_MLDSA65",
        storageKey = "iaca_pkcs12_mldsa65",
        defaultDsAlgorithm = Algorithm.ML_DSA_65,
        trustedIssuerDisplayName = "Multipaz Tools Issuer (ML-DSA-65)",
        subjectCommonName = "Multipaz Tools Issuer IACA (ML-DSA-65)",
    ),
    PQT(
        id = "pqt",
        displayName = "Hybrid PQ/T (ML-DSA-65 + ES384)",
        algorithm = Algorithm.ML_DSA_65_ES384,
        envPrefix = "ISSUER_IACA_PQT",
        storageKey = "iaca_pkcs12_pqt",
        defaultDsAlgorithm = Algorithm.ML_DSA_65_ES384,
        trustedIssuerDisplayName = "Multipaz Tools Issuer (ML-DSA-65-ES384)",
        subjectCommonName = "Multipaz Tools Issuer IACA (ML-DSA-65-ES384)",
    );

    companion object {
        fun fromId(id: String): IacaRootProfile? = entries.find { it.id == id }
    }
}

/**
 * Public certificate summary metadata returned to web clients.
 */
@Serializable
data class IssuerCertSummaryDto(
    val subject: String,
    val issuer: String,
    val algorithm: String,
    @SerialName("not_before_epoch_seconds") val notBeforeEpochSeconds: Long,
    @SerialName("not_after_epoch_seconds") val notAfterEpochSeconds: Long,
    @SerialName("sha256_fingerprint") val sha256Fingerprint: String,
    @SerialName("cert_pem") val certPem: String,
)

/**
 * Public summary metadata describing one issuer IACA root CA profile.
 */
@Serializable
data class IacaRootSummaryDto(
    val id: String,
    @SerialName("display_name") val displayName: String,
    val algorithm: String,
    @SerialName("default_ds_algorithm") val defaultDsAlgorithm: String,
    val subject: String,
    val issuer: String,
    @SerialName("not_before_epoch_seconds") val notBeforeEpochSeconds: Long,
    @SerialName("not_after_epoch_seconds") val notAfterEpochSeconds: Long,
    @SerialName("sha256_fingerprint") val sha256Fingerprint: String,
    @SerialName("pem_url") val pemUrl: String,
    @SerialName("der_url") val derUrl: String,
    @SerialName("cert_pem") val certPem: String,
)

/**
 * Public catalog entry describing one supported issuer DS signing algorithm.
 */
@Serializable
data class SigningAlgorithmOptionDto(
    val id: String,
    val label: String,
    val group: String,
    @SerialName("allowed_for_mdoc") val allowedForMdoc: Boolean,
    @SerialName("allowed_for_sd_jwt") val allowedForSdJwt: Boolean,
    @SerialName("cose_alg_id") val coseAlgId: Int? = null,
    @SerialName("legacy_cose_alg_id") val legacyCoseAlgId: Int? = null,
    @SerialName("legacy_cose_alg_name") val legacyCoseAlgName: String? = null,
    @SerialName("jose_alg") val joseAlg: String,
)

/**
 * Public catalog entry describing one supported credential digest algorithm.
 */
@Serializable
data class DigestAlgorithmOptionDto(
    val id: String,
    val label: String,
)

/**
 * Runtime catalog of issuer signing and digest algorithms supported by this JVM server.
 *
 * RSA algorithms are explicitly restricted to SD-JWT VC only (`allowedForMdoc = false`) per
 * ISO/IEC 18013-5 Clause 9.1.2.4 / Table 22.
 */
internal object IssuerCryptoCatalog {
    private data class SigningSpec(
        val algorithm: Algorithm,
        val label: String,
        val group: String,
        val allowedForMdoc: Boolean,
        val allowedForSdJwt: Boolean,
    )

    private const val GROUP_ECDSA_NIST = "ECDSA (NIST)"
    private const val GROUP_ECDSA_BRAINPOOL = "ECDSA (Brainpool)"
    private const val GROUP_EDDSA = "EdDSA"
    private const val GROUP_RSA = "RSA (SD-JWT VC only)"
    private const val GROUP_ML_DSA = "Post-Quantum (ML-DSA)"
    private const val GROUP_HYBRID = "Hybrid PQ/Traditional"

    private val allSpecs: List<SigningSpec> = listOf(
        // ECDSA (NIST)
        SigningSpec(Algorithm.ESP256, "ESP256 (P-256)", GROUP_ECDSA_NIST, true, true),
        SigningSpec(Algorithm.ESP384, "ESP384 (P-384)", GROUP_ECDSA_NIST, true, true),
        SigningSpec(Algorithm.ESP512, "ESP512 (P-521)", GROUP_ECDSA_NIST, true, true),
        // ECDSA (Brainpool)
        SigningSpec(Algorithm.ESB256, "ESB256 (BrainpoolP256r1)", GROUP_ECDSA_BRAINPOOL, true, true),
        SigningSpec(Algorithm.ESB320, "ESB320 (BrainpoolP320r1)", GROUP_ECDSA_BRAINPOOL, true, true),
        SigningSpec(Algorithm.ESB384, "ESB384 (BrainpoolP384r1)", GROUP_ECDSA_BRAINPOOL, true, true),
        SigningSpec(Algorithm.ESB512, "ESB512 (BrainpoolP512r1)", GROUP_ECDSA_BRAINPOOL, true, true),
        // EdDSA
        SigningSpec(Algorithm.ED25519, "Ed25519", GROUP_EDDSA, true, true),
        SigningSpec(Algorithm.ED448, "Ed448", GROUP_EDDSA, true, true),
        // RSA (SD-JWT VC only — disallowed for ISO mdoc)
        SigningSpec(Algorithm.RS256_2048, "RS256 (RSA-2048 PKCS#1)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.RS256_3072, "RS256 (RSA-3072 PKCS#1)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.RS256_4096, "RS256 (RSA-4096 PKCS#1)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.RS384_3072, "RS384 (RSA-3072 PKCS#1)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.RS384_4096, "RS384 (RSA-4096 PKCS#1)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.RS512_4096, "RS512 (RSA-4096 PKCS#1)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.PS256_2048, "PS256 (RSA-2048 PSS)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.PS256_3072, "PS256 (RSA-3072 PSS)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.PS256_4096, "PS256 (RSA-4096 PSS)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.PS384_3072, "PS384 (RSA-3072 PSS)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.PS384_4096, "PS384 (RSA-4096 PSS)", GROUP_RSA, false, true),
        SigningSpec(Algorithm.PS512_4096, "PS512 (RSA-4096 PSS)", GROUP_RSA, false, true),
        // Post-Quantum (ML-DSA)
        SigningSpec(Algorithm.ML_DSA_44, "ML-DSA-44", GROUP_ML_DSA, true, true),
        SigningSpec(Algorithm.ML_DSA_65, "ML-DSA-65", GROUP_ML_DSA, true, true),
        SigningSpec(Algorithm.ML_DSA_87, "ML-DSA-87", GROUP_ML_DSA, true, true),
        // Hybrid PQ/Traditional Composite
        SigningSpec(Algorithm.ML_DSA_44_ES256, "ML-DSA-44 + ES256", GROUP_HYBRID, true, true),
        SigningSpec(Algorithm.ML_DSA_65_ES256, "ML-DSA-65 + ES256", GROUP_HYBRID, true, true),
        SigningSpec(Algorithm.ML_DSA_65_ES384, "ML-DSA-65 + ES384", GROUP_HYBRID, true, true),
        SigningSpec(Algorithm.ML_DSA_87_ES384, "ML-DSA-87 + ES384", GROUP_HYBRID, true, true),
        SigningSpec(Algorithm.ML_DSA_44_ED25519, "ML-DSA-44 + Ed25519", GROUP_HYBRID, true, true),
    )

    private val digestSpecs: List<Pair<Algorithm, DigestAlgorithmOptionDto>> = listOf(
        Algorithm.SHA256 to DigestAlgorithmOptionDto(id = "SHA256", label = "SHA-256"),
        Algorithm.SHA384 to DigestAlgorithmOptionDto(id = "SHA384", label = "SHA-384"),
        Algorithm.SHA512 to DigestAlgorithmOptionDto(id = "SHA512", label = "SHA-512"),
    )

    private val specsByAlg: Map<Algorithm, SigningSpec> = allSpecs.associateBy { it.algorithm }

    private fun isAlgorithmSupportedAtRuntime(alg: Algorithm): Boolean {
        ensureBouncyCastleProviderRegistered()
        return when {
            alg.curve != null -> alg.curve in Crypto.supportedCurves
            alg.keySizeBits != null -> true
            alg.isMlDsa -> alg in Crypto.supportedMlDsaAlgorithms
            alg.isHybridSigning -> alg in Crypto.supportedHybridSigningAlgorithms
            else -> false
        }
    }

    private fun activeSpecs(): List<SigningSpec> =
        allSpecs.filter { isAlgorithmSupportedAtRuntime(it.algorithm) }

    fun supportedSigningAlgorithms(): List<SigningAlgorithmOptionDto> =
        activeSpecs().map { spec ->
            val alg = spec.algorithm
            val legacy = alg.curve?.defaultSigningAlgorithm?.takeIf { it != Algorithm.UNSET }
            SigningAlgorithmOptionDto(
                id = alg.name,
                label = spec.label,
                group = spec.group,
                allowedForMdoc = spec.allowedForMdoc,
                allowedForSdJwt = spec.allowedForSdJwt,
                coseAlgId = if (spec.allowedForMdoc) alg.coseAlgorithmIdentifier else null,
                legacyCoseAlgId = if (spec.allowedForMdoc) legacy?.coseAlgorithmIdentifier else null,
                legacyCoseAlgName = if (spec.allowedForMdoc) {
                    legacy?.joseAlgorithmIdentifier ?: legacy?.name
                } else null,
                joseAlg = alg.joseAlgorithmIdentifier
                    ?: error("Signing algorithm ${alg.name} missing JOSE algorithm identifier"),
            )
        }

    fun supportedDigestAlgorithms(): List<DigestAlgorithmOptionDto> =
        digestSpecs.map { it.second }

    fun findDigestAlgorithm(name: String): Algorithm? =
        digestSpecs.firstOrNull { it.second.id == name }?.first

    fun findSupportedSigningAlgorithm(name: String): Algorithm? {
        val spec = allSpecs.firstOrNull { it.algorithm.name == name } ?: return null
        return spec.algorithm.takeIf { isAlgorithmSupportedAtRuntime(it) }
    }

    fun isAllowedForMdoc(algorithm: Algorithm): Boolean =
        specsByAlg[algorithm]?.allowedForMdoc == true && isAlgorithmSupportedAtRuntime(algorithm)

    fun isAllowedForSdJwt(algorithm: Algorithm): Boolean =
        specsByAlg[algorithm]?.allowedForSdJwt == true && isAlgorithmSupportedAtRuntime(algorithm)

    fun supportedMdocCoseAlgIds(): List<Int> {
        val ids = linkedSetOf<Int>()
        for (spec in activeSpecs()) {
            if (!spec.allowedForMdoc) continue
            spec.algorithm.curve?.defaultSigningAlgorithm?.coseAlgorithmIdentifier?.let { ids.add(it) }
            spec.algorithm.coseAlgorithmIdentifier?.let { ids.add(it) }
        }
        return ids.toList()
    }

    fun supportedSdJwtJoseAlgs(): List<String> {
        val algs = linkedSetOf<String>()
        for (spec in activeSpecs()) {
            if (!spec.allowedForSdJwt) continue
            spec.algorithm.joseAlgorithmIdentifier?.let { algs.add(it) }
        }
        return algs.toList()
    }
}

/**
 * Opens or creates the SQLite database used by the issuer and server admin services,
 * applying owner-only POSIX permissions (`0700` on a newly created parent directory,
 * `0600` on a newly created database file).
 */
fun openIssuerDatabase(
    dbPath: String = System.getenv("ISSUER_DB_PATH")?.trim()?.takeIf { it.isNotEmpty() } ?: "data/issuer.db",
): JdbcStorage {
    val path = Path(dbPath)
    val parent = path.parent
    val parentExisted = parent != null && SystemFileSystem.exists(parent)
    if (parent != null) {
        SystemFileSystem.createDirectories(parent)
        if (!parentExisted) {
            setPosixPermissionsQuietly(parent.toString(), "rwx------")
        }
    }
    val nioDbPath = Paths.get(dbPath)
    val dbExisted = Files.exists(nioDbPath)
    if (!dbExisted) {
        try {
            Files.createFile(
                nioDbPath,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
            )
        } catch (_: UnsupportedOperationException) {
            // SQLite creates the file lazily on non-POSIX filesystems.
        }
    }
    val storage = JdbcStorage("jdbc:sqlite:$dbPath")
    if (!dbExisted) {
        setPosixPermissionsQuietly(dbPath, "rw-------")
    }
    return storage
}

private fun setPosixPermissionsQuietly(path: String, perms: String) {
    try {
        Files.setPosixFilePermissions(Paths.get(path), PosixFilePermissions.fromString(perms))
    } catch (_: UnsupportedOperationException) {
        // Non-POSIX filesystems do not support POSIX permission bits.
    }
}

internal fun computeCertSha256Fingerprint(cert: X509Cert): String =
    ByteString(MessageDigest.getInstance("SHA-256").digest(cert.encoded.toByteArray()))
        .toHex()
        .uppercase()
        .chunked(2)
        .joinToString(":")

/**
 * Manages the OpenID4VCI issuer's persistent IACA root certificates (`p384`, `mldsa65`, `pqt`),
 * lazily cached Document Signer (DS) key pairs per `(IacaRootProfile, Algorithm)`, and
 * AES-256-GCM symmetric secret used to protect opaque protocol tokens and admin session cookies.
 *
 * Implements [AutoCloseable] to wipe secret and private key material on shutdown.
 */
class IssuerKeyService private constructor(
    private val keysTable: StorageTable,
    private val normalizedBaseUrl: String,
    private val iacaKeys: Map<IacaRootProfile, AsymmetricKey.X509CertifiedExplicit>,
    initialDsSigningKey: AsymmetricKey.X509CertifiedExplicit,
    private val secretKey: SecretKey,
    private val clock: Clock,
    private val random: Random,
) : AutoCloseable {
    private val dsMutex = Mutex()
    private val dsKeys = mutableMapOf<Pair<IacaRootProfile, Algorithm>, AsymmetricKey.X509CertifiedExplicit>(
        (IacaRootProfile.P384 to Algorithm.ESP256) to initialDsSigningKey,
    )

    /** The default (P-384) self-signed IACA root certificate. */
    val iacaCert: X509Cert = iacaKeys.getValue(IacaRootProfile.P384).certChain.certificates.first()

    /** Public summary metadata describing the default (P-384) [iacaCert]. */
    val iacaSummary: IssuerCertSummaryDto = buildCertSummary(
        iacaCert,
        iacaKeys.getValue(IacaRootProfile.P384).algorithm.name,
    )

    /** Returns the IACA root certificate for [profile]. */
    fun getIacaCert(profile: IacaRootProfile = IacaRootProfile.P384): X509Cert =
        iacaKeys.getValue(profile).certChain.certificates.first()

    /** Returns summary metadata for all configured IACA root CA profiles in enum order. */
    fun getIacaSummaries(): List<IacaRootSummaryDto> =
        IacaRootProfile.entries.map { profile ->
            val key = iacaKeys.getValue(profile)
            val cert = key.certChain.certificates.first()
            IacaRootSummaryDto(
                id = profile.id,
                displayName = profile.displayName,
                algorithm = key.algorithm.name,
                defaultDsAlgorithm = profile.defaultDsAlgorithm.name,
                subject = cert.subject.name,
                issuer = cert.issuer.name,
                notBeforeEpochSeconds = cert.validityNotBefore.epochSeconds,
                notAfterEpochSeconds = cert.validityNotAfter.epochSeconds,
                sha256Fingerprint = computeCertSha256Fingerprint(cert),
                pemUrl = "$normalizedBaseUrl/iaca/${profile.id}.pem",
                derUrl = "$normalizedBaseUrl/iaca/${profile.id}.der",
                certPem = cert.toPem(),
            )
        }

    /**
     * Returns the Document Signer key pair for [iacaProfile] and [dsAlgorithm], creating and
     * persisting it lazily if absent, or rotating it if within [DS_ROTATION_THRESHOLD] of expiry.
     */
    suspend fun getDsSigningKey(
        iacaProfile: IacaRootProfile = IacaRootProfile.P384,
        dsAlgorithm: Algorithm = Algorithm.ESP256,
    ): AsymmetricKey.X509CertifiedExplicit {
        require(IssuerCryptoCatalog.findSupportedSigningAlgorithm(dsAlgorithm.name) != null) {
            "Unsupported DS signing algorithm '${dsAlgorithm.name}'"
        }
        val cacheKey = iacaProfile to dsAlgorithm
        val storageKey = dsStorageKey(iacaProfile, dsAlgorithm)
        val iacaKey = iacaKeys.getValue(iacaProfile)
        return dsMutex.withLock {
            val now = clock.now()
            val cached = dsKeys[cacheKey]
            if (cached != null) {
                val dsCert = cached.certChain.certificates.first()
                if (dsCert.validityNotAfter - now > DS_ROTATION_THRESHOLD &&
                    matchesDsAlgorithm(dsAlgorithm, cached.privateKey.publicKey)
                ) {
                    return@withLock cached
                }
                val rotated = withContext(Dispatchers.Default) {
                    generateAndPersistDsKey(
                        keysTable = keysTable,
                        storageKey = storageKey,
                        iacaKey = iacaKey,
                        iacaProfile = iacaProfile,
                        dsAlgorithm = dsAlgorithm,
                        now = now,
                        replaceExisting = true,
                    )
                }
                cached.privateKey.close()
                dsKeys[cacheKey] = rotated
                return@withLock rotated
            }
            val loaded = loadOrCreateDsKey(
                keysTable = keysTable,
                storageKey = storageKey,
                iacaKey = iacaKey,
                iacaProfile = iacaProfile,
                dsAlgorithm = dsAlgorithm,
                clock = clock,
            )
            dsKeys[cacheKey] = loaded
            loaded
        }
    }

    /**
     * Returns the Document Signer certificate summary for [iacaProfile] and [dsAlgorithm].
     */
    suspend fun getDsCertSummary(
        iacaProfile: IacaRootProfile = IacaRootProfile.P384,
        dsAlgorithm: Algorithm = Algorithm.ESP256,
    ): IssuerCertSummaryDto {
        val dsKey = getDsSigningKey(iacaProfile, dsAlgorithm)
        return buildCertSummary(dsKey.certChain.certificates.first(), dsKey.algorithm.name)
    }

    /**
     * Returns a [TrustedIssuerEntryDto] for the default (P-384) IACA root.
     */
    fun toTrustedIssuerEntryDto(): TrustedIssuerEntryDto =
        toTrustedIssuerEntryDto(IacaRootProfile.P384)

    /**
     * Returns [TrustedIssuerEntryDto] entries for all three IACA roots so `/verifier` and
     * `/verifier-openid4vp` trust credentials signed under any configured root automatically.
     */
    fun toTrustedIssuerEntryDtos(): List<TrustedIssuerEntryDto> =
        IacaRootProfile.entries.map { toTrustedIssuerEntryDto(it) }

    private fun toTrustedIssuerEntryDto(profile: IacaRootProfile): TrustedIssuerEntryDto =
        TrustedIssuerEntryDto(
            displayName = profile.trustedIssuerDisplayName,
            displayIconUrl = if (normalizedBaseUrl.startsWith("https://")) {
                "$normalizedBaseUrl/assets/logo.png"
            } else {
                null
            },
            privacyPolicyUrl = null,
            testOnly = false,
            certificate = getIacaCert(profile).toPem(),
        )

    /**
     * Encrypts [id] with AES-256-GCM bound to [type] and an expiration timestamp.
     *
     * @throws IllegalArgumentException if [id] UTF-8 encoding exceeds 255 bytes or [expiresIn] is non-positive.
     */
    suspend fun encryptOpaque(
        type: OpaqueCodeType,
        id: String,
        expiresIn: Duration,
    ): String {
        val idBytes = id.encodeToByteArray()
        require(idBytes.size <= 255) { "Opaque token id exceeds 255 bytes" }
        require(expiresIn > Duration.ZERO) { "Opaque token expiresIn must be positive" }
        val expiration = clock.now() + expiresIn
        val payload = ByteStringBuilder().apply {
            append(type.tag)
            append(idBytes.size.toByte())
            append(idBytes)
            append(Cbor.encode(Uint(expiration.epochSeconds.toULong())).toByteArray())
        }.toByteString()
        val iv = ByteString(random.nextBytes(GCM_IV_BYTES))
        val aad = ByteString(byteArrayOf(type.tag))
        val ciphertext = Crypto.encrypt(
            algorithm = Algorithm.A256GCM,
            key = secretKey,
            nonce = iv,
            messagePlaintext = payload,
            aad = aad,
        )
        return ByteStringBuilder(GCM_IV_BYTES + ciphertext.size).apply {
            append(iv.toByteArray())
            append(ciphertext.toByteArray())
        }.toByteString().toBase64Url()
    }

    /**
     * Decrypts and validates an opaque token produced by [encryptOpaque].
     *
     * @throws IllegalArgumentException if [code] is malformed, fails authentication, has the wrong
     *   [OpaqueCodeType], or is expired.
     */
    suspend fun decryptOpaque(
        expectedType: OpaqueCodeType,
        code: String,
    ): String {
        require(code.isNotBlank() && code.length <= MAX_OPAQUE_CODE_LENGTH) {
            "Malformed opaque token"
        }
        val combined = try {
            code.fromBase64Url()
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Malformed opaque token encoding", e)
        }
        if (combined.size <= GCM_IV_BYTES + 16) {
            throw IllegalArgumentException("Opaque token too short")
        }
        val iv = combined.substring(0, GCM_IV_BYTES)
        val ciphertext = combined.substring(GCM_IV_BYTES, combined.size)
        val aad = ByteString(byteArrayOf(expectedType.tag))
        val plaintext = try {
            Crypto.decrypt(
                algorithm = Algorithm.A256GCM,
                key = secretKey,
                nonce = iv,
                messageCiphertext = ciphertext,
                aad = aad,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw IllegalArgumentException("Invalid opaque token", e)
        }
        val buf = plaintext.toByteArray()
        if (buf.size < 3) {
            throw IllegalArgumentException("Truncated opaque token payload")
        }
        if (buf[0] != expectedType.tag) {
            throw IllegalArgumentException("Unexpected opaque token type")
        }
        val idLen = buf[1].toInt() and 0xFF
        if (2 + idLen >= buf.size) {
            throw IllegalArgumentException("Corrupt opaque token length")
        }
        val (endOffset, expItem) = try {
            Cbor.decode(plaintext, 2 + idLen)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Corrupt opaque token expiration", e)
        }
        if (endOffset != buf.size || expItem !is Uint) {
            throw IllegalArgumentException("Corrupt opaque token trailer")
        }
        val nowEpoch = clock.now().epochSeconds
        if (expItem.value.toLong() < nowEpoch || expItem.value < 0UL) {
            throw IllegalArgumentException("Opaque token expired")
        }
        return buf.copyOfRange(2, 2 + idLen).decodeToString()
    }

    override fun close() {
        for (dsKey in dsKeys.values) {
            try {
                dsKey.privateKey.close()
            } catch (_: Exception) {
            }
        }
        dsKeys.clear()
        for (iacaKey in iacaKeys.values) {
            try {
                iacaKey.privateKey.close()
            } catch (_: Exception) {
            }
        }
        try {
            secretKey.close()
        } catch (_: Exception) {
        }
    }

    companion object {
        private const val KEY_DS_DEFAULT = "ds_pkcs12"
        private const val KEY_SECRET = "opaque_secret_v1"
        private const val GCM_IV_BYTES = 12
        private const val SECRET_KEY_BYTES = 32
        private const val MAX_OPAQUE_CODE_LENGTH = 1024

        private val IACA_BACKDATE = 1.days
        private val IACA_TTL = 3650.days
        private val DS_BACKDATE = 1.days
        private val DS_TTL = 365.days
        private val DS_ROTATION_THRESHOLD = 30.days

        private val keysTableSpec = StorageTableSpec(
            name = "issuer_keys",
            supportPartitions = false,
            supportExpiration = false,
        )

        private fun buildCertSummary(cert: X509Cert, algorithm: String): IssuerCertSummaryDto =
            IssuerCertSummaryDto(
                subject = cert.subject.name,
                issuer = cert.issuer.name,
                algorithm = algorithm,
                notBeforeEpochSeconds = cert.validityNotBefore.epochSeconds,
                notAfterEpochSeconds = cert.validityNotAfter.epochSeconds,
                sha256Fingerprint = computeCertSha256Fingerprint(cert),
                certPem = cert.toPem(),
            )

        private fun resolveIssuerBaseUrl(envProvider: (String) -> String?): String {
            val raw = envProvider("ISSUER_BASE_URL")?.trim()?.takeIf { it.isNotEmpty() }
                ?: "https://tools.multipaz.org/issuer"
            return raw.trimEnd('/')
        }

        private fun dsStorageKey(iacaProfile: IacaRootProfile, dsAlgorithm: Algorithm): String =
            if (iacaProfile == IacaRootProfile.P384 && dsAlgorithm == Algorithm.ESP256) {
                KEY_DS_DEFAULT
            } else {
                "$KEY_DS_DEFAULT:${iacaProfile.id}:${dsAlgorithm.name}"
            }

        private fun matchesIacaProfile(profile: IacaRootProfile, publicKey: PublicKey): Boolean = when (profile) {
            IacaRootProfile.P384 -> publicKey is EcPublicKey && publicKey.curve == EcCurve.P384
            IacaRootProfile.ML_DSA_65 -> publicKey is MlDsaPublicKey && publicKey.algorithm == Algorithm.ML_DSA_65
            IacaRootProfile.PQT -> publicKey is HybridPublicKey && publicKey.algorithm == Algorithm.ML_DSA_65_ES384
        }

        private fun matchesDsAlgorithm(algorithm: Algorithm, publicKey: PublicKey): Boolean = when {
            algorithm.curve != null -> publicKey is EcPublicKey && publicKey.curve == algorithm.curve
            algorithm.keySizeBits != null -> {
                publicKey is RsaPublicKey &&
                    BigInteger(1, publicKey.modulus.toByteArray()).bitLength() == algorithm.keySizeBits
            }
            algorithm.isMlDsa -> publicKey is MlDsaPublicKey && publicKey.algorithm == algorithm
            algorithm.isHybridSigning -> publicKey is HybridPublicKey && publicKey.algorithm == algorithm
            else -> false
        }

        private suspend fun generateIacaPrivateKey(profile: IacaRootProfile): PrivateKey = when (profile) {
            IacaRootProfile.P384 -> Crypto.createEcPrivateKey(EcCurve.P384)
            IacaRootProfile.ML_DSA_65 -> Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
            IacaRootProfile.PQT -> Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        }

        private suspend fun generateDsPrivateKey(dsAlgorithm: Algorithm): PrivateKey = when {
            dsAlgorithm.curve != null -> Crypto.createEcPrivateKey(dsAlgorithm.curve!!)
            dsAlgorithm.keySizeBits != null -> Crypto.createRsaPrivateKey(dsAlgorithm.keySizeBits!!)
            dsAlgorithm.isMlDsa -> Crypto.createMlDsaPrivateKey(dsAlgorithm)
            dsAlgorithm.isHybridSigning -> Crypto.createHybridPrivateKey(dsAlgorithm)
            else -> throw IllegalArgumentException("Unsupported DS algorithm '${dsAlgorithm.name}'")
        }

        private suspend fun loadOrCreateIacaKey(
            keysTable: StorageTable,
            profile: IacaRootProfile,
            issuerBaseUrl: String,
            clock: Clock,
            envProvider: (String) -> String?,
        ): AsymmetricKey.X509CertifiedExplicit {
            val envPkcs12 = envProvider("${profile.envPrefix}_PKCS12")?.trim()?.takeIf { it.isNotEmpty() }
                ?: if (profile == IacaRootProfile.P384) {
                    envProvider("ISSUER_IACA_PKCS12")?.trim()?.takeIf { it.isNotEmpty() }
                } else null
            val envPassphrase = envProvider("${profile.envPrefix}_PASSPHRASE")
                ?: if (profile == IacaRootProfile.P384) envProvider("ISSUER_IACA_PASSPHRASE") else null
            val pkcs12 = if (envPkcs12 != null) {
                val der = envPkcs12.fromBase64()
                Pkcs12.fromDer(der, passphrase = envPassphrase)
            } else {
                val existing = keysTable.get(profile.storageKey)
                if (existing != null) {
                    Pkcs12.fromDer(existing, passphrase = null)
                } else {
                    withContext(Dispatchers.Default) {
                        val now = clock.now()
                        val privKey = generateIacaPrivateKey(profile)
                        val cert = MdocUtil.generateIacaCertificate(
                            iacaKey = AsymmetricKey.anonymous(privKey, profile.algorithm),
                            subject = X500Name.fromName("CN=${profile.subjectCommonName},O=Multipaz,C=US"),
                            serial = ASN1Integer.fromRandom(128),
                            validFrom = now - IACA_BACKDATE,
                            validUntil = now + IACA_TTL,
                            issuerAltNameUrl = issuerBaseUrl,
                        )
                        val created = Pkcs12(privKey, X509CertChain(listOf(cert)))
                        keysTable.insert(key = profile.storageKey, data = created.toDer(passphrase = null))
                        created
                    }
                }
            }
            val iacaCert = pkcs12.certChain.certificates.first()
            try {
                require(matchesIacaProfile(profile, pkcs12.privateKey.publicKey)) {
                    "Issuer IACA private key does not match profile '${profile.id}' (${profile.displayName})"
                }
                require(iacaCert.basicConstraints?.first == true) {
                    "Issuer IACA certificate (${profile.id}) must have BasicConstraints cA=true"
                }
                require(X509KeyUsage.KEY_CERT_SIGN in iacaCert.keyUsage) {
                    "Issuer IACA certificate (${profile.id}) must include KEY_CERT_SIGN key usage"
                }
                pkcs12.certChain.validate(validateAt = clock.now())
                if (iacaCert.subject == iacaCert.issuer) {
                    iacaCert.verify(iacaCert.publicKey)
                }
            } catch (e: CancellationException) {
                pkcs12.privateKey.close()
                throw e
            } catch (e: Exception) {
                pkcs12.privateKey.close()
                throw IllegalArgumentException("Invalid issuer IACA certificate (${profile.id}): ${e.message}", e)
            }
            return AsymmetricKey.X509CertifiedExplicit(
                certChain = pkcs12.certChain,
                privateKey = pkcs12.privateKey,
                algorithm = profile.algorithm,
            )
        }

        private suspend fun generateAndPersistDsKey(
            keysTable: StorageTable,
            storageKey: String,
            iacaKey: AsymmetricKey.X509CertifiedExplicit,
            iacaProfile: IacaRootProfile,
            dsAlgorithm: Algorithm,
            now: Instant,
            replaceExisting: Boolean,
        ): AsymmetricKey.X509CertifiedExplicit {
            val privKey = generateDsPrivateKey(dsAlgorithm)
            val dsCert = try {
                MdocUtil.generateDsCertificate(
                    iacaKey = iacaKey,
                    dsKey = privKey.publicKey,
                    subject = X500Name.fromName(
                        "CN=Multipaz Tools Issuer DS (${iacaProfile.id}/${dsAlgorithm.name}),O=Multipaz,C=US"
                    ),
                    serial = ASN1Integer.fromRandom(128),
                    validFrom = now - DS_BACKDATE,
                    validUntil = now + DS_TTL,
                )
            } catch (e: CancellationException) {
                privKey.close()
                throw e
            } catch (e: Exception) {
                privKey.close()
                throw e
            }
            val chain = X509CertChain(listOf(dsCert, iacaKey.certChain.certificates.first()))
            val encoded = Pkcs12(privKey, chain).toDer(passphrase = null)
            if (replaceExisting) {
                keysTable.update(key = storageKey, data = encoded)
            } else {
                keysTable.insert(key = storageKey, data = encoded)
            }
            return AsymmetricKey.X509CertifiedExplicit(
                certChain = chain,
                privateKey = privKey,
                algorithm = dsAlgorithm,
            )
        }

        private suspend fun loadOrCreateDsKey(
            keysTable: StorageTable,
            storageKey: String,
            iacaKey: AsymmetricKey.X509CertifiedExplicit,
            iacaProfile: IacaRootProfile,
            dsAlgorithm: Algorithm,
            clock: Clock,
        ): AsymmetricKey.X509CertifiedExplicit {
            val now = clock.now()
            val existing = keysTable.get(storageKey)
            if (existing != null) {
                val decoded = Pkcs12.fromDer(existing, passphrase = null)
                val dsCert = decoded.certChain.certificates.first()
                val matchesIaca = decoded.certChain.certificates.size >= 2 &&
                    decoded.certChain.certificates.last() == iacaKey.certChain.certificates.first()
                val matchesAlg = matchesDsAlgorithm(dsAlgorithm, decoded.privateKey.publicKey)
                val stillFresh = matchesIaca &&
                    matchesAlg &&
                    now >= dsCert.validityNotBefore &&
                    (dsCert.validityNotAfter - now) > DS_ROTATION_THRESHOLD
                if (stillFresh) {
                    return AsymmetricKey.X509CertifiedExplicit(
                        certChain = decoded.certChain,
                        privateKey = decoded.privateKey,
                        algorithm = dsAlgorithm,
                    )
                }
                decoded.privateKey.close()
                return withContext(Dispatchers.Default) {
                    generateAndPersistDsKey(
                        keysTable = keysTable,
                        storageKey = storageKey,
                        iacaKey = iacaKey,
                        iacaProfile = iacaProfile,
                        dsAlgorithm = dsAlgorithm,
                        now = now,
                        replaceExisting = true,
                    )
                }
            }
            return withContext(Dispatchers.Default) {
                generateAndPersistDsKey(
                    keysTable = keysTable,
                    storageKey = storageKey,
                    iacaKey = iacaKey,
                    iacaProfile = iacaProfile,
                    dsAlgorithm = dsAlgorithm,
                    now = now,
                    replaceExisting = false,
                )
            }
        }

        private suspend fun loadOrCreateSecretKey(
            keysTable: StorageTable,
            envProvider: (String) -> String?,
            random: Random,
        ): SecretKey {
            val envSecret = envProvider("ISSUER_SECRET_KEY")?.trim()?.takeIf { it.isNotEmpty() }
            if (envSecret != null) {
                val raw = envSecret.fromBase64Url().toByteArray()
                return try {
                    require(raw.size == SECRET_KEY_BYTES) {
                        "ISSUER_SECRET_KEY must decode to exactly $SECRET_KEY_BYTES bytes"
                    }
                    SecretKey(raw)
                } finally {
                    raw.secureZero()
                }
            }
            val existing = keysTable.get(KEY_SECRET)
            if (existing != null) {
                val raw = existing.toByteArray()
                return try {
                    require(raw.size == SECRET_KEY_BYTES) {
                        "Stored issuer secret key must be $SECRET_KEY_BYTES bytes"
                    }
                    SecretKey(raw)
                } finally {
                    raw.secureZero()
                }
            }
            val raw = random.nextBytes(SECRET_KEY_BYTES)
            return try {
                keysTable.insert(key = KEY_SECRET, data = ByteString(raw))
                SecretKey(raw)
            } finally {
                raw.secureZero()
            }
        }

        /**
         * Initializes an [IssuerKeyService] backed by [storage].
         */
        suspend fun create(
            storage: Storage,
            issuerBaseUrl: String = resolveIssuerBaseUrl(System::getenv),
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
            envProvider: (String) -> String? = System::getenv,
        ): IssuerKeyService {
            ensureBouncyCastleProviderRegistered()
            val normalizedUrl = issuerBaseUrl.trimEnd('/')
            val keysTable = storage.getTable(keysTableSpec)
            val iacaKeys = linkedMapOf<IacaRootProfile, AsymmetricKey.X509CertifiedExplicit>()
            try {
                for (profile in IacaRootProfile.entries) {
                    iacaKeys[profile] = loadOrCreateIacaKey(keysTable, profile, normalizedUrl, clock, envProvider)
                }
            } catch (e: CancellationException) {
                iacaKeys.values.forEach { runCatching { it.privateKey.close() } }
                throw e
            } catch (e: Exception) {
                iacaKeys.values.forEach { runCatching { it.privateKey.close() } }
                throw e
            }
            val defaultIacaKey = iacaKeys.getValue(IacaRootProfile.P384)
            val dsKey = try {
                loadOrCreateDsKey(
                    keysTable = keysTable,
                    storageKey = dsStorageKey(IacaRootProfile.P384, Algorithm.ESP256),
                    iacaKey = defaultIacaKey,
                    iacaProfile = IacaRootProfile.P384,
                    dsAlgorithm = Algorithm.ESP256,
                    clock = clock,
                )
            } catch (e: CancellationException) {
                iacaKeys.values.forEach { runCatching { it.privateKey.close() } }
                throw e
            } catch (e: Exception) {
                iacaKeys.values.forEach { runCatching { it.privateKey.close() } }
                throw e
            }
            val secretKey = try {
                loadOrCreateSecretKey(keysTable, envProvider, random)
            } catch (e: CancellationException) {
                runCatching { dsKey.privateKey.close() }
                iacaKeys.values.forEach { runCatching { it.privateKey.close() } }
                throw e
            } catch (e: Exception) {
                runCatching { dsKey.privateKey.close() }
                iacaKeys.values.forEach { runCatching { it.privateKey.close() } }
                throw e
            }
            return IssuerKeyService(
                keysTable = keysTable,
                normalizedBaseUrl = normalizedUrl,
                iacaKeys = iacaKeys,
                initialDsSigningKey = dsKey,
                secretKey = secretKey,
                clock = clock,
                random = random,
            )
        }
    }
}
