@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.serialization.Serializable
import org.multipaz.asn1.ASN1Integer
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
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.jdbc.JdbcStorage
import org.multipaz.util.fromBase64
import org.multipaz.util.toHex
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermissions
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Supported reader root CA profiles exposed by `multipaz-tools/server`.
 */
enum class ReaderRootProfile(
    val id: String,
    val displayName: String,
    val algorithm: Algorithm,
    val envPrefix: String,
) {
    P384(
        id = "p384",
        displayName = "Classical EC (P-384)",
        algorithm = Algorithm.ESP384,
        envPrefix = "READER_ROOT_P384",
    ),
    ML_DSA_65(
        id = "mldsa65",
        displayName = "Post-Quantum (ML-DSA-65)",
        algorithm = Algorithm.ML_DSA_65,
        envPrefix = "READER_ROOT_MLDSA65",
    ),
    PQT(
        id = "pqt",
        displayName = "Hybrid PQ/T (ML-DSA-65 + ES384)",
        algorithm = Algorithm.ML_DSA_65_ES384,
        envPrefix = "READER_ROOT_PQT",
    );

    companion object {
        fun fromId(id: String): ReaderRootProfile? = entries.find { it.id == id }
    }
}

/**
 * Public metadata describing one stable reader root CA profile.
 */
@Serializable
data class ReaderRootSummary(
    val id: String,
    val displayName: String,
    val algorithm: String,
    val subject: String,
    val notBeforeEpochSeconds: Long,
    val notAfterEpochSeconds: Long,
    val sha256Fingerprint: String,
    val pemUrl: String,
    val derUrl: String,
    val certPem: String,
)

/**
 * Request body for `POST /api/verifier/certify-keys`.
 */
@Serializable
data class CertifyKeysRequest(
    val profile: String,
    val publicKeys: List<String>,
)

/**
 * Response body for `POST /api/verifier/certify-keys`.
 */
@Serializable
data class CertifyKeysResponse(
    val profile: String,
    val certChains: List<List<String>>,
)

/**
 * Manages the three stable reader root CAs (`p384`, `mldsa65`, `pqt`) and certifies
 * ephemeral browser reader keys for ISO/IEC 18013-5 reader authentication testing.
 *
 * Each root CA accepts only reader keys matching its own algorithm profile;
 * cross-algorithm certification is intentionally rejected.
 */
class ReaderCaService private constructor(
    private val roots: Map<ReaderRootProfile, RootEntry>,
    private val dnsName: String,
    private val clock: Clock,
) {
    private data class RootEntry(
        val signingKey: AsymmetricKey.X509CertifiedExplicit,
        val rootCert: X509Cert,
        val summary: ReaderRootSummary,
    )

    private data class RateBucket(
        val windowStart: Instant,
        var count: Int,
    )

    private val rateMutex = Mutex()
    private val rateBuckets = mutableMapOf<String, RateBucket>()

    /**
     * Returns the public reader root CA certificate for [profile].
     */
    fun getRootCert(profile: ReaderRootProfile): X509Cert =
        roots.getValue(profile).rootCert

    /**
     * Returns summary metadata for all configured reader root CA profiles in enum order.
     */
    fun getRootsSummary(): List<ReaderRootSummary> =
        ReaderRootProfile.entries.map { roots.getValue(it).summary }

    /**
     * Certifies a batch of reader public keys under [profile]'s reader root CA.
     *
     * Validation of batch size and strict profile matching occurs before rate-limit
     * quota is consumed so malformed requests do not exhaust caller quota.
     *
     * @throws IllegalArgumentException if [publicKeys] is empty, exceeds [MAX_BATCH_SIZE],
     *   or any key does not match [profile].
     * @throws RateLimitExceededException if [clientIp] exceeds [MAX_CERTIFIES_PER_WINDOW]
     *   within [RATE_LIMIT_WINDOW].
     */
    suspend fun certifyKeys(
        profile: ReaderRootProfile,
        publicKeys: List<PublicKey>,
        clientIp: String,
    ): List<X509CertChain> {
        require(publicKeys.isNotEmpty()) { "publicKeys must not be empty" }
        require(publicKeys.size <= MAX_BATCH_SIZE) {
            "At most $MAX_BATCH_SIZE publicKeys may be certified per request"
        }
        publicKeys.forEachIndexed { idx, pubKey ->
            require(matchesProfile(profile, pubKey)) {
                "Public key at index $idx does not match profile '${profile.id}' (${profile.displayName})"
            }
        }

        val now = clock.now()
        consumeQuota(clientIp, publicKeys.size, now)

        val rootEntry = roots.getValue(profile)
        return publicKeys.map { pubKey ->
            val readerCert = MdocUtil.generateReaderCertificate(
                readerRootKey = rootEntry.signingKey,
                readerKey = pubKey,
                subject = X500Name.fromName("CN=Multipaz Tools TEST Reader (${profile.id}),O=Multipaz,C=US"),
                dnsName = dnsName,
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - READER_CERT_BACKDATE,
                validUntil = now + READER_CERT_TTL,
            )
            X509CertChain(listOf(readerCert, rootEntry.rootCert))
        }
    }

    private suspend fun consumeQuota(clientIp: String, requestedCount: Int, now: Instant) {
        rateMutex.withLock {
            val expiredIps = rateBuckets.entries
                .filter { (_, bucket) -> (now - bucket.windowStart) >= RATE_LIMIT_WINDOW }
                .map { it.key }
            for (ip in expiredIps) {
                rateBuckets.remove(ip)
            }
            while (rateBuckets.size >= MAX_TRACKED_IPS && clientIp !in rateBuckets) {
                val oldestIp = rateBuckets.minByOrNull { it.value.windowStart }?.key ?: break
                rateBuckets.remove(oldestIp)
            }

            val existing = rateBuckets[clientIp]
            if (existing == null || (now - existing.windowStart) >= RATE_LIMIT_WINDOW) {
                if (requestedCount > MAX_CERTIFIES_PER_WINDOW) {
                    throw RateLimitExceededException("Certification rate limit exceeded")
                }
                rateBuckets[clientIp] = RateBucket(windowStart = now, count = requestedCount)
            } else {
                if (existing.count + requestedCount > MAX_CERTIFIES_PER_WINDOW) {
                    val remainingSec = (RATE_LIMIT_WINDOW - (now - existing.windowStart)).inWholeSeconds + 1
                    throw RateLimitExceededException(
                        "Certification rate limit exceeded. Try again in $remainingSec seconds."
                    )
                }
                existing.count += requestedCount
            }
        }
    }

    companion object {
        internal const val MAX_BATCH_SIZE = 10
        internal const val MAX_CERTIFY_BODY_BYTES = 256 * 1024
        internal const val MAX_CERTIFIES_PER_WINDOW = 60
        private const val MAX_TRACKED_IPS = 10_000
        internal val RATE_LIMIT_WINDOW = 10.minutes
        private val ROOT_CERT_BACKDATE = 1.days
        private val ROOT_CERT_TTL = 3650.days
        private val READER_CERT_BACKDATE = 5.minutes
        internal val READER_CERT_TTL = 7.days

        internal val tableSpec = StorageTableSpec(
            name = "ReaderRootCas",
            supportPartitions = false,
            supportExpiration = false,
        )

        /**
         * Returns `true` iff [publicKey] matches [profile] with no cross-algorithm allowance.
         */
        fun matchesProfile(profile: ReaderRootProfile, publicKey: PublicKey): Boolean = when (profile) {
            ReaderRootProfile.P384 -> publicKey is EcPublicKey && publicKey.curve == EcCurve.P384
            ReaderRootProfile.ML_DSA_65 -> publicKey is MlDsaPublicKey && publicKey.algorithm == Algorithm.ML_DSA_65
            ReaderRootProfile.PQT -> publicKey is HybridPublicKey && publicKey.algorithm == Algorithm.ML_DSA_65_ES384
        }

        private suspend fun generateRootPrivateKey(profile: ReaderRootProfile): PrivateKey = when (profile) {
            ReaderRootProfile.P384 -> Crypto.createEcPrivateKey(EcCurve.P384)
            ReaderRootProfile.ML_DSA_65 -> Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
            ReaderRootProfile.PQT -> Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        }

        private suspend fun loadOrCreateProfileRoot(
            profile: ReaderRootProfile,
            table: org.multipaz.storage.StorageTable,
            clock: Clock,
            envProvider: (String) -> String?,
        ): RootEntry {
            val envB64 = envProvider("${profile.envPrefix}_PKCS12_B64")?.trim()?.takeIf { it.isNotEmpty() }
            val pkcs12: Pkcs12 = if (envB64 != null) {
                val derBytes = ByteString(envB64.replace(Regex("[\\s\\r\\n\\t]"), "").fromBase64())
                val passphrase = envProvider("${profile.envPrefix}_PKCS12_PASSPHRASE")?.ifEmpty { null }
                val decoded = Pkcs12.fromDer(derBytes, passphrase)
                try {
                    require(matchesProfile(profile, decoded.privateKey.publicKey)) {
                        "Configured ${profile.envPrefix}_PKCS12_B64 key does not match profile ${profile.id}"
                    }
                    validateRootCertificate(decoded.certChain, profile, clock.now())
                } catch (e: CancellationException) {
                    decoded.privateKey.close()
                    throw e
                } catch (e: Throwable) {
                    decoded.privateKey.close()
                    throw e
                }
                decoded
            } else {
                val persisted = table.get(key = profile.id)
                if (persisted != null) {
                    val decoded = Pkcs12.fromDer(persisted, passphrase = null)
                    try {
                        require(matchesProfile(profile, decoded.privateKey.publicKey)) {
                            "Persisted reader root key for profile '${profile.id}' does not match expected algorithm"
                        }
                        validateRootCertificate(decoded.certChain, profile, clock.now())
                    } catch (e: CancellationException) {
                        decoded.privateKey.close()
                        throw e
                    } catch (e: Throwable) {
                        decoded.privateKey.close()
                        throw e
                    }
                    decoded
                } else {
                    val now = clock.now()
                    val privKey = generateRootPrivateKey(profile)
                    val rootCert = MdocUtil.generateReaderRootCertificate(
                        readerRootKey = AsymmetricKey.anonymous(privKey, profile.algorithm),
                        subject = X500Name.fromName("CN=Multipaz Tools TEST Reader Root (${profile.displayName}),O=Multipaz,C=US"),
                        serial = ASN1Integer.fromRandom(128),
                        validFrom = now - ROOT_CERT_BACKDATE,
                        validUntil = now + ROOT_CERT_TTL,
                    )
                    val created = Pkcs12(privKey, X509CertChain(listOf(rootCert)))
                    val encoded = created.toDer(passphrase = null)
                    table.insert(key = profile.id, data = encoded)
                    created
                }
            }

            val rootCert = pkcs12.certChain.certificates.first()
            val signingKey = AsymmetricKey.X509CertifiedExplicit(
                certChain = pkcs12.certChain,
                privateKey = pkcs12.privateKey,
                algorithm = profile.algorithm,
            )
            val digest = Crypto.digest(Algorithm.SHA256, rootCert.encoded.toByteArray())
            val fingerprint = digest.toHex().uppercase().chunked(2).joinToString(":")
            val summary = ReaderRootSummary(
                id = profile.id,
                displayName = profile.displayName,
                algorithm = profile.algorithm.name,
                subject = rootCert.subject.name,
                notBeforeEpochSeconds = rootCert.validityNotBefore.epochSeconds,
                notAfterEpochSeconds = rootCert.validityNotAfter.epochSeconds,
                sha256Fingerprint = fingerprint,
                pemUrl = "/verifier/reader-root/${profile.id}.pem",
                derUrl = "/verifier/reader-root/${profile.id}.der",
                certPem = rootCert.toPem(),
            )
            return RootEntry(
                signingKey = signingKey,
                rootCert = rootCert,
                summary = summary,
            )
        }

        private suspend fun validateRootCertificate(
            certChain: X509CertChain,
            profile: ReaderRootProfile,
            now: Instant,
        ) {
            val rootCert = certChain.certificates.first()
            require(rootCert.basicConstraints?.first == true) {
                "Reader root certificate for profile '${profile.id}' must have BasicConstraints cA=true"
            }
            require(X509KeyUsage.KEY_CERT_SIGN in rootCert.keyUsage) {
                "Reader root certificate for profile '${profile.id}' must include KEY_CERT_SIGN key usage"
            }
            require(now >= rootCert.validityNotBefore && now <= rootCert.validityNotAfter) {
                "Reader root certificate for profile '${profile.id}' is not valid at $now"
            }
            try {
                certChain.validate(validateAt = now)
                if (rootCert.subject == rootCert.issuer) {
                    rootCert.verify(rootCert.publicKey)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw IllegalArgumentException(
                    "Invalid reader root certificate chain for profile '${profile.id}': ${e.message}",
                    e,
                )
            }
        }

        private fun setPosixPermissionsQuietly(path: String, perms: String) {
            try {
                Files.setPosixFilePermissions(Paths.get(path), PosixFilePermissions.fromString(perms))
            } catch (_: UnsupportedOperationException) {
                // Non-POSIX filesystems (e.g., Windows) do not support POSIX file permissions.
            }
        }

        /**
         * Creates and initializes a [ReaderCaService] backed by [storage].
         */
        suspend fun create(
            storage: Storage,
            dnsName: String = "tools.multipaz.org",
            clock: Clock = Clock.System,
            envProvider: (String) -> String? = System::getenv,
        ): ReaderCaService {
            val table = storage.getTable(tableSpec)
            val entries = mutableMapOf<ReaderRootProfile, RootEntry>()
            for (profile in ReaderRootProfile.entries) {
                entries[profile] = loadOrCreateProfileRoot(profile, table, clock, envProvider)
            }
            return ReaderCaService(
                roots = entries,
                dnsName = dnsName,
                clock = clock,
            )
        }

        /**
         * Creates a [ReaderCaService] backed by a persistent SQLite database.
         */
        suspend fun createDefault(
            dbPath: String = System.getenv("VERIFIER_DB_PATH")?.takeIf { it.isNotBlank() } ?: "data/verifier.db",
            dnsName: String = System.getenv("VERIFIER_DNS_NAME")?.takeIf { it.isNotBlank() } ?: "tools.multipaz.org",
            clock: Clock = Clock.System,
            envProvider: (String) -> String? = System::getenv,
        ): ReaderCaService {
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
                    // Created lazily by SQLite on non-POSIX filesystems.
                }
            }
            val storage = JdbcStorage("jdbc:sqlite:$dbPath")
            val service = create(storage = storage, dnsName = dnsName, clock = clock, envProvider = envProvider)
            if (!dbExisted) {
                setPosixPermissionsQuietly(dbPath, "rw-------")
            }
            return service
        }
    }
}
