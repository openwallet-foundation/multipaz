package org.multipaz.sdjwt.credential

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import org.multipaz.cbor.CborBuilder
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.MapBuilder
import org.multipaz.cbor.putCborArray
import org.multipaz.claim.JsonClaim
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.document.Document
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mpzpass.MpzPass
import org.multipaz.mpzpass.MpzPassSdJwtVc
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.validation.ValidationResult
import kotlin.time.Instant

/**
 * A SD-JWT VC credential, according to [draft-ietf-oauth-sd-jwt-vc-03]
 * (https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/) that is bound to a key
 * stored in a [SecureArea].
 */
class KeyBoundSdJwtVcCredential : SecureAreaBoundCredential, SdJwtVcCredential {
    companion object {
        /** The credential type identifier for [KeyBoundSdJwtVcCredential]. */
        const val CREDENTIAL_TYPE: String = "KeyBoundSdJwtVcCredential"

        /**
         * Creates a batch of [KeyBoundSdJwtVcCredential] instances with keys created in a single batch operation.
         *
         * This method optimizes the key creation process by using the secure area's batch key creation
         * functionality, which is more efficient than creating keys individually, especially for
         * hardware-backed secure areas where multiple cryptographic operations can be expensive.
         *
         * All credentials in the batch will share the same domain and credential type (vct),
         * but will have unique keys and identifiers.
         *
         * On failure or cancellation while attaching credentials to [document], any credentials already
         * attached and any keys created in the batch are rolled back on a best-effort basis before rethrowing.
         *
         * @param numberOfCredentials The number of credentials to create in the batch (must be non-negative).
         * @param document The document to add the credentials to.
         * @param domain The domain for all credentials in the batch.
         * @param secureArea The secure area to use for creating keys.
         * @param vct The Verifiable Credential Type for all credentials in the batch.
         * @param createKeySettings The settings to use for key creation, including algorithm parameters.
         * @param otherVcts Other Verifiable Credential Types that can be used for matching in addition to [vct].
         * @return A pair containing:
         *   - A list of created [KeyBoundSdJwtVcCredential] instances, ready to be certified
         *   - An optional string containing the compact serialization of a JWS with OpenID4VCI key attestation
         *     data if supported by the secure area.
         */
        suspend fun createBatch(
            numberOfCredentials: Int,
            document: Document,
            domain: String,
            secureArea: SecureArea,
            vct: String,
            createKeySettings: CreateKeySettings,
            otherVcts: List<String> = emptyList(),
        ): Pair<List<KeyBoundSdJwtVcCredential>, String?> {
            require(numberOfCredentials >= 0) {
                "numberOfCredentials must be non-negative: $numberOfCredentials"
            }
            val batchResult = secureArea.batchCreateKey(numberOfCredentials, createKeySettings)
            val keyAliases = batchResult.keyInfos.map { it.alias }
            val credentials = mutableListOf<KeyBoundSdJwtVcCredential>()
            try {
                for (keyAlias in keyAliases) {
                    val credential = KeyBoundSdJwtVcCredential(
                        document = document,
                        asReplacementForIdentifier = null,
                        domain = domain,
                        secureArea = secureArea,
                        vct = vct,
                        otherVcts = otherVcts,
                    ).apply {
                        useExistingKey(keyAlias)
                    }
                    credentials.add(credential)
                }
            } catch (t: Throwable) {
                withContext(NonCancellable) {
                    val deletedKeyAliases = mutableSetOf<String>()
                    for (credential in credentials) {
                        try {
                            document.deleteCredential(credential.identifier)
                            deletedKeyAliases.add(credential.alias)
                        } catch (cleanupError: Throwable) {
                            t.addSuppressed(cleanupError)
                        }
                    }
                    for (keyAlias in keyAliases) {
                        if (keyAlias !in deletedKeyAliases) {
                            try {
                                secureArea.deleteKey(keyAlias)
                            } catch (cleanupError: Throwable) {
                                t.addSuppressed(cleanupError)
                            }
                        }
                    }
                }
                throw t
            }
            return Pair(credentials, batchResult.openid4vciKeyAttestationJws)
        }

        /**
         * Create a [KeyBoundSdJwtVcCredential].
         *
         * @param document The document to add the credential to.
         * @param asReplacementForIdentifier the identifier for the [Credential] this will replace when certified.
         * @param domain The domain for the credential.
         * @param secureArea The [SecureArea] to use for creating a key.
         * @param vct The Verifiable Credential Type for the credential.
         * @param createKeySettings The settings to use for key creation, including algorithm parameters.
         * @param otherVcts Other Verifiable Credential Types that can be used for matching in addition to [vct].
         * @return an uncertified [Credential] which has been added to [document].
         */
        suspend fun create(
            document: Document,
            asReplacementForIdentifier: String?,
            domain: String,
            secureArea: SecureArea,
            vct: String,
            createKeySettings: CreateKeySettings,
            otherVcts: List<String> = emptyList(),
        ): KeyBoundSdJwtVcCredential {
            return KeyBoundSdJwtVcCredential(
                document,
                asReplacementForIdentifier,
                domain,
                secureArea,
                vct,
                otherVcts
            ).apply {
                generateKey(createKeySettings)
            }
        }

        /**
         * Create a [KeyBoundSdJwtVcCredential] using a key that already exists.
         *
         * @param document The document to add the credential to.
         * @param asReplacementForIdentifier the identifier for the [Credential] this will replace when certified.
         * @param domain The domain for the credential.
         * @param secureArea The [SecureArea] to use for creating a key.
         * @param vct The Verifiable Credential Type for the credential.
         * @param existingKeyAlias the alias for the existing key in [secureArea].
         * @param otherVcts Other Verifiable Credential Types that can be used for matching in addition to [vct].
         * @return an uncertified [Credential] which has been added to [document].
         */
        suspend fun createForExistingAlias(
            document: Document,
            asReplacementForIdentifier: String?,
            domain: String,
            secureArea: SecureArea,
            vct: String,
            existingKeyAlias: String,
            otherVcts: List<String> = emptyList(),
        ): KeyBoundSdJwtVcCredential {
            return KeyBoundSdJwtVcCredential(
                document,
                asReplacementForIdentifier,
                domain,
                secureArea,
                vct,
                otherVcts
            ).apply {
                useExistingKey(keyAlias = existingKeyAlias)
            }
        }
    }

    /**
     * The Verifiable Credential Type - or `vct` - as defined in section 3.2.2.1.1 of
     * [draft-ietf-oauth-sd-jwt-vc-03]
     * (https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/)
     */
    override lateinit var vct: String
        private set

    override lateinit var otherVcts: List<String>
        private set

    /**
     * Constructs a new [KeyBoundSdJwtVcCredential].
     *
     * [generateKey] providing [CreateKeySettings] must be called before using this object.
     *
     * @param document the document to add the credential to.
     * @param asReplacementForIdentifier identifier of the credential this credential will replace,
     *     if not null
     * @param domain the domain of the credential
     * @param secureArea the secure area for the authentication key associated with this credential.
     * @param vct the Verifiable Credential Type.
     * @param otherVcts other Verifiable Credential Types that can be used for matching in addition to [vct].
     */
    private constructor(
        document: Document,
        asReplacementForIdentifier: String?,
        domain: String,
        secureArea: SecureArea,
        vct: String,
        otherVcts: List<String>,
    ) : super(document, asReplacementForIdentifier, domain, secureArea) {
        this.vct = vct
        this.otherVcts = otherVcts
    }

    /**
     * Constructs a Credential from serialized data.
     *
     * [deserialize] providing serialized data must be called before using this object.
     *
     * @param document the [Document] that the credential belongs to.
     */
    constructor(
        document: Document
    ) : super(document)

    override suspend fun deserialize(dataItem: DataItem) {
        super.deserialize(dataItem)
        vct = dataItem["vct"].asTstr
        otherVcts = dataItem.getOrNull("otherVcts")?.asArray?.map { it.asTstr } ?: emptyList()
    }

    override fun addSerializedData(builder: MapBuilder<CborBuilder>) {
        super.addSerializedData(builder)
        builder.put("vct", vct)
        if (otherVcts.isNotEmpty()) {
            builder.putCborArray("otherVcts") {
                otherVcts.forEach { add(it) }
            }
        }
    }

    override val credentialType: String
        get() = CREDENTIAL_TYPE

    private val claimsCache = SdJwtVcClaimsCache()

    override suspend fun getClaims(
        documentTypeRepository: DocumentTypeRepository?,
        locales: List<String>
    ): List<JsonClaim> {
        return getCachedClaimsImpl(claimsCache, documentTypeRepository, locales)
    }

    override suspend fun extractValidityFromIssuerData(): Pair<Instant, Instant> =
        extractValidityFromIssuerDataImpl()

    override suspend fun validate(
        issuerProvidedAuthenticationData: ByteString,
        now: Instant?
    ): ValidationResult = validateSdJwtVc(issuerProvidedAuthenticationData, now)

    override suspend fun exportToMpzPass(keyUnlockData: KeyUnlockData?): MpzPass {
        check(secureArea is SoftwareSecureArea) {
            "You can only export a credential if it's using a SoftwareSecureArea"
        }
        val swSecureArea = secureArea as SoftwareSecureArea
        val keyInfo = swSecureArea.getKeyInfo(alias)
        val deviceKeyPrivate = swSecureArea.getPrivateKey(alias, keyUnlockData)
        return MpzPass(
            name = document.displayName,
            typeName = document.typeDisplayName,
            cardArt = document.cardArt,
            metadata = document.mpzPassMetadata,
            userAuthenticationRequired = keyInfo.isUserAuthenticationRequired,
            readerIdentifiers = document.readerIdentifiers,
            sdJwtVc = listOf(MpzPassSdJwtVc(
                vct = vct,
                deviceKeyPrivate = deviceKeyPrivate,
                compactSerialization = issuerProvidedData.decodeToString()
            ))
        )
    }
}