package org.multipaz.sdjwt.credential

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import org.multipaz.cbor.CborBuilder
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.MapBuilder
import org.multipaz.cbor.putCborArray
import org.multipaz.claim.JsonClaim
import org.multipaz.credential.Credential
import org.multipaz.document.Document
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mpzpass.MpzPass
import org.multipaz.mpzpass.MpzPassSdJwtVc
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.SecureArea
import org.multipaz.validation.ValidationResult
import kotlin.time.Instant

/**
 * A non-key-bound (keyless) SD-JWT VC credential, according to [draft-ietf-oauth-sd-jwt-vc-03]
 * (https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/).
 *
 * Unlike [KeyBoundSdJwtVcCredential], this credential has no associated private key (omits the
 * `cnf` claim) and does not produce a key-binding JWT (`kb+jwt`) upon presentation.
 */
class KeylessSdJwtVcCredential : Credential, SdJwtVcCredential {
    override lateinit var vct: String
        private set

    override lateinit var otherVcts: List<String>
        private set

    /**
     * Constructs a new [KeylessSdJwtVcCredential].
     *
     * @param document the document to add the credential to.
     * @param asReplacementForIdentifier the credential this credential will replace, if not null
     * @param domain the domain of the credential
     * @param vct the Verifiable Credential Type.
     * @param otherVcts other Verifiable Credential Types that can be used for matching in addition to [vct].
     */
    private constructor(
        document: Document,
        asReplacementForIdentifier: String?,
        domain: String,
        vct: String,
        otherVcts: List<String>,
    ) : super(document, asReplacementForIdentifier, domain) {
        this.vct = vct
        this.otherVcts = otherVcts
        // Only the leaf constructors for keyless credentials should add the credential to
        // the document.
        check (this::class == KeylessSdJwtVcCredential::class)
    }

    /**
     * Constructs a Credential from serialized data.
     *
     * [deserialize] providing actual serialized data must be called before using this object.
     *
     * @param document the [Document] that the credential belongs to.
     */
    constructor(document: Document) : super(document)

    override val credentialType: String
        get() = CREDENTIAL_TYPE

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
        return MpzPass(
            name = document.displayName,
            typeName = document.typeDisplayName,
            cardArt = document.cardArt,
            metadata = document.mpzPassMetadata,
            readerIdentifiers = document.readerIdentifiers,
            sdJwtVc = listOf(MpzPassSdJwtVc(
                vct = vct,
                deviceKeyPrivate = null,
                compactSerialization = issuerProvidedData.decodeToString()
            ))
        )
    }

    companion object {
        /** The credential type identifier for [KeylessSdJwtVcCredential]. */
        const val CREDENTIAL_TYPE: String = "KeylessSdJwtVcCredential"

        /**
         * Create a [KeylessSdJwtVcCredential].
         *
         * @param document The document to add the credential to.
         * @param asReplacementForIdentifier the identifier for the [Credential] this will replace when certified.
         * @param domain The domain for the credential.
         * @param vct The Verifiable Credential Type for the credential.
         * @param otherVcts Other Verifiable Credential Types that can be used for matching in addition to [vct].
         * @return an uncertified [Credential] which has been added to [document].
         */
        suspend fun create(
            document: Document,
            asReplacementForIdentifier: String?,
            domain: String,
            vct: String,
            otherVcts: List<String> = emptyList(),
        ): KeylessSdJwtVcCredential {
            return KeylessSdJwtVcCredential(
                document,
                asReplacementForIdentifier,
                domain,
                vct,
                otherVcts
            ).apply {
                addToDocument()
            }
        }
    }
}