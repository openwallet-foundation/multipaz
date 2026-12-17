/*
 * Copyright 2023 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.multipaz.credential

import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborBuilder
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.MapBuilder
import org.multipaz.claim.Claim
import org.multipaz.document.Document
import org.multipaz.document.DocumentStore
import org.multipaz.document.DocumentUtil
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.securearea.SecureArea
import org.multipaz.storage.StorageTableSpec
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.buildCborMap
import org.multipaz.mpzpass.MpzPass
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.tags.Tags
import org.multipaz.validation.ValidationFinding
import org.multipaz.validation.ValidationResult
import org.multipaz.validation.ValidationSeverity
import kotlin.concurrent.Volatile
import kotlin.coroutines.cancellation.CancellationException

/**
 * Base class for credentials.
 *
 * When a [Credential] is created, it is not certified. In order to use the [Credential]
 * for presentation, call [Credential.certify] to certify the credential. This is usually
 * done by sending metadata about the [Credential] to the issuer and getting issuer-signed
 * data back, including the validity-period the credential.
 *
 * An unique identifier for the credential is available in the [Credential.identifier]
 * property which is set at credential creation time.
 *
 * Since credentials can be valid for only a limited time, applications are likely wanting
 * to replace them on a regular basis. To this end, the [Credential] class has the
 * [Credential.replacementForIdentifier] property. For a high-level
 * helper using this infrastructure, see [DocumentUtil.managedCredentialHelper].
 *
 * Each credential has a _domain_ associated with it which is a textual string chosen
 * by the application. This can be used to group credentials together and update a
 * single domain independently of another one. For example, a [Document] may have
 * - 10 [MDocCredential]s for normal use in the domain "mdoc", each requiring user authentication
 *   to present.
 * - 10 [MDocCredential]s for age-attestation in the domain "mdoc_age_attestation" which
 *   are provisioned with only age attributes and the portrait image. These don't require user
 *   authentication to present.
 * At presentation time the application can pick a credential from "mdoc_age_attestation" domain
 * if the verifier's request only includes age attestation. Since user authentication is not
 * required to present these, this could be used to implement a pre-consent flow where the
 * information is shared at the moment the user taps their device against the verifier.
 *
 * A credential may be invalidated and this is tracked in the [Credential.isInvalidated]
 * property. For example this may happen if underlying key material for the credential
 * is no longer usable, see [SecureArea.getKeyInvalidated] for example.
 *
 * [Credential] may be subclassed (for example, see [SecureAreaBoundCredential] and
 * [MdocCredential]) and applications and libraries may bring their own implementations. An
 * application will need to register its implementations with the [CredentialLoader] instance
 * they use with their [DocumentStore] instance.
 *
 * Each concrete implementation of [Credential] must have `constructor(document: Document,
 * dataItem: DataItem)` to construct an instance from serialized data. This is used by
 * [CredentialLoader.loadCredential] which is used when loading a [Document] instance from disk
 * and deserializing its [Credential] instances.
 */
abstract class Credential {
    // NB: when this lock is held, don't attempt to call anything that requires also
    // Document.lock or DocumentStore.lock as it will cause a deadlock, as there are code
    // paths that obtain this lock when Document.lock and possibly DocumentStore.lock are
    // already held.
    private val lock = Mutex()

    /**
     * A stable identifier for the Credential instance.
     */
    internal var _identifier: String? = null

    /**
     * Identifies credential type.
     *
     * Each leaf [Credential] subclass must have a unique type.
     */
    abstract val credentialType: String

    /**
     * A stable unique identifier for this credential within its [document].
     */
    val identifier: String
        get() = _identifier!!

    /**
     * The domain of the credential.
     */
    lateinit var domain: String
        private set

    /**
     * How many times the credential has been used in an identity presentation.
     */
    @Volatile
    var usageCount = 0
        protected set

    /**
     * Indicates whether the credential has been certified yet.
     */
    val isCertified get() = _issuerProvidedData != null

    private var _tagsData: DataItem? = null

    /**
     * A [Tags] for storing application-specific data.
     *
     * Applications must use collision-resistant keys when using the [Tags] instance.
     */
    val tags: Tags by lazy {
        Tags(
            data = _tagsData,
            saveFn = { newData ->
                // Emit events only if something actually changed.
                if (newData != _tagsData) {
                    lock.withLock {
                        _tagsData = newData
                        save()
                    }
                    document.store.emitOnDocumentChanged(document.identifier)
                }
                null
            }
        )
    }

    /**
     * Constructs a new [Credential].
     *
     * @param document the document to add the credential to.
     * @param asReplacementForIdentifier the identifier of the credential this credential
     *     will replace, if not null.
     * @param domain the domain of the credential.
     */
    protected constructor(
        document: Document,
        asReplacementForIdentifier: String?,
        domain: String
    ) {
        this.domain = domain
        this.document = document
        this.replacementForIdentifier = asReplacementForIdentifier
    }

    /**
     * Constructs a Credential from serialized data.
     *
     * [deserialize] providing actual serialized data must be called before using this object.
     *
     * @param document the [Document] that the credential belongs to.
     */
    protected constructor(
        document: Document,
    ) {
        this.document = document
    }

    /**
     * Persists this credential to [DocumentStore]-managed storage and adds it to [document].
     *
     * @throws IllegalStateException if this credential has already been added to a document.
     */
    suspend fun addToDocument() {
        check(_identifier == null)
        val table = document.store.storage.getTable(credentialTableSpec)
        val blob = Cbor.encode(toDataItem())
        document.addCredential(this) {
            _identifier = table.insert(key = null, partitionId = document.identifier, data = blob)
        }
    }

    /**
     * Initialize this object using serialized data.
     *
     * @param dataItem the serialized [DataItem] representing the credential.
     */
    open suspend fun deserialize(dataItem: DataItem) {
        domain = dataItem["domain"].asTstr
        usageCount = dataItem["usageCount"].asNumber.toInt()

        if (dataItem.hasKey("data")) {
            _issuerProvidedData = dataItem["data"].asBstr
            _validFrom = Instant.fromEpochMilliseconds(dataItem["validFrom"].asNumber)
            _validUntil = Instant.fromEpochMilliseconds(dataItem["validUntil"].asNumber)
        } else {
            _issuerProvidedData = null
            _validFrom = null
            _validUntil = null
        }

        replacementForIdentifier = dataItem.getOrNull("replacementForAlias")?.asTstr
        _tagsData = dataItem.getOrNull("tags")
    }

    /**
     * Indicates whether the credential has been invalidated.
     *
     * @return `true` if the credential has been invalidated, `false` otherwise.
     */
    open suspend fun isInvalidated(): Boolean = false

    /**
     * The issuer-provided data associated with the credential.
     *
     * @throws IllegalStateException if the credential is not yet certified.
     */
    val issuerProvidedData: ByteString
        get() = _issuerProvidedData
            ?: throw IllegalStateException("This credential is not yet certified")
    @Volatile
    private var _issuerProvidedData: ByteString? = null

    /**
     * The point in time the issuer-provided data is valid from.
     *
     * @throws IllegalStateException if the credential is not yet certified.
     */
    val validFrom: Instant
        get() = _validFrom
            ?: throw IllegalStateException("This credential is not yet certified")
    @Volatile
    private var _validFrom: Instant? = null

    /**
     * The point in time the issuer-provided data is valid until.
     *
     * @throws IllegalStateException if the credential is not yet certified.
     */
    val validUntil: Instant
        get() = _validUntil
            ?: throw IllegalStateException("This credential is not yet certified")
    @Volatile
    private var _validUntil: Instant? = null

    /**
     * The [Document] that the credential belongs to.
     */
    val document: Document

    /**
     * The identifier of the existing [Credential] that this credential will replace upon
     * certification, or `null` if it is not a replacement or has already been certified.
     */
    @Volatile
    var replacementForIdentifier: String? = null
        private set

    /**
     * Cleans up additional credential data, such as a [SecureArea] key.
     *
     * NB: credential is deleted from [DocumentStore]-managed storage separately either
     * using [deleteFromStorage] or more efficient [deleteAllFromStorage].
     *
     * After a credential is cleared, it should no longer be used.
     */
    protected open suspend fun clear() {
    }

    /**
     * Deletes the credential from [DocumentStore]-managed storage.
     *
     * After deletion, this object should no longer be used.
     */
    private suspend fun deleteFromStorage() {
        val table = document.store.storage.getTable(credentialTableSpec)
        table.delete(partitionId = document.identifier, key = identifier)
    }

    // Called by Document.deleteCredential
    internal suspend fun deleteCredential() {
        clear()
        deleteFromStorage()
    }

    // Called by Document.deleteDocument
    internal suspend fun clearCredential() = clear()

    /**
     * Increases usage count of the credential.
     *
     * This should be called when a credential has been presented to a verifier.
     */
    suspend fun increaseUsageCount() {
        lock.withLock {
            usageCount += 1
            save()
        }
        document.store.emitOnCredentialUsageUpdated(document.identifier, identifier)
    }

    /**
     * Certifies the credential.
     *
     * Applications are strongly urged to call [validate] on [issuerProvidedAuthenticationData]
     * to verify structural integrity, cryptographic signatures, and key bindings before calling
     * this method.
     *
     * @param issuerProvidedAuthenticationData the issuer-provided static authentication data.
     */
    open suspend fun certify(issuerProvidedAuthenticationData: ByteString) {
        check(!isCertified) { "Credential is already certified" }

        val previousIssuerData = _issuerProvidedData
        val previousValidFrom = _validFrom
        val previousValidUntil = _validUntil
        val replacementForIdentifier = try {
            _issuerProvidedData = issuerProvidedAuthenticationData
            val validity = extractValidityFromIssuerData()
            _validFrom = validity.first
            _validUntil = validity.second
            lock.withLock {
                val previousReplacement = this.replacementForIdentifier
                this.replacementForIdentifier = null
                try {
                    save()
                } catch (e: Throwable) {
                    this.replacementForIdentifier = previousReplacement
                    throw e
                }
                previousReplacement
            }
        } catch (e: Throwable) {
            _issuerProvidedData = previousIssuerData
            _validFrom = previousValidFrom
            _validUntil = previousValidUntil
            throw e
        }

        if (replacementForIdentifier != null) {
            document.deleteCredential(replacementForIdentifier)
        }
    }

    /**
     * Validates candidate issuer-provided static authentication data against this credential.
     *
     * Applications are strongly urged to call this method to verify cryptographic signatures,
     * certificate chains, and key-binding alignment prior to calling [certify].
     *
     * The default implementation returns an empty [ValidationResult] with no findings.
     *
     * @param issuerProvidedAuthenticationData the candidate issuer-provided static authentication data.
     * @param now reference time for checking expiration and validity intervals, or `null` to skip.
     * @return a [ValidationResult] containing any errors or warnings found.
     */
    open suspend fun validate(
        issuerProvidedAuthenticationData: ByteString,
        now: Instant? = Clock.System.now()
    ): ValidationResult = ValidationResult.SUCCESS

    /**
     * Validates this certified credential against its current [issuerProvidedData].
     *
     * @param now reference time for checking expiration and validity intervals, or `null` to skip.
     * @return a [ValidationResult] containing any errors or warnings found.
     */
    open suspend fun validate(now: Instant? = Clock.System.now()): ValidationResult {
        if (!isCertified) {
            return ValidationResult(
                listOf(ValidationFinding(ValidationSeverity.ERROR, "Credential is not certified"))
            )
        }
        return validate(issuerProvidedData, now)
    }

    /**
     * Extract validity from the issuer-provided data
     *
     * Must return the validity range for this credential: first element in the pair is used
     * to initialize [Credential.validFrom] and the second one [Credential.validUntil].
     *
     * @return a [Pair] of `(validFrom, validUntil)` instants extracted from the issuer-provided data.
     */
    protected abstract suspend fun extractValidityFromIssuerData(): Pair<Instant, Instant>

    // Deleted identifier for which this one is a replacement
    // Called by Document.deleteCredential()
    internal suspend fun replacementForDeleted() {
        lock.withLock {
            replacementForIdentifier = null
            save()
        }
    }

    /**
     * Method which can be overridden by [Credential] subclasses to add any additional information
     * when serializing a credential.
     *
     * @param builder a [MapBuilder] which can be used to add data.
     */
    open fun addSerializedData(builder: MapBuilder<CborBuilder>) {}

    /**
     * Exports the credential as a [MpzPass] which can be shared with other applications.
     *
     * Note: If the credential is using key-binding, it must be backed by a [SoftwareSecureArea] in order
     * for this to work.
     *
     * @param keyUnlockData Optional unlock data required to read the underlying private key, if applicable.
     * @return The generated [MpzPass].
     * @throws IllegalStateException if the credential does not use a SoftwareSecureArea or if the credential
     * doesn't support being exported.
     */
    @Throws(IllegalStateException::class, CancellationException::class)
    open suspend fun exportToMpzPass(keyUnlockData: KeyUnlockData? = null): MpzPass {
        throw IllegalStateException("This credential does not support export")
    }

    /**
     * Serializes the credential.
     *
     * @return a [DataItem] with all of the credential information.
     */
    private fun toDataItem(): DataItem {
        return buildCborMap {
            put("credentialType", credentialType)  // used by CredentialFactory
            put("domain", domain)
            put("usageCount", usageCount.toLong())
            if (replacementForIdentifier != null) {
                put("replacementForAlias", replacementForIdentifier!!)
            }
            if (isCertified) {
                put("data", issuerProvidedData)
                put("validFrom", validFrom.toEpochMilliseconds())
                put("validUntil", validUntil.toEpochMilliseconds())
            }
            if (_tagsData != null) {
                put("tags", _tagsData!!)
            }
            addSerializedData(this)
        }
    }

    private suspend fun save() {
        check(lock.isLocked)
        val table = document.store.storage.getTable(credentialTableSpec)
        val blob = Cbor.encode(toDataItem())
        table.update(partitionId = document.identifier, key = identifier, data = blob)
    }

    /**
     * Gets the claims in the credential.
     *
     * If a [DocumentTypeRepository] is passed, it will be used to look up the document type;
     * if not found in the repository (or if [documentTypeRepository] is `null`),
     * [Document.getDocumentType] is used as a fallback. If a document type is resolved, it will be
     * used to populate the [Claim.attribute] and [Claim.displayName] fields of the resulting claims.
     *
     * Note that [locales] is used when synthesizing a document type via [Document.getDocumentType]
     * or looking up names from [org.multipaz.document.Document.openID4VCIClaimDescriptions],
     * whereas names from [documentTypeRepository] are in the language the repository was created with.
     *
     * @param documentTypeRepository a [DocumentTypeRepository] or `null`.
     * @param locales BCP 47 language tags, most preferred first, e.g. `["ja-JP", "en-US"]`. If
     *  empty, the caller has no preference and the current platform locale is used.
     * @return a list of claims with values.
     * @throws IllegalStateException if claims could not be read (e.g. due to unsupported
     *  credential syntax)
     */
    abstract suspend fun getClaims(
        documentTypeRepository: DocumentTypeRepository?,
        locales: List<String> = emptyList()
    ): List<Claim>

    companion object {
        private const val TAG = "Credential"

        internal val credentialTableSpec = StorageTableSpec(
            name = "Credentials",
            supportPartitions = true,  // partition id is document id
            supportExpiration = false
        )


        internal suspend fun deleteAllFromStorage(document: Document) {
            val table = document.store.storage.getTable(credentialTableSpec)
            table.deletePartition(partitionId = document.identifier)
        }

        // Only for use in Document
        internal suspend fun enumerate(document: Document): List<String> {
            val table = document.store.storage.getTable(credentialTableSpec)
            return table.enumerate(partitionId = document.identifier)
        }

        // Only for use in CredentialFactory
        internal suspend fun load(document: Document, identifier: String): ByteString? {
            val table = document.store.storage.getTable(credentialTableSpec)
            return table.get(partitionId = document.identifier, key = identifier)
        }
    }

}