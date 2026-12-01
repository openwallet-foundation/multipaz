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
package org.multipaz.document

import org.multipaz.credential.CredentialLoader
import org.multipaz.openid.claim.OpenID4VCIClaimDescription
import org.multipaz.openid.claim.encodeToCbor
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.credential.Credential
import org.multipaz.credential.CredentialLoaderBuilder
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mpzpass.MpzPass
import org.multipaz.provisioning.Provisioning
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.securearea.software.SoftwareUserAuthType
import org.multipaz.storage.NoRecordStorageException
import org.multipaz.tags.Tags
import org.multipaz.util.Logger
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Class for storing real-world identity documents.
 *
 * This class is designed for storing real-world identity documents such as
 * Mobile Driving Licenses (mDL) as specified in ISO/IEC 18013-5:2021. It is however
 * not tied to that specific document format and is designed to hold any kind of
 * document, regardless of format, presentation-, or issuance-protocol used.
 *
 * This code relies on a Secure Area for keys and this dependency is abstracted
 * by the [SecureArea] interface and allows the use of different [SecureArea]
 * implementations for *Authentication Keys*) associated with documents stored
 * in the Document Store.
 *
 * It is guaranteed that once a document is created with [createDocument],
 * each subsequent call to [lookupDocument] will return the same
 * [Document] instance.
 *
 * For more details about documents stored in a [DocumentStore] see the
 * [Document] class.
 *
 * Use [buildDocumentStore] or [DocumentStore.Builder] to create a [DocumentStore] instance.
 *
 * @property storage the [Storage] to use for storing/retrieving documents.
 * @property secureAreaRepository the repository of configured [SecureArea] that can be used.
 */
class DocumentStore private constructor(
    val storage: Storage,
    val secureAreaRepository: SecureAreaRepository,
    internal val credentialLoader: CredentialLoader,
    internal val documentMetadataFactory: (suspend (
        documentId: String,
        data: ByteString,
    ) -> AbstractDocumentMetadata)?,
    private val documentTableSpec: StorageTableSpec = Document.defaultTableSpec,
) {
    // Use a cache so the same instance is returned by multiple lookupDocument() calls.
    // Cache is protected by the lock. Once the document is loaded it is never evicted.
    private val lock = Mutex()
    private val documentCache = mutableMapOf<String, Document>()
    private var cachedDocumentIds: MutableList<String>? = null

    init {
        check(!documentTableSpec.supportExpiration)
        check(!documentTableSpec.supportPartitions)
    }

    private var tags: Tags? = null

    /**
     * Gets a [Tags] which can be used to storing application-specific data.
     *
     * Applications must use collision-resistant keys when using the [Tags] instance.
     *
     * @return a [Tags] instance.
     */
    suspend fun getTags(): Tags {
        lock.withLock {
            if (tags != null) {
                return tags!!
            }
            val table = storage.getTable(documentStoreTableSpec)
            val encodedTags = table.get(TAGS_KEY)
            tags = Tags(
                data = encodedTags?.toByteArray()?.let { Cbor.decode(it) },
                saveFn = { newData ->
                    try {
                        table.update(TAGS_KEY, ByteString(Cbor.encode(newData)))
                    } catch (_: NoRecordStorageException) {
                        table.insert(TAGS_KEY, ByteString(Cbor.encode(newData)))
                    }
                    null
                }
            )
            return tags!!
        }
    }

    /**
     * Creates a new document.
     *
     * @param displayName User-facing name of this specific [Document] instance, e.g.
     *  "John's Passport", or `null`.
     * @param typeDisplayName User-facing name of this document type, e.g. "Utopia Passport",
     *  or `null`.
     * @param cardArt An image that represents this document to the user in the UI. Generally,
     *  the aspect ratio of 1.586 is expected (based on ID-1 from the ISO/IEC 7810). PNG format
     *  is expected and transparency is supported.
     * @param issuerLogo An image that represents the issuer of the document in the UI,
     *  e.g. passport office logo. PNG format is expected, transparency is supported and square
     *  aspect ratio is preferred.
     * @param authorizationData Saved authorization data to refresh credentials, possibly without requiring
     *  user to re-authorize.
     * @param appData Application-specific data.
     * @param created The time the document was created.
     * @param readerIdentifiers A list of reader identifiers for reader authentication.
     * @param metadata initial value for [Document.metadata]
     * @param openID4VCIClaimDescriptions initial value for [Document.openID4VCIClaimDescriptions], as provided
     *  by the issuer in its OpenID4VCI metadata.
     * @return A newly created document.
     */
    suspend fun createDocument(
        displayName: String? = null,
        typeDisplayName: String? = null,
        cardArt: ByteString? = null,
        issuerLogo: ByteString? = null,
        authorizationData: ByteString? = null,
        appData: ByteString? = null,
        created: Instant = Clock.System.now(),
        readerIdentifiers: List<ByteString> = emptyList(),
        metadata: AbstractDocumentMetadata? = null,
        openID4VCIClaimDescriptions: List<OpenID4VCIClaimDescription> = emptyList(),
    ): Document {
        val table = storage.getTable(documentTableSpec)
        val data = DocumentData(
            provisioned = false,
            created = created,
            displayName = displayName,
            typeDisplayName = typeDisplayName,
            cardArt = cardArt,
            issuerLogo = issuerLogo,
            authorizationData = authorizationData,
            appData = appData,
            readerIdentifiers = readerIdentifiers.ifEmpty { null },
            metadata = metadata?.serialize(),
            openID4VCIClaimDescriptions = openID4VCIClaimDescriptions.ifEmpty { null }?.encodeToCbor()
        )
        val documentIdentifier = table.insert(key = null, ByteString(data.toCbor()))
        val document = lock.withLock {
            cachedDocumentIds?.let { ids ->
                val insertIndex = ids.binarySearch(documentIdentifier)
                if (insertIndex < 0) {
                    ids.add(-insertIndex - 1, documentIdentifier)
                }
            }
            documentCache.getOrPut(documentIdentifier) {
                Document(this, documentIdentifier, data, metadata)
            }
        }
        emitOnDocumentAdded(documentIdentifier)
        return document
    }

    /**
     * Looks up a document in the store.
     *
     * @param identifier the identifier of the document.
     * @return the document or `null` if not found.
     */
    suspend fun lookupDocument(identifier: String): Document? {
        return lock.withLock {
            documentCache.getOrPut(identifier) {
                val table = getDocumentTable()
                val blob = table.get(identifier) ?: return@withLock null
                val data = DocumentData.fromCbor(blob.toByteArray())
                val metadata = data.metadata?.let {
                    documentMetadataFactory!!(identifier, it)
                }
                val document = Document(this, identifier, data, metadata)
                document
            }
        }
    }

    /**
     * Lists all document ids in the store.
     *
     * Ids are returned sorted *as strings*, not in the document sorting order.
     *
     * @return list of all the document identifiers in the store.
     */
    suspend fun listDocumentIds(): List<String> {
        return lock.withLock {
            val existing = cachedDocumentIds
            if (existing != null) {
                existing.toList()
            } else {
                val enumerated = storage.getTable(documentTableSpec).enumerate()
                cachedDocumentIds = enumerated.toMutableList()
                enumerated
            }
        }
    }

    /**
     * Lists all documents in the store.
     *
     * @param sort if true, the returned list is sorted using [Document.Comparator].
     * @return list of all the documents in the store.
     */
    suspend fun listDocuments(sort: Boolean = true): List<Document> {
        val list = listDocumentIds().mapNotNull {
            lookupDocument(it)
        }
        return if (sort) {
            list.sortedWith(Document.Comparator)
        } else {
            list
        }
    }

    /**
     * Deletes a document.
     *
     * If the document doesn't exist this does nothing.
     *
     * @param identifier the identifier of the document.
     */
    suspend fun deleteDocument(identifier: String) {
        lookupDocument(identifier)?.let { document ->
            lock.withLock {
                document.deleteDocument()
                documentCache.remove(identifier)
                cachedDocumentIds?.remove(identifier)
            }
            document.authorizationData?.let {
                Provisioning.cleanupAuthorizationData(
                    authorizationData = it,
                    secureAreaRepository = secureAreaRepository,
                    storage = storage
                )
            }
            document.metadata?.cleanup(secureAreaRepository, storage)
            emitOnDocumentDeleted(identifier)
        }
    }

    private val _eventFlow = MutableSharedFlow<DocumentEvent>(extraBufferCapacity = 64)

    /**
     * A [SharedFlow] which can be used to listen for when credentials are added and removed
     * from the store as well as when credentials in the store have been updated.
     */
    val eventFlow
        get() = _eventFlow.asSharedFlow()


    private suspend fun emitOnDocumentAdded(documentId: String) {
        _eventFlow.emit(DocumentAdded(documentId))
    }

    internal suspend fun emitOnDocumentDeleted(documentId: String) {
        _eventFlow.emit(DocumentDeleted(documentId))
    }

    internal suspend fun emitOnDocumentChanged(documentId: String) {
        _eventFlow.emit(DocumentUpdated(documentId))
    }

    internal suspend fun emitOnCredentialUsageUpdated(documentId: String, credentialId: String) {
        _eventFlow.emit(DocumentCredentialUsageUpdated(documentId, credentialId))
    }

    internal suspend fun getDocumentTable(): StorageTable {
        return storage.getTable(documentTableSpec)
    }

    /**
     * Imports a [MpzPass] into a [DocumentStore].
     *
     * The returned document will have the [Document.provisioned] flag set to `true`,
     * [Document.mpzPassId], [Document.mpzPassVersion], and [Document.mpzPassMetadata] will be set to
     * [MpzPass.uniqueId], [MpzPass.version], and [MpzPass.metadata], and [Document.readerIdentifiers]
     * will be set to [MpzPass.readerIdentifiers].
     *
     * If the pass had been previously imported at an earlier version, the same [Document] will
     * be returned and the credentials, metadata, reader identifiers, and [Document.mpzPassVersion]
     * will be updated. If the pass is already imported at the same or later version,
     * [ImportMpzPassException] will be thrown.
     *
     * @param mpzPass The [MpzPass] to import.
     * @param isoMdocDomain The domain string to use when creating key-bound ISO mdoc credentials.
     * @param sdJwtVcDomain The domain string to use when creating key-bound SD-JWT VC credentials.
     * @param keylessSdJwtVcDomain the domain string to use when creating keyless SD-JWT VC credentials.
     * @param keylessIsoMdocDomain the domain string to use when creating keyless ISO mdoc credentials.
     * @return An existing [Document] if updating, otherwise a newly created [Document]. In both cases
     * the returned document will have the credentials included in [mpzPass].
     * @throws IllegalStateException if a SoftwareSecureArea implementation cannot be found in the repository.
     * @throws ImportMpzPassException if credential creation or certification fails or if the pass
     * already exists in the store at the given version.
     */
    @Throws(IllegalStateException::class, ImportMpzPassException::class, CancellationException::class)
    suspend fun importMpzPass(
        mpzPass: MpzPass,
        isoMdocDomain: String,
        sdJwtVcDomain: String,
        keylessSdJwtVcDomain: String,
        keylessIsoMdocDomain: String = "mdoc_keyless"
    ): Document {
        val softwareSecureArea = secureAreaRepository.getImplementation(SoftwareSecureArea.IDENTIFIER)
            ?: throw IllegalStateException(
                "No SoftwareSecureArea implementation found"
            )

        val existingDocument = listDocuments().find { it.mpzPassId == mpzPass.uniqueId }
        val incomingSignerChain = mpzPass.issuerCertificateChain
        if (incomingSignerChain != null) {
            try {
                incomingSignerChain.validate(
                    validateValidity = false,
                    validateCaValidity = false,
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw ImportMpzPassException("Invalid signer certificate chain on pass import", e)
            }
        }
        if (existingDocument != null) {
            existingDocument.mpzPassVersion?.let { currentVersion ->
                if (currentVersion >= mpzPass.version) {
                    throw ImportMpzPassException(
                        "Failed to import MpzPass: Pass already imported at version $currentVersion " +
                            "which is greater or equal to version ${mpzPass.version}"
                    )
                }
            }
            val existingSignerChain = existingDocument.mpzPassSignerCertChain
            if (existingSignerChain != null) {
                if (incomingSignerChain == null) {
                    throw ImportMpzPassException(
                        "Failed to import MpzPass: signed pass cannot be updated with an unsigned pass"
                    )
                }
                val sameLeafKey = existingSignerChain.certificates.first().publicKey ==
                    incomingSignerChain.certificates.first().publicKey
                val sameRootCa = existingSignerChain.certificates.size > 1 &&
                    incomingSignerChain.certificates.size > 1 &&
                    existingSignerChain.certificates.last() == incomingSignerChain.certificates.last()
                if (!sameLeafKey && !sameRootCa) {
                    throw ImportMpzPassException(
                        "Failed to import MpzPass: updated pass signer certificate does not match existing pass signer"
                    )
                }
            }
        }

        val isNewDocument = existingDocument == null
        val oldCredentialIds = existingDocument?.getCredentials()?.map { it.identifier }.orEmpty()
        val document = try {
            existingDocument ?: createDocument(
                displayName = mpzPass.name,
                typeDisplayName = mpzPass.typeName,
                cardArt = mpzPass.cardArt,
                readerIdentifiers = mpzPass.readerIdentifiers,
            )
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw ImportMpzPassException("Failed to create document", e)
        }

        val createdCredentials = mutableListOf<Credential>()
        val now = Clock.System.now()
        try {
            mpzPass.isoMdoc.forEach { isoMdoc ->
                val credential = if (isoMdoc.deviceKeyPrivate != null) {
                    val createKeySettingsBuilder = SoftwareCreateKeySettings.Builder()
                        .setPrivateKey(isoMdoc.deviceKeyPrivate)
                    if (mpzPass.userAuthenticationRequired) {
                        createKeySettingsBuilder.setUserAuthenticationRequired(
                            true,
                            setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC)
                        )
                    }
                    val importedKeyInfo = softwareSecureArea.createKey(
                        alias = null,
                        createKeySettings = createKeySettingsBuilder.build()
                    )
                    KeyBoundMdocCredential.createForExistingAlias(
                        document = document,
                        asReplacementForIdentifier = null,
                        domain = isoMdocDomain,
                        secureArea = softwareSecureArea,
                        docType = isoMdoc.docType,
                        existingKeyAlias = importedKeyInfo.alias,
                    )
                } else {
                    KeylessMdocCredential.create(
                        document = document,
                        asReplacementForIdentifier = null,
                        domain = keylessIsoMdocDomain,
                        docType = isoMdoc.docType,
                    )
                }
                createdCredentials.add(credential)
                val issuerData = ByteString(
                    Cbor.encode(buildCborMap {
                        put("nameSpaces", isoMdoc.issuerNamespaces.toDataItem())
                        put("issuerAuth", isoMdoc.issuerAuth.toDataItem())
                    })
                )
                val validationResult = credential.validate(issuerData, now)
                if (validationResult.hasErrors) {
                    throw ImportMpzPassException(
                        "Invalid mdoc credential in MpzPass: " +
                            validationResult.errors.joinToString("; ") { it.message }
                    )
                }
                credential.certify(issuerProvidedAuthenticationData = issuerData)
            }

            mpzPass.sdJwtVc.forEach { sdJwtVc ->
                val credential = if (sdJwtVc.deviceKeyPrivate != null) {
                    val createKeySettingsBuilder = SoftwareCreateKeySettings.Builder()
                        .setPrivateKey(sdJwtVc.deviceKeyPrivate)
                    if (mpzPass.userAuthenticationRequired) {
                        createKeySettingsBuilder.setUserAuthenticationRequired(
                            true,
                            setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC)
                        )
                    }
                    val importedKeyInfo = softwareSecureArea.createKey(
                        alias = null,
                        createKeySettings = createKeySettingsBuilder.build()
                    )
                    KeyBoundSdJwtVcCredential.createForExistingAlias(
                        document = document,
                        asReplacementForIdentifier = null,
                        domain = sdJwtVcDomain,
                        secureArea = softwareSecureArea,
                        vct = sdJwtVc.vct,
                        existingKeyAlias = importedKeyInfo.alias,
                    )
                } else {
                    KeylessSdJwtVcCredential.create(
                        document = document,
                        asReplacementForIdentifier = null,
                        domain = keylessSdJwtVcDomain,
                        vct = sdJwtVc.vct
                    )
                }
                createdCredentials.add(credential)
                val issuerData = sdJwtVc.compactSerialization.encodeToByteString()
                val validationResult = credential.validate(issuerData, now)
                if (validationResult.hasErrors) {
                    throw ImportMpzPassException(
                        "Invalid SD-JWT VC credential in MpzPass: " +
                            validationResult.errors.joinToString("; ") { it.message }
                    )
                }
                credential.certify(issuerProvidedAuthenticationData = issuerData)
            }

            document.edit {
                provisioned = true
                displayName = mpzPass.name
                typeDisplayName = mpzPass.typeName
                cardArt = mpzPass.cardArt
                mpzPassId = mpzPass.uniqueId
                mpzPassVersion = mpzPass.version
                mpzPassMetadata = mpzPass.metadata
                readerIdentifiers = mpzPass.readerIdentifiers
                mpzPassSignerCertChain = mpzPass.issuerCertificateChain ?: existingDocument?.mpzPassSignerCertChain
            }
            for (oldId in oldCredentialIds) {
                document.deleteCredential(oldId)
            }
            return document
        } catch (e: Exception) {
            if (isNewDocument) {
                deleteDocument(document.identifier)
            } else {
                for (cred in createdCredentials) {
                    try {
                        document.deleteCredential(cred.identifier)
                    } catch (cleanupErr: Exception) {
                        if (cleanupErr is CancellationException) throw cleanupErr
                        Logger.w(
                            TAG,
                            "Failed cleaning up credential '${cred.identifier}' after failed pass update",
                            cleanupErr
                        )
                    }
                }
            }
            if (e is CancellationException) throw e
            if (e is ImportMpzPassException) throw e
            throw ImportMpzPassException("Failed importing credentials", e)
        }
    }

    /**
     * A builder for DocumentStore.
     *
     * @param storage the [Storage] to use for storing/retrieving documents.
     * @param secureAreaRepository the repository of configured [SecureArea] that can be used.
     */
    class Builder(
        private val storage: Storage,
        private val secureAreaRepository: SecureAreaRepository,
    ) {
        private val credentialLoaderBuilder = CredentialLoaderBuilder().apply {
            addKeyBoundMdocCredential()
            addKeylessMdocCredential()
            addKeylessSdJwtVcCredential()
            addKeyBoundSdJwtVcCredential()
        }

        private var documentMetadataFactory: (suspend (
            documentId: String,
            data: ByteString
        ) -> AbstractDocumentMetadata)? = null

        private var documentTableSpec: StorageTableSpec = Document.defaultTableSpec

        /**
         * Sets the factory function for creating [AbstractDocumentMetadata] instances.
         *
         * This should only be called if the applications wants to use [AbstractDocumentMetadata].
         * By default there is no factory and [Document.metadata] field is null.
         *
         * @param factory the factory to use.
         * @return the builder.
         */
        fun setDocumentMetadataFactory(
            factory: suspend (
                documentId: String,
                data: ByteString
            ) -> AbstractDocumentMetadata
        ): Builder {
            this.documentMetadataFactory = factory
            return this
        }

        /**
         * Add a new [Credential] implementation to document store.
         *
         * @param credentialType the credential type
         * @param createCredentialFunction a function to create a [Credential] of the given type.
         * @return the builder.
         */
        fun addCredentialImplementation(
            credentialType: String,
            createCredentialFunction: suspend (Document) -> Credential
        ): Builder {
            credentialLoaderBuilder.addCredentialImplementation(
                credentialType = credentialType,
                createCredentialFunction = createCredentialFunction
            )
            return this
        }

        /**
         * Sets the [StorageTableSpec] to use for the storage of the documents
         *
         * By default [Document.defaultTableSpec] is used.
         *
         * @param documentTableSpec the [StorageTableSpec] to use.
         * @return the builder
         */
        fun setTableSpec(
            documentTableSpec: StorageTableSpec
        ): Builder {
            this.documentTableSpec = documentTableSpec
            return this
        }

        /**
         * Builds the [DocumentStore].
         *
         * @return a [DocumentStore].
         */
        fun build(): DocumentStore {
            return DocumentStore(
                storage = storage,
                secureAreaRepository = secureAreaRepository,
                credentialLoader = credentialLoaderBuilder.build(),
                documentMetadataFactory = documentMetadataFactory,
                documentTableSpec = documentTableSpec
            )
        }
    }

    companion object {
        private const val TAG = "DocumentStore"

        private val documentStoreTableSpec = StorageTableSpec(
            name = "DocumentStore",
            supportPartitions = false,
            supportExpiration = false,
        )
        private const val TAGS_KEY = "tags"
    }
}

/**
 * Builds a [DocumentStore]
 *
 * @param storage the [Storage] to use for storing/retrieving documents.
 * @param secureAreaRepository the repository of configured [SecureArea] that can be used.
 * @param builderAction the builder action.
 * @return a [DocumentStore].
 */
inline fun buildDocumentStore(
    storage: Storage,
    secureAreaRepository: SecureAreaRepository,
    builderAction: DocumentStore.Builder.() -> Unit
): DocumentStore {
    val builder = DocumentStore.Builder(storage, secureAreaRepository)
    builder.builderAction()
    return builder.build()
}
