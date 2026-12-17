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

import kotlinx.coroutines.CancellationException
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.openid.claim.OpenID4VCIClaimDescription
import org.multipaz.openid.claim.decodeOpenID4VCIClaimDescriptions
import org.multipaz.openid.claim.encodeToCbor
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.Logger
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.MdocPortraitEquivalenceData
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mpzpass.MpzPassMetadata
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.storage.base.BaseStorageTable
import org.multipaz.tags.Tags
import org.multipaz.util.currentLocale
import kotlin.collections.component1
import kotlin.collections.component2
import kotlin.concurrent.Volatile
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName

/**
 * This class represents a document created in [DocumentStore].
 *
 * [Document] can be created using [DocumentStore.createDocument]. Once a [Document] is created
 * it persists in the storage and can be looked up using [DocumentStore.lookupDocument] even
 * after the application restarts. [Document] can be deleted using [DocumentStore.deleteDocument]
 * method.
 *
 * Documents in this store are identified by an identifier [Document.identifier] which is
 * automatically assigned and is unique per document in a [DocumentStore].
 *
 * Arbitrary data can be stored in documents using the [AbstractDocumentMetadata] returned
 * by [metadata]. Applications that use this library should supply their [AbstractDocumentMetadata]
 * factory using [DocumentStore.Builder.setDocumentMetadataFactory] if there is a need to
 * store custom data alongside the document itself.
 *
 * Each document may have a number of *Credentials*
 * associated with it. These credentials are intended to be used in ways specified by the
 * underlying document format but the general idea is that they are created on
 * the device and then sent to the issuer for certification. The issuer then returns
 * some format-specific data related to the credential.
 *
 * Using Mobile Driving License and MDOCs according
 * to [ISO/IEC 18013-5:2021](https://www.iso.org/standard/69084.html) as an example,
 * the credential plays the role of *DeviceKey* and the issuer-signed
 * data includes the *Mobile Security Object* which includes the
 * credential and is signed by the issuer. This is used for anti-cloning and to return data signed
 * by the device. The way it works in this API is that the application can create
 * one of [SecureAreaBoundCredential] subclasses, typically using a companion `create` method.
 * With this in hand, the application can use [SecureAreaBoundCredential.getAttestation] and send
 * the attestation to the issuer for certification. The issuer will then craft document-format
 * specific data (for ISO/IEC 18013-5:2021 it will be a signed MSO which references
 * the public part of the newly created credential) and send it back
 * to the app. The application can then call
 * [Credential.certify] which would add any issuer provided authentication data to the
 * credential and make it ready for use in presentation. To retrieve all credentials
 * which still require certification, use [getPendingCredentials], and to retrieve all
 * certified credentials, use [getCertifiedCredentials].
 *
 * At document presentation time the application first receives the request
 * from a remote reader using a specific document presentation protocol, such
 * as ISO/IEC 18013-5:2021. The details of the document-specific request includes
 * enough information (for example, the *DocType* if using ISO/IEC 18013-5:2021)
 * for the application to locate a suitable [Document] from a [DocumentStore].
 * See [DocumentRequest] for more information about how to generate the response for
 * the remote reader given a [Document] instance.
 *
 * There is nothing mDL/MDOC specific about this type, it can be used for any kind
 * of document regardless of format, presentation, or issuance protocol used.
 *
 * @param store the [DocumentStore] that holds this [Document].
 * @param identifier the persistent id of the document which can be used with [DocumentStore].
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("MultipazDocument")
class Document internal constructor(
    internal val store: DocumentStore,
    val identifier: String,
    @Volatile
    private var data: DocumentData,
    metadata: AbstractDocumentMetadata?
) {
    // Protects credentialCache and allCredentialsLoaded
    // NB: when this lock is held, don't attempt to call anything that requires also
    // DocumentStore.lock, as it will cause a deadlock, as there are code paths that
    // obtain this lock when DocumentStore.lock is already held.
    private val lock = Mutex()
    // Protects write access to data and metadata fields.
    private val editLock = Mutex()
    private val credentialCache = mutableMapOf<String, Credential>()
    private var allCredentialsLoaded = false

    @Volatile
    var metadata: AbstractDocumentMetadata?
        internal set

    init {
        this.metadata = metadata
    }

    @Volatile
    internal var deleted = false
        private set

    /** Whether the document is provisioned, i.e. issuer is ready to provide credentials. */
    val provisioned: Boolean get() = data.provisioned

    /** The time the document was created. */
    val created: Instant get() = data.created

    /** User-facing name of this specific [Document] instance, e.g. "John's Passport". */
    val displayName: String? get() = data.displayName

    /** User-facing name of this document type, e.g. "Utopia Passport". */
    val typeDisplayName: String? get() = data.typeDisplayName

    /**
     * An image that represents this document to the user in the UI. Generally, the aspect
     * ratio of 1.586 is expected (based on ID-1 from the ISO/IEC 7810). PNG format is expected
     * and transparency is supported.
     * */
    val cardArt: ByteString? get() = data.cardArt

    /**
     * An image that represents the issuer of the document in the UI, e.g. passport office logo.
     * PNG format is expected, transparency is supported and square aspect ratio is preferred.
     */
    val issuerLogo: ByteString? get() = data.issuerLogo

    /**
     * Saved authorization data to refresh credentials, possibly without requiring
     * user to re-authorize.
     */
    val authorizationData: ByteString? get() = data.authorizationData

    /**
     * Application-specific data.
     */
    val appData: ByteString? get() = data.appData

    /**
     * The unique identifier if this document is imported from a [org.multipaz.mpzpass.MpzPass].
     */
    val mpzPassId: String? get() = data.mpzPassId

    /**
     * The version of the pass if this document is imported from a [org.multipaz.mpzpass.MpzPass].
     */
    val mpzPassVersion: Long? get() = data.mpzPassVersion

    /**
     * Metadata if this document is imported from a [org.multipaz.mpzpass.MpzPass].
     */
    val mpzPassMetadata: MpzPassMetadata? get() = data.mpzPassMetadata

    /**
     * Issuer X.509 certificate chain if this document was imported from a signed [org.multipaz.mpzpass.MpzPass].
     */
    val mpzPassSignerCertChain: X509CertChain?
        get() = data.mpzPassSignerCertChain?.let {
            X509CertChain.fromDataItem(Cbor.decode(it))
        }

    /**
     * A list of reader identifiers for reader authentication.
     *
     * If non-empty, the document is only accessible to readers using reader authentication
     * and where a certificate in the x5chain for the request contains an AuthorityKeyIdentifier
     * in this list.
     */
    val readerIdentifiers: List<ByteString> get() = data.readerIdentifiers ?: emptyList()

    /**
     * Descriptions of the claims in the document, including their display names, as provided by the issuer in
     * its OpenID4VCI metadata.
     *
     * These are used by [Credential.getClaims] to name claims for which the
     * [org.multipaz.documenttype.DocumentTypeRepository] has no entry. An empty list is returned if the issuer
     * did not provide any.
     */
    val openID4VCIClaimDescriptions: List<OpenID4VCIClaimDescription>
        get() = data.openID4VCIClaimDescriptions?.let { decodeOpenID4VCIClaimDescriptions(it) } ?: emptyList()

    /**
     * The portrait equivalence data for this document, if any. This is used to determine whether a
     * document type supports portrait equivalence and what data elements are used for that purpose.
     * If this is `null`, the document type does not support portrait equivalence.
     */
    val portraitEquivalenceData: MdocPortraitEquivalenceData? get() = data.portraitEquivalenceData

    @Volatile
    private var cachedDocumentTypeKey: Triple<DocumentData, List<Credential>, List<String>>? = null
    @Volatile
    private var cachedDocumentType: DocumentType? = null

    /**
     * Returns a [DocumentType] synthesized from metadata obtained at provisioning time, typically
     * from the document issuer (such as [mpzPassMetadata], [openID4VCIClaimDescriptions], or
     * [portraitEquivalenceData]), or `null` if no such metadata is available on this document.
     *
     * Looking up a [DocumentType] from a [org.multipaz.documenttype.DocumentTypeRepository] is the
     * preferred path; if no matching entry exists in the repository, this method may be used as a
     * fallback.
     *
     * @param locales BCP 47 language tags, most preferred first (e.g., `["ja-JP", "en-US"]`).
     *   If empty, the current platform locale is used.
     * @return a synthesized [DocumentType], or `null` if no metadata is available on this document.
     */
    suspend fun getDocumentType(locales: List<String> = emptyList()): DocumentType? {
        val currentData = data
        val credentials = getCredentials()
        val effectiveLocales = locales.ifEmpty { listOf(currentLocale) }
        val key = Triple(currentData, credentials, effectiveLocales)
        if (cachedDocumentTypeKey != key) {
            cachedDocumentType = buildSynthesizedDocumentType(currentData, credentials, effectiveLocales)
            cachedDocumentTypeKey = key
        }
        return cachedDocumentType
    }

    private fun buildSynthesizedDocumentType(
        currentData: DocumentData,
        credentials: List<Credential>,
        locales: List<String>
    ): DocumentType? {
        val typeName = currentData.typeDisplayName ?: currentData.displayName ?: ""
        val mdocCred = credentials.filterIsInstance<MdocCredential>().firstOrNull()
        val sdJwtCred = credentials.filterIsInstance<SdJwtVcCredential>().firstOrNull()
        val passMetadata = currentData.mpzPassMetadata
        if (passMetadata != null) {
            return passMetadata.buildDocumentType(typeName, mdocCred, sdJwtCred, locales)
        }

        val claimDescriptions = currentData.openID4VCIClaimDescriptions?.let {
            decodeOpenID4VCIClaimDescriptions(it)
        } ?: emptyList()
        val peData = currentData.portraitEquivalenceData
        if (claimDescriptions.isEmpty() && peData == null) {
            return null
        }

        val builder = DocumentType.Builder(typeName)
        val twoElementStringPaths = claimDescriptions.filter { desc ->
            desc.path.size == 2 && desc.path.all { it is JsonPrimitive && it.isString }
        }
        val oneElementStringPaths = claimDescriptions.filter { desc ->
            desc.path.size == 1 && desc.path.all { it is JsonPrimitive && it.isString }
        }

        if (mdocCred != null && (twoElementStringPaths.isNotEmpty() || peData != null)) {
            builder.addMdocDocumentType(
                mdocDocType = mdocCred.docType,
                keyBound = mdocCred is KeyBoundMdocCredential
            )
            builder.setSupportsPortraitImageEquivalence(peData)
            for (desc in twoElementStringPaths) {
                val namespace = (desc.path[0] as JsonPrimitive).content
                val dataElementName = (desc.path[1] as JsonPrimitive).content
                builder.addMdocAttribute(
                    type = DocumentAttributeType.String,
                    identifier = dataElementName,
                    displayName = desc.getDisplayName(locales) ?: dataElementName,
                    description = "",
                    mandatory = desc.mandatory,
                    mdocNamespace = namespace
                )
            }
        }

        if (sdJwtCred != null && (oneElementStringPaths.isNotEmpty() || twoElementStringPaths.isNotEmpty())) {
            builder.addJsonDocumentType(
                type = sdJwtCred.vct,
                keyBound = sdJwtCred is KeyBoundSdJwtVcCredential
            )
            val jsonBuilder = builder.jsonBuilder!!
            for (desc in oneElementStringPaths) {
                val id = (desc.path[0] as JsonPrimitive).content
                jsonBuilder.addClaim(
                    type = DocumentAttributeType.String,
                    identifier = id,
                    displayName = desc.getDisplayName(locales) ?: id,
                    description = ""
                )
            }
            for (desc in twoElementStringPaths) {
                val parentId = (desc.path[0] as JsonPrimitive).content
                val childId = (desc.path[1] as JsonPrimitive).content
                if (!jsonBuilder.claims.containsKey(parentId)) {
                    jsonBuilder.addClaim(
                        type = DocumentAttributeType.ComplexType,
                        identifier = parentId,
                        displayName = parentId,
                        description = ""
                    )
                }
                jsonBuilder.addEmbeddedAttribute(
                    parentIdentifier = parentId,
                    type = DocumentAttributeType.String,
                    identifier = childId,
                    displayName = desc.getDisplayName(locales) ?: childId,
                    description = ""
                )
            }
        }
        if (builder.mdocBuilder == null && builder.jsonBuilder == null) {
            return null
        }
        return builder.build()
    }

    /**
     * A [Tags] for storing application-specific data.
     *
     * Applications must use collision-resistant keys when using the [Tags] instance.
     */
    val tags: Tags by lazy {
        Tags(
            data = data.tagsData?.let { Cbor.decode(it) },
            editLock = editLock,
            saveFn = { newData ->
                val data = DocumentData(
                    provisioned = data.provisioned,
                    created = data.created,
                    displayName = data.displayName,
                    typeDisplayName = data.typeDisplayName,
                    cardArt = data.cardArt,
                    issuerLogo = data.issuerLogo,
                    authorizationData = data.authorizationData,
                    appData = data.appData,
                    mpzPassId = data.mpzPassId,
                    mpzPassVersion = data.mpzPassVersion,
                    mpzPassMetadata = data.mpzPassMetadata,
                    readerIdentifiers = data.readerIdentifiers,
                    metadata = data.metadata,
                    tagsData = if (newData.asMap.isEmpty()) {
                        null
                    } else {
                        Cbor.encode(newData)
                    },
                    openID4VCIClaimDescriptions = data.openID4VCIClaimDescriptions,
                    portraitEquivalenceData = data.portraitEquivalenceData,
                    mpzPassSignerCertChain = data.mpzPassSignerCertChain,
                )
                // Emit events only if something actually changed.
                if (data != this.data) {
                    val blob = data.toCbor()
                    this.data = data
                    store.getDocumentTable().update(identifier, blob)
                    return@Tags {
                        store.emitOnDocumentChanged(identifier)
                    }
                } else {
                    return@Tags null
                }
            }
        )
    }

    /** Clear cached credentials; only used for testing */
    internal suspend fun deleteCache() = lock.withLock {
        credentialCache.clear()
    }

    /**
     * Returns the list of identifiers for all credentials for this document.
     *
     * @return list of credential identifiers for this document.
     */
    suspend fun getCredentialIdentifiers(): List<String> {
        return Credential.enumerate(this)
    }

    /**
     * Returns the list of all credentials for this document.
     *
     * @return list of all [Credential]s for this document.
     */
    suspend fun getCredentials(): List<Credential> {
        return lock.withLock {
            if (!allCredentialsLoaded) {
                for (credentialIdentifier in getCredentialIdentifiers()) {
                    lookupCredentialNoLock(credentialIdentifier)
                }
                allCredentialsLoaded = true
            }
            credentialCache.values.toList()
        }
    }

    /**
     * Returns the credential with the given identifier.
     *
     * @param credentialIdentifier the identifier of the credential to look up.
     * @return the [Credential] with [credentialIdentifier], or `null` if not found.
     */
    suspend fun lookupCredential(credentialIdentifier: String): Credential? {
        return lock.withLock {
            lookupCredentialNoLock(credentialIdentifier)
        }
    }

    private suspend fun lookupCredentialNoLock(credentialIdentifier: String): Credential? {
        check(lock.isLocked)
        return credentialCache.getOrPut(credentialIdentifier) {
            store.credentialLoader.loadCredential(this, credentialIdentifier)
                ?: return null
        }
    }

    // Called from Credential.addToDocument, init block is executed behind identity
    // cache lock before attempting to add to the cache.
    internal suspend fun addCredential(
        newCredential: Credential,
        init: suspend ()-> Unit
    ) {
        lock.withLock {
            init()
            check(!credentialCache.containsKey(newCredential.identifier))
            credentialCache[newCredential.identifier] = newCredential
        }
        store.emitOnDocumentChanged(identifier)
    }

    /**
     * Returns the list of all pending credentials.
     *
     * @return list of all pending (uncertified) [Credential]s for this document.
     */
    suspend fun getPendingCredentials(): List<Credential> {
        return getCredentials().filter { !it.isCertified }
    }

    /**
     * Returns the list of all pending credentials for the given domain.
     *
     * @param domain the domain to filter credentials by.
     * @return list of all pending (uncertified) [Credential]s in [domain].
     */
    suspend fun getPendingCredentialsForDomain(domain: String): List<Credential> {
        return getCredentials().filter { !it.isCertified && it.domain == domain }
    }

    /**
     * Returns the credential which is a replacement for the credential with the given
     * [credentialIdentifier].
     *
     * @param credentialIdentifier the identifier of the credential being replaced.
     * @return the replacement [Credential] for [credentialIdentifier], or `null` if none exists.
     */
    suspend fun getReplacementCredentialFor(credentialIdentifier: String): Credential? {
        return getCredentials().firstOrNull { it.replacementForIdentifier == credentialIdentifier }
    }

    /**
     * Returns all certified credentials.
     *
     * @return list of all certified [Credential]s for this document.
     */
    suspend fun getCertifiedCredentials(): List<Credential> {
        return getCredentials().filter { it.isCertified }
    }

    /**
     * Returns all certified credentials for the given domain.
     *
     * @param domain the domain to filter credentials by.
     * @return list of all certified [Credential]s in [domain].
     */
    suspend fun getCertifiedCredentialsForDomain(domain: String): List<Credential> {
        return getCredentials().filter { it.isCertified && it.domain == domain }
    }

    // Called from DocumentStore.deleteDocument
    internal suspend fun deleteDocument() {
        deleted = true
        for (credential in getCredentials()) {
            credential.clearCredential()
        }
        Credential.deleteAllFromStorage(this)
        val documentTable = store.getDocumentTable()
        lock.withLock {
            credentialCache.clear()
            documentTable.delete(identifier)
        }
    }

    /**
     * Deletes the credential with the given identifier.
     *
     * @param credentialIdentifier the identifier of the credential to delete.
     */
    suspend fun deleteCredential(credentialIdentifier: String) {
        lookupCredential(credentialIdentifier)?.let { credential ->
            lock.withLock {
                credential.deleteCredential()
                credentialCache.remove(credential.identifier)
            }
            store.emitOnDocumentChanged(identifier)
        }
        getReplacementCredentialFor(credentialIdentifier)?.replacementForDeleted()
    }

    /**
     * Finds a suitable certified credential to use.
     *
     * @param domain The domain to pick the credential from.
     * @param now Pass current time to ensure that the selected slot's validity period or
     * `null` to not consider validity times.
     * @return A credential in the domain or `null` if none was found.
     */
    suspend fun findCredential(
        domain: String,
        now: Instant?,
    ): Credential? {
        var candidate: Credential? = null
        getCredentials().filter {
            it.isCertified && it.domain == domain && (
                    now == null || (now >= it.validFrom && now <= it.validUntil)
                    )
        }.forEach { credential ->
            // If we already have a candidate, prefer this one if its usage count is lower
            candidate?.let { candidateCredential ->
                if (credential.usageCount < candidateCredential.usageCount) {
                    candidate = credential
                }
            } ?: run {
                candidate = credential
            }

        }
        return candidate
    }

    /**
     * Goes through all credentials and deletes the ones which are invalidated.
     */
    suspend fun deleteInvalidatedCredentials() {
        for (pendingCredential in getCredentials()) {
            deleteCredentialIfInvalidated(pendingCredential)
        }
    }

    private suspend fun deleteCredentialIfInvalidated(credential: Credential) {
        try {
            if (credential.isInvalidated()) {
                Logger.d(TAG, "Deleting invalidated credential ${credential.identifier}")
                deleteCredential(credential.identifier)
            }
        } catch (err: IllegalArgumentException) {
            // TODO: watch this and figure out what causes this state (race condition?)
            // Once we are in this state, there is no other good way to recover. It is important
            // that secure area implementations do not use IllegalArgumentException for transient
            // errors (like server connections).
            Logger.e(TAG, "Error accessing credential ${credential.identifier}, deleting it", err)
            deleteCredential(credential.identifier)
        }
    }

    /**
     * Returns whether a usable credential exists at a given point in time.
     *
     * @param at the point in time to check for.
     * @return `true` if a usable credential exists for the given time, `false` otherwise.
     */
    suspend fun hasUsableCredential(at: Instant = Clock.System.now()): Boolean {
        val credentials = getCertifiedCredentials()
        if (credentials.isEmpty()) {
            return false
        }
        for (credential in credentials) {
            if (at >= credential.validFrom && at < credential.validUntil) {
                return true
            }
        }
        return false
    }

    /**
     * Result returned by [countUsableCredentials].
     *
     * @property numCredentials total number of certified credentials associated with the document.
     * @property numCredentialsAvailable number of certified credentials valid at the checked time
     *   with zero usages (`usageCount == 0`).
     */
    data class UsableCredentialResult(
        val numCredentials: Int,
        val numCredentialsAvailable: Int
    )

    /**
     * Counts total certified credentials and those usable (valid and unused) at a given point in time.
     *
     * @param at the point in time to check validity against.
     * @return a [UsableCredentialResult] containing the total certified credential count and the count
     *   of usable credentials at [at].
     */
    suspend fun countUsableCredentials(at: Instant = Clock.System.now()): UsableCredentialResult {
        val credentials = getCertifiedCredentials()
        if (credentials.isEmpty()) {
            return UsableCredentialResult(0, 0)
        }
        var numCredentials = 0
        var numCredentialsAvailable = 0
        for (credential in credentials) {
            numCredentials++
            val validFrom = credential.validFrom
            val validUntil = credential.validUntil
            if (at >= validFrom && at < validUntil) {
                if (credential.usageCount == 0) {
                    numCredentialsAvailable++
                }
            }
        }
        return UsableCredentialResult(numCredentials, numCredentialsAvailable)
    }

    /**
     * Edits this document's properties and metadata using an [Editor], persisting changes to
     * storage and emitting a change event if modified.
     *
     * @param editAction a suspending block invoked on an [Editor] to update document fields.
     */
    suspend fun edit(editAction: suspend Editor.() -> Unit) {
        var emitChanged = false
        editLock.withLock {
            val editor = Editor(
                provisioned = data.provisioned,
                created = data.created,
                displayName = data.displayName,
                typeDisplayName = data.typeDisplayName,
                cardArt = data.cardArt,
                issuerLogo = data.issuerLogo,
                authorizationData = data.authorizationData,
                appData = data.appData,
                mpzPassId = data.mpzPassId,
                mpzPassVersion = data.mpzPassVersion,
                mpzPassMetadata = data.mpzPassMetadata,
                readerIdentifiers = data.readerIdentifiers ?: emptyList(),
                metadata = metadata,
                tags = Tags.Editor(this@Document.tags._tags),
                openID4VCIClaimDescriptions = openID4VCIClaimDescriptions,
                portraitEquivalenceData = data.portraitEquivalenceData,
                mpzPassSignerCertChain = data.mpzPassSignerCertChain?.let {
                    X509CertChain.fromDataItem(Cbor.decode(it))
                },
            )
            editAction.invoke(editor)
            val newTagsData = if (editor.tags.tags.isEmpty()) {
                null
            } else {
                buildCborMap {
                    this@Document.tags._tags.forEach { (key, value) -> put(key, value) }
                }
            }
            val data = DocumentData(
                provisioned = editor.provisioned,
                created = editor.created,
                displayName = editor.displayName,
                typeDisplayName = editor.typeDisplayName,
                cardArt = editor.cardArt,
                issuerLogo = editor.issuerLogo,
                authorizationData = editor.authorizationData,
                appData = editor.appData,
                mpzPassId = editor.mpzPassId,
                mpzPassVersion = editor.mpzPassVersion,
                mpzPassMetadata = editor.mpzPassMetadata,
                readerIdentifiers = editor.readerIdentifiers.ifEmpty { null },
                metadata = editor.metadata?.serialize(),
                tagsData = newTagsData?.let { Cbor.encode(it) },
                openID4VCIClaimDescriptions = editor.openID4VCIClaimDescriptions.ifEmpty { null }?.encodeToCbor(),
                portraitEquivalenceData = editor.portraitEquivalenceData,
                mpzPassSignerCertChain = editor.mpzPassSignerCertChain?.let {
                    Cbor.encode(it.toDataItem())
                },
            )
            // Emit events only if something actually changed.
            if (data != this.data) {
                val blob = data.toCbor()
                metadata = editor.metadata
                this.data = data
                this@Document.tags._tags = editor.tags.tags
                store.getDocumentTable().update(identifier, blob)
                emitChanged = true
            }
        }
        if (emitChanged) {
            store.emitOnDocumentChanged(identifier)
        }
    }

    /**
     * An interface to edit [Document] metadata
     *
     * @property provisioned Whether the document is provisioned, i.e. issuer is ready to provide credentials.
     * @property created The time the document was created.
     * @property displayName User-facing name of this specific [Document] instance, e.g. "John's Passport".
     * @property typeDisplayName User-facing name of this document type, e.g. "Utopia Passport".
     * @property cardArt An image that represents this document to the user in the UI.
     * @property issuerLogo An image that represents the issuer of the document in the UI.
     * @property authorizationData Saved authorization data to refresh credentials, possibly without requiring user to re-authorize.
     * @property appData Application-specific data.
     * @property mpzPassId The unique identifier if this document is imported from a [org.multipaz.mpzpass.MpzPass].
     * @property mpzPassVersion The version if this document is imported from a [org.multipaz.mpzpass.MpzPass].
     * @property mpzPassMetadata Metadata for claims if this document is imported from a [org.multipaz.mpzpass.MpzPass].
     * @property readerIdentifiers A list of reader identifiers for reader authentication.
     * @property metadata A [AbstractDocumentMetadata] for storing application-specific data.
     * @property tags A [Tags] for storing application-specific data.
     * @property openID4VCIClaimDescriptions Descriptions of the claims in the document as provided by the issuer
     *  in its OpenID4VCI metadata.
     * @property portraitEquivalenceData The portrait equivalence data for this document, if any.
     * @property mpzPassSignerCertChain The issuer certificate chain if imported from a signed
     *  [org.multipaz.mpzpass.MpzPass].
     */
    class Editor internal constructor(
        var provisioned: Boolean,
        var created: Instant,
        var displayName: String?,
        var typeDisplayName: String?,
        var cardArt: ByteString?,
        var issuerLogo: ByteString?,
        var authorizationData: ByteString?,
        var appData: ByteString?,
        var mpzPassId: String?,
        var mpzPassVersion: Long?,
        var mpzPassMetadata: MpzPassMetadata? = null,
        var readerIdentifiers: List<ByteString> = emptyList(),
        var metadata: AbstractDocumentMetadata?,
        val tags: Tags.Editor,
        var openID4VCIClaimDescriptions: List<OpenID4VCIClaimDescription> = emptyList(),
        var portraitEquivalenceData: MdocPortraitEquivalenceData?,
        var mpzPassSignerCertChain: X509CertChain? = null,
    )

    /**
     * Defines default document order: by [Document.created], then by [Document.identifier].
     */
    object Comparator: kotlin.Comparator<Document> {
        override fun compare(a: Document, b: Document): Int {
            val creation = a.created.compareTo(b.created)
            if (creation != 0) {
                return creation
            }
            return a.identifier.compareTo(b.identifier)
        }
    }

    companion object {
        private const val TAG = "Document"

        /**
         * Migration function to update to 0.97.0.
         */
        var customSchema0_97_0_MigrationFn:
                ((documentId: String, data: ByteString) -> ByteString)? = null

        /**
         * The default [StorageTableSpec] to use for [Document].
         */
        val defaultTableSpec = object: StorageTableSpec(
            name = "Documents",
            supportPartitions = false,
            supportExpiration = false,
            schemaVersion = 1
        ) {
            override suspend fun schemaUpgrade(oldTable: BaseStorageTable) {
                var version = oldTable.spec.schemaVersion
                // Keep all version upgrades basically forever, so that we can upgrade even from
                // the oldest used schema.
                if (version == 0L) {
                    version = upgradeSchema0To1(oldTable)
                }
                // Add future schema version upgrades here
                if (version != schemaVersion) {
                    throw IllegalStateException("Unexpected schema version $version")
                }
            }

            private suspend fun upgradeSchema0To1(table: BaseStorageTable): Long {
                val customFn = customSchema0_97_0_MigrationFn
                Logger.i(TAG, "Upgrading Documents table schema version from 0 to 1...")
                if (customFn != null) {
                    Logger.i(TAG, "Using custom migration function")
                    for (documentId in table.enumerate()) {
                        val data = table.get(documentId)
                        if (data == null) {
                            Logger.e(TAG, "Error reading document '$documentId'")
                            table.delete(documentId) // just in case
                        } else {
                            table.update(
                                key = documentId,
                                data = customFn.invoke(documentId, data)
                            )
                        }
                    }
                } else {
                    val now = Clock.System.now()
                    for (documentId in table.enumerate()) {
                        // We want to be very defensive here
                        val data = table.get(documentId)
                        val newData = if (data == null) {
                            Logger.e(TAG, "Error reading document '$documentId'")
                            // keep the document as not provisioned; this will have to be handled by
                            // the app (e.g. consult credentials, delete document,
                            // update metadata from the server, etc.)
                            DocumentData(provisioned = false, created = now)
                        } else {
                            try {
                                // This corresponds to default DocumentMetadata serialization in schema
                                // version 0. Apps might have used their own serialization, in that case
                                // we will be out of luck here.
                                val existing = SchemaV0DocumentData.fromCbor(data)
                                DocumentData(
                                    provisioned = existing.provisioned,
                                    created = now,
                                    displayName = existing.displayName,
                                    typeDisplayName = existing.typeDisplayName,
                                    cardArt = existing.cardArt,
                                    issuerLogo = existing.issuerLogo,
                                    authorizationData = existing.authorizationData,
                                    metadata = existing.other
                                )
                            } catch (err: Exception) {
                                if (err is CancellationException) throw err
                                Logger.e(TAG, "Error parsing document '$documentId'", err)
                                // keep the document as not provisioned; this will have to be handled by
                                // the app (e.g. consult credentials, delete document,
                                // update metadata from the server, etc.) Keep existing data in other.
                                DocumentData(provisioned = false, created = now, metadata = data)
                            }
                        }
                        try {
                            table.update(documentId, newData.toCbor())
                        } catch (err: Exception) {
                            if (err is CancellationException) throw err
                            Logger.e(TAG, "Error writing document '$documentId'", err)
                            table.delete(documentId)
                        }
                    }
                }
                Logger.i(TAG, "Upgraded Documents table schema version from 0 to 1")
                return 1L
            }
        }
    }
}