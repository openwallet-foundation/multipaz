package org.multipaz.compose.document

import androidx.compose.ui.graphics.ImageBitmap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.onSubscription
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborMap
import org.multipaz.compose.branding.Branding
import org.multipaz.compose.cards.CardBadge
import org.multipaz.compose.decodeImage
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.document.Document
import org.multipaz.document.DocumentAdded
import org.multipaz.document.DocumentBadge
import org.multipaz.document.DocumentCredentialUsageUpdated
import org.multipaz.document.DocumentDeleted
import org.multipaz.document.DocumentEvent
import org.multipaz.document.DocumentStore
import org.multipaz.document.DocumentUpdated
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.util.Logger
import org.multipaz.util.LruCache

private const val TAG = "DocumentModel"

private data class DocumentModelStorageData(
    var sortingOrder: Map<String, Int> = emptyMap()
) {
    fun toDataItem(): DataItem {
        return buildCborMap {
            putCborMap("documentOrder") {
                for((key, value) in sortingOrder) {
                    put(key, value)
                }
            }
        }
    }

    companion object {
        fun fromDataItem(dataItem: DataItem): DocumentModelStorageData {
            var sortingOrder = emptyMap<String, Int>()
            try {
                if (dataItem.hasKey("documentOrder")) {
                    sortingOrder = dataItem["documentOrder"].asMap.map { (key, value) ->
                        key.asTstr to value.asNumber.toInt()
                    }.toMap()
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.e(TAG, "Error decoding sortingOrder", e)
            }
            return DocumentModelStorageData(sortingOrder)
        }
    }
}

/**
 * Model that loads documents from a [DocumentStore] and keeps them updated.
 *
 * This model exposes a [StateFlow] of all documents as [DocumentInfo]
 * and listens to live updates from the store. If a [Document] has no card art the model
 * creates a default card art using [Branding.renderFallbackCardArt]. The model also
 * maintains a persistent order of documents and applications can call e.g.
 * [setDocumentPosition] to change the order.
 *
 * Use [DocumentModel.create] to create an instance.
 */
class DocumentModel private constructor(
    private val documentStore: DocumentStore,
    private val documentTypeRepository: DocumentTypeRepository?,
    private val documentOrderKey: String = "org.multipaz.DocumentModel.orderingKey",
    private val badgeFunction: suspend (document: Document) -> List<DocumentBadge>,
) : AutoCloseable {
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val updateMutex = Mutex()
    private val _documentInfos = MutableStateFlow<List<DocumentInfo>>(emptyList())
    private lateinit var storageData: DocumentModelStorageData

    /**
     * Cancels live event collection for this [DocumentModel].
     */
    override fun close() {
        scope.cancel()
    }

    /**
     * A list of [DocumentInfo] for the documents in [documentStore].
     */
    val documentInfos: StateFlow<List<DocumentInfo>> = _documentInfos.asStateFlow()

    private suspend fun initialize() {
        storageData = documentStore.getTags().get<ByteString>(documentOrderKey)?.let {
            DocumentModelStorageData.fromDataItem(Cbor.decode(it))
        } ?: DocumentModelStorageData()

        updateMutex.withLock {
            val subscribed = CompletableDeferred<Unit>()
            // Subscribe before listing documents so events emitted right after create() or during
            // initial loading are buffered by eventFlow instead of being dropped.
            val eventJob = documentStore.eventFlow
                .onSubscription { subscribed.complete(Unit) }
                .onEach { event ->
                    updateMutex.withLock {
                        updateDocumentInfo(event = event)
                    }
                }
                .launchIn(scope)
            eventJob.invokeOnCompletion { cause ->
                if (!subscribed.isCompleted) {
                    subscribed.completeExceptionally(
                        cause ?: CancellationException("DocumentModel event collector terminated before subscribing")
                    )
                }
            }
            subscribed.await()

            val docIds = documentStore.listDocumentIds()
            docIds.forEach { documentId ->
                updateDocumentInfo(documentId, DocumentAdded(documentId))
            }
        }
    }

    private suspend fun updateDocumentInfo(
        documentId: String? = null,
        event: DocumentEvent? = null,
    ) {
        val id = event?.documentId ?: documentId ?: return
        when (event) {
            is DocumentAdded -> {
                documentStore.lookupDocument(id)?.let { document ->
                    val newDocumentInfo = document.toDocumentInfo()
                    _documentInfos.update { current ->
                        current
                            .toMutableList()
                            .apply {
                                removeAll { it.document.identifier == id }
                                add(newDocumentInfo)
                            }.sorted()
                    }
                }
            }
            is DocumentDeleted -> {
                _documentInfos.update { current ->
                    current
                        .toMutableList()
                        .apply {
                            find { documentInfo -> documentInfo.document.identifier == id }?.let {
                                remove(it)
                            }
                        }.sorted()
                }
            }
            is DocumentUpdated -> {
                documentStore.lookupDocument(id)?.let { document ->
                    val existingDocumentInfo =
                        _documentInfos.value.find { documentInfo -> documentInfo.document.identifier == id }
                    if (existingDocumentInfo == null) {
                        Logger.w(TAG, "Didn't find DocumentInfo for document with id $id")
                    } else {
                        try {
                            val newDocumentInfo = document.toDocumentInfo()
                            if (newDocumentInfo != existingDocumentInfo) {
                                _documentInfos.update { current ->
                                    current
                                        .toMutableList()
                                        .apply {
                                            removeAll { it.document.identifier == id }
                                            add(newDocumentInfo)
                                        }.sorted()
                                }
                            } else {
                                Logger.w(TAG, "DocumentInfo for document with id $id didn't change")
                            }
                        } catch (e: Exception) {
                            if (e is CancellationException) throw e
                            Logger.w(TAG, "Error generating DocumentInfo", e)
                        }
                    }
                }
            }
            is DocumentCredentialUsageUpdated -> {
                documentStore.lookupDocument(id)?.let { document ->
                    try {
                        val newBadges = badgeFunction(document).map { docBadge ->
                            CardBadge.fromDocumentBadge(docBadge)
                        }
                        _documentInfos.update { current ->
                            val existingIndex = current.indexOfFirst { it.document.identifier == id }
                            if (existingIndex < 0) {
                                current
                            } else {
                                val existing = current[existingIndex]
                                if (existing.badges == newBadges) {
                                    current
                                } else {
                                    current.toMutableList().apply {
                                        this[existingIndex] = existing.copy(badges = newBadges)
                                    }
                                }
                            }
                        }
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        Logger.w(TAG, "Error updating badges for DocumentInfo", e)
                    }
                }
            }
            null -> {}
        }
    }

    /**
     * The list of document IDs in their current display order.
     */
    val documentOrder: List<String>
        get() = _documentInfos.value.map { it.document.identifier }

    private fun List<DocumentInfo>.sorted(): List<DocumentInfo> {
        return this.sortedWith { a, b ->
            val sa = storageData.sortingOrder[a.document.identifier]
            val sb = storageData.sortingOrder[b.document.identifier]
            if (sa != null && sb != null) {
                if (sa != sb) {
                    return@sortedWith sa.compareTo(sb)
                }
            } else if (sa != null) {
                return@sortedWith -1
            } else if (sb != null) {
                return@sortedWith 1
            }
            return@sortedWith a.document.created.compareTo(b.document.created)
        }
    }

    /**
     * Sets the ordering of documents in the model.
     *
     * Any documents in the store that are not included in [documentOrder] will be placed
     * after the specified documents, maintaining their relative order.
     *
     * @param documentOrder the list of document IDs in the desired order.
     */
    suspend fun setDocumentOrder(documentOrder: List<String>) {
        updateMutex.withLock {
            setDocumentOrderLocked(documentOrder)
        }
    }

    private suspend fun setDocumentOrderLocked(documentOrder: List<String>) {
        val newOrder = mutableListOf<String>()
        val seen = mutableSetOf<String>()
        for (id in documentOrder) {
            if (seen.add(id)) {
                newOrder.add(id)
            }
        }
        for (docInfo in _documentInfos.value) {
            if (seen.add(docInfo.document.identifier)) {
                newOrder.add(docInfo.document.identifier)
            }
        }
        val sortingOrder = newOrder.mapIndexed { index, id -> id to index }.toMap()
        storageData.sortingOrder = sortingOrder
        documentStore.getTags().edit {
            set(documentOrderKey, Cbor.encode(storageData.toDataItem()))
        }
        _documentInfos.value = _documentInfos.value.sorted()
    }

    /**
     * Sets the position of a document.
     *
     * @param documentInfo the [DocumentInfo] to set the position for.
     * @param position the new position, zero-based.
     * @throws IllegalArgumentException if [documentInfo] doesn't exist in the model or if [position]
     *   exceeds the number of documents in the store.
     */
    suspend fun setDocumentPosition(
        documentInfo: DocumentInfo,
        position: Int
    ) {
        updateMutex.withLock {
            val currentOrder = documentOrder.toMutableList()
            val id = documentInfo.document.identifier
            if (!currentOrder.remove(id)) {
                throw IllegalArgumentException("Passed in documentInfo is not in list")
            }
            if (position < 0 || position > currentOrder.size) {
                throw IllegalArgumentException("Position $position is out of range 0..${currentOrder.size}")
            }
            currentOrder.add(position, id)
            setDocumentOrderLocked(currentOrder)
        }
    }

    // Use a simple LRU cache to avoid decoding the same cardArt over and over again
    private val cardArtCache = LruCache<ByteString, ImageBitmap>(5)

    private suspend fun Document.toDocumentInfo(): DocumentInfo {
        cardArt?.let { cardArtBytes ->
            val imageSha256 = Crypto.digest(Algorithm.SHA256, cardArtBytes)
            var cardArt = cardArtCache.get(imageSha256)
            if (cardArt == null) {
                cardArt = decodeImage(cardArtBytes)
                cardArtCache.put(imageSha256, cardArt)
            }
            return DocumentInfo(
                document = this,
                cardArt = cardArt,
                badges = badgeFunction(this).map { docBadge -> CardBadge.fromDocumentBadge(docBadge) },
                credentialInfos = buildCredentialInfos(documentTypeRepository)
            )
        }
        return DocumentInfo(
            document = this,
            cardArt = Branding.Current.value.renderFallbackCardArt(this),
            badges = badgeFunction(this).map { docBadge -> CardBadge.fromDocumentBadge(docBadge) },
            credentialInfos = buildCredentialInfos(documentTypeRepository)
        )
    }

    companion object {
        /**
         * Creates a [DocumentModel] instance.
         *
         * @param documentStore the [DocumentStore] which manages [Document] and [Credential] instances.
         * @param documentTypeRepository a [DocumentTypeRepository] with information about document types or `null`.
         * @param documentOrderKey the name of the key to use for storing the document order in the [Tags] object
         *   associated with  [documentStore].
         * @param badgeFunction a function that takes a [Document] and returns a list of badges to show.
         * @return an initialized [DocumentModel] instance.
         */
        suspend fun create(
            documentStore: DocumentStore,
            documentTypeRepository: DocumentTypeRepository?,
            documentOrderKey: String = "org.multipaz.DocumentModel.orderingKey",
            badgeFunction: suspend (document: Document) -> List<DocumentBadge> = { emptyList() }
        ): DocumentModel {
            val documentModel = DocumentModel(
                documentStore = documentStore,
                documentTypeRepository = documentTypeRepository,
                documentOrderKey = documentOrderKey,
                badgeFunction = badgeFunction
            )
            try {
                documentModel.initialize()
            } catch (e: Throwable) {
                documentModel.close()
                throw e
            }
            return documentModel
        }

        private suspend fun Document.buildCredentialInfos(
            documentTypeRepository: DocumentTypeRepository?
        ): List<CredentialInfo> {
            return getCredentials().map { credential ->
                val keyInfo = if (credential is SecureAreaBoundCredential) {
                    credential.secureArea.getKeyInfo(credential.alias)
                } else {
                    null
                }
                val keyInvalidated = if (credential is SecureAreaBoundCredential) {
                    credential.secureArea.getKeyInvalidated(credential.alias)
                } else {
                    false
                }
                val claims = if (credential.isCertified) {
                    try {
                        credential.getClaims(documentTypeRepository)
                    } catch (err: IllegalStateException) {
                        Logger.e(TAG,
                            "Error reading claims: '${identifier}.${credential.identifier}'", err)
                        emptyList()
                    }
                } else {
                    emptyList()
                }
                CredentialInfo(
                    credential = credential,
                    claims = claims,
                    keyInfo = keyInfo,
                    keyInvalidated = keyInvalidated
                )
            }
        }
    }
}

