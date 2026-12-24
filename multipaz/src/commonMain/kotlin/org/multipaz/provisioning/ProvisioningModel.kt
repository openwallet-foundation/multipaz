package org.multipaz.provisioning

import io.ktor.client.HttpClient
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.document.Document
import org.multipaz.eventlogger.EventLogger
import org.multipaz.eventlogger.EventProvisioning
import org.multipaz.eventlogger.EventProvisioningCredentialData
import org.multipaz.eventlogger.EventProvisioningIssuerDataOpenID4VCI
import org.multipaz.prompt.PromptModel
import org.multipaz.provisioning.openid4vci.OpenID4VCI
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackend
import org.multipaz.provisioning.openid4vci.OpenID4VCIClientPreferences
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.rpc.handler.RpcAuthClientSession
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaProvider
import org.multipaz.util.Logger
import org.multipaz.webtoken.buildJwt
import kotlin.concurrent.Volatile
import kotlin.coroutines.CoroutineContext
import kotlin.reflect.KClass
import kotlin.reflect.safeCast
import kotlin.time.Clock
import kotlin.time.Duration.Companion.seconds

private const val TAG = "ProvisioningModel"

// How long cleanup after a failed session waits on the issuer or the document store before moving on.
private val BEST_EFFORT_TIMEOUT = 5.seconds

/**
 * This model supports UX/UI flow for provisioning of credentials.
 *
 * Only a single provisioning session per model object can be active at any time.
 *
 * @param documentProvisioningHandler object that manages document and credential creation,
 *  e.g. [DocumentProvisioningHandler].
 * @param httpClient HTTP client used to communicate to the provisioning server, it MUST NOT
 *  handle redirects automatically
 * @param promptModel [PromptModel] that is used to show prompts to generate proof-of-possession for
 *  credential keys
 * @param authorizationSecureArea secure area that is used to store session authorization keys
 *  during provisioning; when credentials are refreshed, it is important that the [SecureArea]
 *  used during refresh is the same that was used during the initial provisioning
 * @param eventLogger an [EventLogger] for logging events or `null`.
 */
class ProvisioningModel(
    private val documentProvisioningHandler: AbstractDocumentProvisioningHandler,
    private val httpClient: HttpClient,
    private val promptModel: PromptModel,
    private val authorizationSecureArea: SecureArea,
    private val eventLogger: EventLogger? = null
) {
    private var mutableState = MutableStateFlow<State>(Idle)
    private var mutableMetadata = MutableStateFlow<ProvisioningMetadata?>(null)

    /** State of the model */
    val state: StateFlow<State> get() = mutableState.asStateFlow()

    /** Issuer and credential metadata for the credential being provisioned (if any) */
    val metadata: StateFlow<ProvisioningMetadata?> get() = mutableMetadata.asStateFlow()

    private val authorizationResponseChannel = Channel<AuthorizationResponse>()

    private var job: Job? = null
    @Volatile
    private var userCancelled = false

    /** Whether a provisioning job is currently active. */
    val isActive: Boolean get() = job?.isActive ?: false

    private var targetDocument: Document? = null

    /**
     * Launch provisioning session to provision credentials to a new [Document] using
     * OpenID4VCI protocol.
     *
     * @param offerUri credential offer (formatted as URI with custom protocol name)
     * @param clientPreferences configuration parameters for OpenID4VCI client
     * @param backend interface to the wallet back-end service
     * @param appData optional application-specific data to store with the document
     * @param origin verified caller origin from a trusted platform mechanism (such as the W3C
     *   Digital Credentials API), or `null` for untrusted sources (such as QR codes or deep
     *   links). Out-of-spec inline `credential_issuer_metadata` and `authorization_server_metadata`
     *   in the offer are only used when [origin] matches the issuer / authorization server origin
     *   and are never written to the shared issuer metadata cache; otherwise standard `.well-known`
     *   discovery is performed.
     * @return deferred [Document] value
     */
    fun launchOpenID4VCIProvisioning(
        offerUri: String,
        clientPreferences: OpenID4VCIClientPreferences,
        backend: OpenID4VCIBackend,
        appData: ByteString? = null,
        origin: String? = null,
    ): Deferred<Document> =
        launch(
            coroutineContext = createCoroutineContext(clientPreferences, backend),
            appData = appData
        ) {
            targetDocument = null
            OpenID4VCI.createClientFromOffer(offerUri, clientPreferences, origin)
        }

    /**
     * Launch provisioning session to provision credentials to a new [Document] using
     * OpenID4VCI protocol.
     *
     * @param issuerUrl issuer server URL
     * @param credentialId credential configuration id
     * @param clientPreferences configuration parameters for OpenID4VCI client
     * @param backend interface to the wallet back-end service
     * @param appData optional application-specific data to store with the document
     * @return deferred [Document] value
     */
    fun launchOpenID4VCIProvisioning(
        issuerUrl: String,
        credentialId: String,
        clientPreferences: OpenID4VCIClientPreferences,
        backend: OpenID4VCIBackend,
        appData: ByteString? = null,
    ): Deferred<Document> =
        launch(
            coroutineContext = createCoroutineContext(clientPreferences, backend),
            appData = appData
        ) {
            targetDocument = null
            OpenID4VCI.createClientCredentialId(issuerUrl, credentialId, clientPreferences)
        }

    /**
     * Launch provisioning session to provision additional credentials to an existing [Document].
     *
     * @param document [Document] where credentials should be provisioned
     * @param authorizationData authorization data from a previous provisioning session (see
     *  [DocumentProvisioningHandler.AbstractDocumentMetadataHandler.updateDocumentMetadata]
     *  `authorizationData` parameter)
     * @param clientPreferences configuration parameters for OpenID4VCI client
     * @param backend interface to the wallet back-end service
     * @return deferred [Document] value, resolved when credentials are provisioned
     */
    fun launchOpenID4VCIRefreshCredentials(
        document: Document,
        authorizationData: ByteString,
        clientPreferences: OpenID4VCIClientPreferences,
        backend: OpenID4VCIBackend,
    ): Deferred<Document> =
        launch(createCoroutineContext(clientPreferences, backend)) {
            targetDocument = document
            Provisioning.createClientFromAuthorizationData(authorizationData)
        }

    /**
     * Synchronously requests the provisioning of additional credentials to an existing [Document].
     *
     * Note that this bypasses the model and throws an exception if something goes wrong.
     *
     * It is guaranteed that no network I/O to the issuer will be performed unless there are credentials
     * that actually need to be fetched (as determined by
     * [AbstractDocumentProvisioningHandler.haveCredentialsToRefresh]).
     *
     * @param document [Document] where credentials should be provisioned
     * @param authorizationData authorization data from a previous provisioning session (see
     *  [DocumentProvisioningHandler.AbstractDocumentMetadataHandler.updateDocumentMetadata]
     *  `authorizationData` parameter)
     * @param clientPreferences configuration parameters for OpenID4VCI client
     * @param backend interface to the wallet back-end service
     * @return number of credentials fetched
     * @throws Exception if an error occurred
     */
    @Throws(
        CancellationException::class,
        Exception::class
    )
    suspend fun openID4VCIRefreshCredentials(
        document: Document,
        authorizationData: ByteString,
        clientPreferences: OpenID4VCIClientPreferences,
        backend: OpenID4VCIBackend
    ): Int {
        if (!documentProvisioningHandler.haveCredentialsToRefresh(document)) {
            return 0
        }
        val numCredentialsFetched = CoroutineScope(createCoroutineContext(clientPreferences, backend)).async {
            val provisioningClient = Provisioning.createClientFromAuthorizationData(authorizationData)
            requestCredentials(
                provisioningClient = provisioningClient,
                targetDocument = document,
                sessionAuthorizationData = provisioningClient.getAuthorizationData(),
                documentProvisioningHandler = documentProvisioningHandler,
                eventLogger = eventLogger
            ).second
        }
        return numCredentialsFetched.await()
    }

    /**
     * Launch provisioning session to provision credentials to a new [Document] using
     * given [ProvisioningClient] factory.
     *
     * @param coroutineContext coroutine context to run [ProvisioningClient] in
     * @param document if null, this is an initial provisioning, if not null, provision more
     *  credentials into the given document
     * @param appData optional application-specific data to store with the document (used if [document] is null)
     * @param provisioningClientFactory function that creates [ProvisioningClient]
     * @return deferred [Document] value
     * @throws IllegalStateException if a provisioning job is already active.
     */
    fun launch(
        coroutineContext: CoroutineContext,
        document: Document? = null,
        appData: ByteString? = null,
        provisioningClientFactory: suspend () -> ProvisioningClient
    ): Deferred<Document> {
        if (isActive) {
            throw IllegalStateException("Existing job is active")
        }
        userCancelled = false
        val deferred = CoroutineScope(coroutineContext).async {
            try {
                mutableState.emit(Initial)
                targetDocument = document
                val provisioningClient = provisioningClientFactory.invoke()
                mutableMetadata.emit(provisioningClient.getMetadata())
                val sessionAuthorizationData = provisioningClient.getAuthorizationData()

                var evidenceRequests = provisioningClient.getAuthorizationChallenges()
                while (evidenceRequests.isNotEmpty()) {
                    mutableState.emit(Authorizing(evidenceRequests))
                    val authorizationResponse = authorizationResponseChannel.receive()
                    mutableState.emit(ProcessingAuthorization)
                    provisioningClient.authorize(authorizationResponse)
                    evidenceRequests = provisioningClient.getAuthorizationChallenges()
                }
                mutableMetadata.emit(provisioningClient.getMetadata())
                mutableState.emit(Authorized)

                mutableState.emit(Connected)

                val (document, numCredentialsFetched) = requestCredentials(
                    provisioningClient = provisioningClient,
                    targetDocument = targetDocument,
                    sessionAuthorizationData = sessionAuthorizationData,
                    documentProvisioningHandler = documentProvisioningHandler,
                    appData = appData,
                    eventLogger = eventLogger,
                    cancellationNotificationEvent = {
                        if (userCancelled) CredentialNotificationEvent.DELETED else null
                    },
                    onRequestingCredentials = {
                        mutableState.emit(RequestingCredentials)
                    }
                )

                mutableState.emit(CredentialsIssued(
                    document = document,
                    isNewlyIssued = targetDocument == null,
                    numCredentialsFetched = numCredentialsFetched
                ))

                document
            } catch(err: CancellationException) {
                launch(NonCancellable) {
                    mutableState.emit(Idle)
                    mutableMetadata.emit(null)
                }
                throw err
            } catch (err: Exception) {
                Logger.e(TAG, "Error provisioning", err)
                mutableState.emit(Error(err))
                mutableMetadata.emit(null)
                throw err
            }
        }
        this.job = deferred
        return deferred
    }

    /**
     * Gets metadata for the given issuer.
     *
     * @param issuerUrl issuer identifier (server URL)
     * @param clientPreferences OpenID4VCI client parameters
     * @return metadata that includes all supported credential configurations
     */
    suspend fun getOpenID4VCIIssuerMetadata(
        issuerUrl: String,
        clientPreferences: OpenID4VCIClientPreferences,
    ): ProvisioningMetadata =
        OpenID4VCI.getMetadata(issuerUrl, httpClient, clientPreferences)

    /**
     * Resets the model to [Idle].
     *
     * This is synchronous and waits until the current state is [Idle].
     */
    suspend fun reset() {
        job?.let {
            if (it.isActive) {
                it.cancelAndJoin()
            }
        }
        mutableMetadata.emit(null)
        mutableState.emit(Idle)
    }

    /**
     * Cancel currently-running provisioning session (if any) and sets the state to [Idle].
     *
     * Note: cancellation is asynchronous and is typically not going to happen yet when this
     * function returns.
     */
    fun cancel() {
        job?.let {
            if (it.isActive) {
                userCancelled = true
                it.cancel()
            } else {
                CoroutineScope(Dispatchers.Default).launch {
                    mutableMetadata.emit(null)
                    mutableState.emit(Idle)
                }
            }
        }
    }

    /**
     * Provide [AuthorizationResponse] for one of the challenges in
     * [Authorizing.authorizationChallenges].
     *
     * Provisioning will wait for this method to be called when [state] is [Authorizing].
     *
     * @param response the [AuthorizationResponse] for an active authorization challenge.
     */
    suspend fun provideAuthorizationResponse(response: AuthorizationResponse) {
        authorizationResponseChannel.send(response)
    }

    private fun createCoroutineContext(
        clientPreferences: OpenID4VCIClientPreferences,
        backend: OpenID4VCIBackend
    ) = Dispatchers.Default + promptModel + RpcAuthClientSession() +
            ProvisioningEnvironment(clientPreferences, backend)

    /** Represents model's state */
    sealed class State

    /** Provisioning is not active */
    data object Idle: State()

    /** Provisioning is about to start */
    data object Initial: State()

    /** Connected to the provisioning server */
    data object Connected: State()

    /**
     * Authorizing the user.
     *
     * When in this state, [provideAuthorizationResponse] must be called to authorize user using
     * one of the methods in [authorizationChallenges], provisioning will not progress until
     * that call is made.
     *
     * @param authorizationChallenges holds non-empty list of authorization methods and data
     * necessary to use them.
     */
    data class Authorizing(
        val authorizationChallenges: List<AuthorizationChallenge>
    ): State()

    /** Authorization response is being processed */
    data object ProcessingAuthorization: State()

    /** User was successfully authorized */
    data object Authorized: State()

    /** Credentials are being requested from the provisioning server */
    data object RequestingCredentials: State()

    /**
     * Credentials are issued, provisioning has stopped
     *
     * @param document [Document] to which new credentials belong
     * @param isNewlyIssued if this is a newly issued document (as opposed to refreshed credentials)
     * @param numCredentialsFetched the number of credentials that was fetched.
     */
    data class CredentialsIssued(
        val document: Document,
        val isNewlyIssued: Boolean,
        val numCredentialsFetched: Int
    ): State()

    /**
     * Error occurred when provisioning, provisioning has stopped.
     *
     * @property err the [Throwable] describing the provisioning failure.
     */
    data class Error(
        val err: Throwable
    ): State()

    internal inner class ProvisioningEnvironment(
        val openID4VCIClientPreferences: OpenID4VCIClientPreferences,
        val openid4VciBackend: OpenID4VCIBackend
    ): BackendEnvironment {
        val secureAreaProvider = SecureAreaProvider {
            authorizationSecureArea
        }
        override fun <T : Any> getInterface(clazz: KClass<T>): T? = clazz.safeCast(
            when (clazz) {
                HttpClient::class -> httpClient
                SecureAreaProvider::class -> secureAreaProvider
                OpenID4VCIClientPreferences::class -> openID4VCIClientPreferences
                OpenID4VCIBackend::class -> openid4VciBackend
                else -> null
            }
        )
    }
}

/**
 * Low-level function to request credentials.
 *
 * @param provisioningClient a [ProvisioningClient]
 * @param targetDocument the document to request credentials for or `null`.
 * @param sessionAuthorizationData the authorization data of [provisioningClient] before this session authorized it,
 *  used to tell whether the session changed the authorization data of [targetDocument].
 * @param documentProvisioningHandler a [AbstractDocumentProvisioningHandler].
 * @param appData optional application-specific data to store with the document (used if [targetDocument] is null).
 * @param onRequestingCredentials called when requesting credentials.
 * @return the [Document] (either newly created or [targetDocument] if not null) and how many credentials were fetched.
 */
private suspend fun requestCredentials(
    provisioningClient: ProvisioningClient,
    targetDocument: Document?,
    sessionAuthorizationData: ByteString?,
    documentProvisioningHandler: AbstractDocumentProvisioningHandler,
    appData: ByteString? = null,
    eventLogger: EventLogger?,
    cancellationNotificationEvent: () -> CredentialNotificationEvent? = { null },
    onRequestingCredentials: suspend () -> Unit = {},
): Pair<Document, Int> {
    val issuerMetadata = provisioningClient.getMetadata()
    val credentialConfig = issuerMetadata.credentials.values.first()

    val documentAuthorizationData = provisioningClient.getAuthorizationData()
    val document = targetDocument ?: run {
        documentProvisioningHandler.createDocument(
            credentialConfig,
            issuerMetadata,
            documentAuthorizationData,
            appData
        )
    }

    // The authorization data this session started with or last wrote, used to persist any change to it
    // (e.g. a new authorization, or a refresh token rotated on use) even when no credentials are stored.
    // This is deliberately not read back from the document: another session may have stored newer
    // authorization data in the meantime, and this session must not overwrite it unless it changed its own
    // authorization data.
    var persistedAuthorizationData =
        if (targetDocument == null) documentAuthorizationData else sessionAuthorizationData

    suspend fun commitDocumentUpdate(display: Display?, authorizationData: ByteString?) {
        documentProvisioningHandler.updateDocument(
            document = document,
            display = display,
            documentAuthorizationData = authorizationData
        )
        authorizationData?.let { persistedAuthorizationData = it }
    }

    suspend fun persistAuthorizationDataIfChanged() {
        val authorizationData = provisioningClient.getAuthorizationData()
        if (authorizationData != null && authorizationData != persistedAuthorizationData) {
            commitDocumentUpdate(display = null, authorizationData = authorizationData)
        }
    }

    // Create a number of pending credentials - the ones with keys are sent to the
    // issuer for certification.
    //
    var pendingCredentials: List<Credential> = listOf()
    var numCredentialsFetched = 0
    var notificationPending = false
    var hasCommittedCredentials = false
    val wasProvisioned = targetDocument?.provisioned == true
    try {
        // get the initial set of credentials
        val keyInfo = if (credentialConfig.keyBindingType == KeyBindingType.Keyless) {
            pendingCredentials = documentProvisioningHandler.getPendingKeylessCredentials(
                document = document,
                credentialMetadata = credentialConfig,
                issuerMetadata = issuerMetadata
            )
            // keyless, no need for proofs
            KeyBindingInfo.Keyless
        } else {
            // create keys in the selected secure area and send them to the issuer
            val keyChallenge = provisioningClient.getKeyBindingChallenge()
            val createKeySettings = CreateKeySettings(
                algorithm = when (val type = credentialConfig.keyBindingType) {
                    is KeyBindingType.OpenidProofOfPossession -> type.algorithm
                    is KeyBindingType.Attestation -> type.algorithm
                    else -> throw IllegalStateException()
                },
                nonce = keyChallenge.encodeToByteString(),
                userAuthenticationRequired = true
            )
            pendingCredentials = documentProvisioningHandler.getPendingKeyBoundCredentials(
                document = document,
                credentialMetadata = credentialConfig,
                issuerMetadata = issuerMetadata,
                createKeySettings = createKeySettings
            )

            when (val keyProofType = credentialConfig.keyBindingType) {
                is KeyBindingType.Attestation -> {
                    KeyBindingInfo.Attestation(
                        attestations = pendingCredentials.map {
                            CredentialKeyAttestation(it.identifier, it.getAttestation())
                        }
                    )
                }
                is KeyBindingType.OpenidProofOfPossession -> {
                    val jwtList = pendingCredentials.map {
                        openidProofOfPossession(
                            challenge = keyChallenge,
                            keyProofType = keyProofType,
                            credential = it
                        )
                    }
                    KeyBindingInfo.OpenidProofOfPossession(jwtList)
                }
                else -> throw IllegalStateException()
            }
        }

        if (keyInfo == KeyBindingInfo.Keyless) {
            // For keyless credentials, we can only get a single credential per call
            pendingCredentials.forEach { pendingCredential ->
                onRequestingCredentials()
                notificationPending = true
                val credentials = provisioningClient.obtainCredentials(keyInfo)
                val credentialData = credentials.certifications
                if (credentialData.size != 1) {
                    throw IllegalStateException("Only a single keyless credential is expected to be issued")
                }
                val issuerData = credentialData.first().issuerData
                val validationResult = pendingCredential.validate(issuerData, Clock.System.now())
                for (warning in validationResult.warnings) {
                    Logger.w(TAG, "Validation warning on credential '${pendingCredential.identifier}': ${warning.message}")
                }
                if (validationResult.hasErrors) {
                    for (error in validationResult.errors) {
                        Logger.e(
                            TAG,
                            "Validation error on credential '${pendingCredential.identifier}': ${error.message}"
                        )
                    }
                    throw IllegalStateException(
                        "Credential '${pendingCredential.identifier}' failed validation: " +
                            validationResult.errors.joinToString("; ") { it.message }
                    )
                }
                pendingCredential.certify(issuerData)
                pendingCredentials = pendingCredentials.filter { it != pendingCredential }

                if (wasProvisioned) {
                    notificationPending = false
                    notifyCredentialResultBestEffort(
                        provisioningClient,
                        CredentialNotificationEvent.ACCEPTED
                    )
                }
                commitDocumentUpdate(
                    display = credentials.display,
                    authorizationData = provisioningClient.getAuthorizationData()
                )
                hasCommittedCredentials = true
                notificationPending = false
                if (!wasProvisioned) {
                    notifyCredentialResultBestEffort(
                        provisioningClient,
                        CredentialNotificationEvent.ACCEPTED
                    )
                }

                eventLogger?.addEvent(
                    EventProvisioning(
                        issuerData = EventProvisioningIssuerDataOpenID4VCI(
                            display = issuerMetadata.display,
                            url = issuerMetadata.url,
                            credentialId = credentialData.first().credentialId
                        ),
                        initialProvisioning = (targetDocument == null),
                        documentId = document.identifier,
                        documentName = document.displayName,
                        display = credentials.display,
                        credentialsFetched = mapOf(
                            pendingCredential.domain to listOf(EventProvisioningCredentialData(issuerData))
                        )
                    )
                )

                numCredentialsFetched += 1
            }
        } else {
            // It's entirely possible we have no pending credentials in which case we are done
            if (pendingCredentials.isNotEmpty()) {
                onRequestingCredentials()
                notificationPending = true
                val credentials = provisioningClient.obtainCredentials(keyInfo)

                val credentialData = credentials.certifications
                numCredentialsFetched = credentialData.size

                // Credential minting can happen offline, we can get any number of new credentials
                // here, some might have been created as pending in the previous calls to this
                // method.
                val credentialsFetched = mutableMapOf<String, MutableList<EventProvisioningCredentialData>>()
                var failedCredentials = false
                for ((credentialId, credentialData) in credentialData) {
                    val pendingCredential = document.lookupCredential(credentialId)
                    if (pendingCredential == null) {
                        Logger.e(TAG, "Credential '$credentialId' is not found")
                        failedCredentials = true
                    } else if (pendingCredential.isCertified) {
                        Logger.e(TAG, "Credential '$credentialId' is already certified")
                        failedCredentials = true
                    } else {
                        val validationResult = pendingCredential.validate(credentialData, Clock.System.now())
                        for (warning in validationResult.warnings) {
                            Logger.w(TAG, "Validation warning on credential '$credentialId': ${warning.message}")
                        }
                        if (validationResult.hasErrors) {
                            for (error in validationResult.errors) {
                                Logger.e(TAG, "Validation error on credential '$credentialId': ${error.message}")
                            }
                            throw IllegalStateException(
                                "Credential '$credentialId' failed validation: " +
                                    validationResult.errors.joinToString("; ") { it.message }
                            )
                        }
                        pendingCredential.certify(credentialData)
                        pendingCredentials = pendingCredentials.filter { it != pendingCredential }
                        val domainList = credentialsFetched.getOrPut(key = pendingCredential.domain) { mutableListOf() }
                        domainList.add(EventProvisioningCredentialData(credentialData))
                    }
                }
                val acceptedBeforeUpdate =
                    wasProvisioned && !failedCredentials && credentialData.isNotEmpty()
                if (acceptedBeforeUpdate) {
                    notificationPending = false
                    notifyCredentialResultBestEffort(
                        provisioningClient,
                        CredentialNotificationEvent.ACCEPTED
                    )
                }
                commitDocumentUpdate(
                    display = credentials.display,
                    authorizationData = provisioningClient.getAuthorizationData()
                )
                if (credentialsFetched.isNotEmpty()) {
                    hasCommittedCredentials = true
                }
                notificationPending = false
                if (!acceptedBeforeUpdate && (failedCredentials || credentialData.isNotEmpty())) {
                    notifyCredentialResultBestEffort(
                        provisioningClient,
                        if (failedCredentials) CredentialNotificationEvent.FAILURE
                        else CredentialNotificationEvent.ACCEPTED
                    )
                }

                eventLogger?.addEvent(
                    EventProvisioning(
                        issuerData = EventProvisioningIssuerDataOpenID4VCI(
                            display = issuerMetadata.display,
                            url = issuerMetadata.url,
                            credentialId = credentialData.firstOrNull()?.credentialId
                                ?: issuerMetadata.credentials.entries.first().key
                        ),
                        initialProvisioning = (targetDocument == null),
                        documentId = document.identifier,
                        documentName = document.displayName,
                        display = credentials.display,
                        credentialsFetched = credentialsFetched
                    )
                )
            } else {
                eventLogger?.addEvent(
                    EventProvisioning(
                        issuerData = EventProvisioningIssuerDataOpenID4VCI(
                            display = issuerMetadata.display,
                            url = issuerMetadata.url,
                            credentialId = issuerMetadata.credentials.entries.first().key
                        ),
                        initialProvisioning = (targetDocument == null),
                        documentId = document.identifier,
                        documentName = document.displayName,
                        display = null,
                        credentialsFetched = emptyMap()
                    )
                )
            }
        }
    } catch (err: Exception) {
        // Clean-up after failed provisioning and then rethrow - so we also handle CancellationException here
        val notificationEvent = if (err is CancellationException) {
            cancellationNotificationEvent()
        } else {
            CredentialNotificationEvent.FAILURE
        }
        withContext(NonCancellable) {
            if (notificationPending && notificationEvent != null) {
                val completed = withTimeoutOrNull(BEST_EFFORT_TIMEOUT) {
                    notifyCredentialResultBestEffort(provisioningClient, notificationEvent)
                    true
                } ?: false
                if (!completed) {
                    Logger.w(TAG, "Timed out notifying issuer of credential result")
                }
            }
            if (targetDocument == null && !hasCommittedCredentials) {
                // Initial provisioning: failed
                documentProvisioningHandler.cleanupDocumentOnError(document, err)
            } else {
                // Preserve credentials that were already committed and clean up any remaining
                // uncertified credentials from this request.
                // The session may have rotated the authorization data (e.g. refreshed the access
                // token with a single-use refresh token) before failing, so don't lose it.
                try {
                    withTimeoutOrNull(BEST_EFFORT_TIMEOUT) {
                        persistAuthorizationDataIfChanged()
                    } ?: Logger.w(TAG, "Timed out persisting updated authorization data")
                } catch (persistError: Exception) {
                    // Best effort: `err` is rethrown below in all cases, so a CancellationException
                    // from the write (e.g. a handler's own timeout) neither replaces the original
                    // error nor suppresses the cancellation of this coroutine.
                    Logger.w(TAG, "Error persisting updated authorization data", persistError)
                } finally {
                    documentProvisioningHandler.cleanupCredentialsOnError(pendingCredentials, err)
                }
            }
        }
        throw err
    }
    // Persist authorization data that changed even though no credentials were stored.
    persistAuthorizationDataIfChanged()

    return Pair(document, numCredentialsFetched)
}

private suspend fun notifyCredentialResultBestEffort(
    provisioningClient: ProvisioningClient,
    event: CredentialNotificationEvent
) {
    try {
        provisioningClient.notifyCredentialResult(event)
    } catch (err: CancellationException) {
        throw err
    } catch (err: Exception) {
        Logger.w(TAG, "Failed to notify issuer of credential result: $event", err)
    }
}

private suspend fun openidProofOfPossession(
    challenge: String,
    keyProofType: KeyBindingType.OpenidProofOfPossession,
    credential: SecureAreaBoundCredential
): String {
    val signingKey = AsymmetricKey.anonymous(
        secureArea = credential.secureArea,
        alias = credential.alias,
        unlockReason = ProofOfPossessionUnlockReason
    )
    return buildJwt(
        type = "openid4vci-proof+jwt",
        key = signingKey,
        header = {
            put("jwk", signingKey.publicKey.toJwk(buildJsonObject {
                put("kid", credential.identifier)
            }))
        }
    ) {
        put("iss", keyProofType.clientId)
        put("aud", keyProofType.aud)
        put("nonce", challenge)
    }
}
