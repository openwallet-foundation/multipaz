package org.multipaz.compose.presentment

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import coil3.ImageLoader
import coil3.network.ktor3.KtorNetworkFetcherFactory
import io.ktor.client.HttpClient
import io.ktor.client.engine.android.Android
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.toDataItem
import org.multipaz.compose.branding.Branding
import org.multipaz.compose.prompt.PresentmentActivityContent
import org.multipaz.compose.prompt.PromptDialogs
import org.multipaz.context.initializeApplication
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.EngagementType
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.transport.MdocTransportFactory
import org.multipaz.presentment.Iso18013ReaderQrPresentment
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.PresentmentModel
import org.multipaz.presentment.PresentmentProtocol
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.PresentmentTelemetry
import org.multipaz.presentment.classifyPresentmentException
import org.multipaz.prompt.AndroidPromptModel
import org.multipaz.util.Logger
import kotlin.time.Clock

/**
 * Base class for an activity used for ISO/IEC 18013-5 Second Edition Reader QR
 * deep-link presentments (`mdocreader:<base64url>`).
 *
 * Applications should subclass this and register an opaque-URI `<intent-filter>`
 * with `<data android:scheme="mdocreader"/>` and no `android:host` in their manifest.
 */
abstract class ReaderQrPresentmentActivity : FragmentActivity() {
    companion object {
        private const val TAG = "ReaderQrPresentmentActivity"
    }

    /**
     * Settings provided by the application for specifying what and how to present.
     *
     * @property source the [PresentmentSource] to use as the source of truth for what to present.
     * @property transportFactory the [MdocTransportFactory] to use for Reader QR proximity transports.
     * @property readerQrSettings settings used when handling `mdocreader:` Reader QR deep links.
     * @property capabilities mdoc capabilities included in `DeviceEngagement` for Reader QR presentment.
     * @property supportedCurves ECDH curves supported for Reader QR session encryption.
     * @property requireBluetoothPermissions whether to verify and request runtime Android Bluetooth
     *   permissions before opening the BLE transport for Reader QR deep links.
     */
    data class Settings(
        val source: PresentmentSource,
        val transportFactory: MdocTransportFactory = MdocTransportFactory.Default,
        val readerQrSettings: MdocProximityReaderQrSettings = MdocProximityReaderQrSettings(),
        val capabilities: Map<Capability, DataItem> = mapOf(
            Capability.READER_AUTH_ALL_SUPPORT to true.toDataItem(),
            Capability.EXTENDED_REQUEST_SUPPORT to true.toDataItem(),
        ),
        val supportedCurves: List<EcCurve> = Crypto.supportedCurves.filter { it.supportsKeyAgreement },
        val requireBluetoothPermissions: Boolean = true,
    )

    /**
     * Must be implemented by the application to specify what and how to present.
     *
     * @return a [Settings] object.
     */
    abstract suspend fun getSettings(): Settings

    private val promptModel = AndroidPromptModel.Builder().apply { addCommonDialogs() }.build()

    /**
     * The [PresentmentModel] driving the presentment UI.
     */
    val presentmentModel = PresentmentModel()

    private var presentmentJob: Job? = null
    private var pendingPermissionDeferred: CompletableDeferred<Boolean>? = null

    private val bluetoothPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val allGranted = grants.isNotEmpty() && grants.values.all { it }
        pendingPermissionDeferred?.complete(allGranted)
        pendingPermissionDeferred = null
    }

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        initializeApplication(this.applicationContext)
        enableEdgeToEdge()

        window.isNavigationBarContrastEnforced = false

        val imageLoader = ImageLoader.Builder(applicationContext).components {
            add(KtorNetworkFetcherFactory(HttpClient(Android.create())))
        }.build()

        val startChannel = Channel<Unit>()
        setContent {
            val currentBranding = Branding.Current.collectAsState().value
            currentBranding.theme {
                val coroutineScope = rememberCoroutineScope()

                PromptDialogs(
                    promptModel = promptModel,
                    imageLoader = imageLoader,
                )

                // Only start presentation once we're fully faded in
                PresentmentActivityContent(
                    window = window,
                    getPresentmentModel = {
                        val settings = getSettings()
                        presentmentModel.reset(
                            source = settings.source,
                            preselectedDocuments = emptyList(),
                            showDocumentChooser = null
                        )

                        presentmentJob = CoroutineScope(Dispatchers.IO + promptModel).launch {
                            // wait until we're faded in
                            startChannel.receive()
                            startPresentment(
                                url = intent.dataString,
                                settings = settings
                            )
                        }

                        presentmentModel
                    },
                    onFadedIn = { coroutineScope.launch { startChannel.send(Unit) } },
                    onFinish = { _ -> finish() }
                )
            }
        }
    }

    internal suspend fun startPresentment(
        url: String?,
        settings: Settings,
    ) {
        val timeStarted = Clock.System.now()
        var enteredPresentment = false
        var lastTelemetry: PresentmentTelemetry? = null
        var listenForCancellationFromUiJob: Job? = null

        try {
            require(url != null && isCandidateReaderQrUri(url)) {
                "Invalid Reader QR URI: must start with '${ReaderEngagement.QR_URI_PREFIX}' " +
                    "without '//' and have a non-empty payload"
            }
            if (settings.requireBluetoothPermissions && !ensureBluetoothPermissions()) {
                throw IllegalStateException("Bluetooth permissions are required for Reader QR presentment")
            }

            presentmentModel.setConnecting()
            listenForCancellationFromUiJob = CoroutineScope(Dispatchers.Main).launch {
                presentmentModel.state.collect { modelState ->
                    if (modelState == PresentmentModel.State.CanceledByUser) {
                        presentmentJob?.cancel()
                        listenForCancellationFromUiJob?.cancel()
                        listenForCancellationFromUiJob = null
                    }
                }
            }

            Iso18013ReaderQrPresentment(
                uri = url,
                source = settings.source,
                transportFactory = settings.transportFactory,
                options = settings.readerQrSettings.createTransportOptions,
                preferredConnectionMethodOrder = settings.readerQrSettings.preferredConnectionMethodOrder,
                bleDirectL2capEnabled = settings.readerQrSettings.bleDirectL2capEnabled,
                supportedCurves = settings.supportedCurves,
                capabilities = settings.capabilities,
                onConnecting = { presentmentModel.setConnecting() },
                onWaitingForRequest = {
                    enteredPresentment = true
                    presentmentModel.setWaitingForReader()
                },
                onWaitingForUserInput = { presentmentModel.setWaitingForUserInput() },
                onDocumentsInFocus = { documents ->
                    presentmentModel.setDocumentsSelected(documents)
                },
                onSendingResponse = { presentmentModel.setSending() },
                onTelemetry = { lastTelemetry = it },
            )
            presentmentModel.setCompleted(error = null, telemetry = lastTelemetry)
        } catch (e: Exception) {
            val resolvedTelemetry = lastTelemetry ?: PresentmentTelemetry(
                protocol = PresentmentProtocol.ISO_18013_5_PROXIMITY,
                engagementType = EngagementType.READER_QR_CODE,
                outcome = classifyPresentmentException(e, waitingForConnection = !enteredPresentment),
                durationTotal = Clock.System.now() - timeStarted,
            )
            if (e is CancellationException) {
                presentmentModel.setCompleted(
                    PresentmentCanceledException("Presentment was cancelled"),
                    resolvedTelemetry
                )
                throw e
            } else {
                Logger.i(TAG, "Error processing Reader QR request", e)
                presentmentModel.setCompleted(error = e, telemetry = resolvedTelemetry)
            }
        } finally {
            listenForCancellationFromUiJob?.cancel()
        }
    }

    private suspend fun ensureBluetoothPermissions(): Boolean {
        val permissions = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
            )
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        val allGranted = permissions.all { permission ->
            ContextCompat.checkSelfPermission(this, permission) == PackageManager.PERMISSION_GRANTED
        }
        if (allGranted) {
            return true
        }
        val deferred = CompletableDeferred<Boolean>()
        withContext(Dispatchers.Main) {
            pendingPermissionDeferred?.complete(false)
            pendingPermissionDeferred = deferred
            bluetoothPermissionLauncher.launch(permissions)
        }
        return try {
            deferred.await()
        } finally {
            withContext(NonCancellable + Dispatchers.Main) {
                if (pendingPermissionDeferred === deferred) {
                    pendingPermissionDeferred = null
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        presentmentJob?.cancel()
        presentmentJob = null
        pendingPermissionDeferred?.complete(false)
        pendingPermissionDeferred = null
    }
}
