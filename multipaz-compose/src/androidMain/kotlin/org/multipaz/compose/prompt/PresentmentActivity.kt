package org.multipaz.compose.prompt

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.cardemulation.CardEmulation
import android.os.Build
import android.os.Bundle
import android.service.quickaccesswallet.QuickAccessWalletService
import android.view.Window
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.annotation.RequiresApi
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.zIndex
import androidx.fragment.app.FragmentActivity
import coil3.ImageLoader
import coil3.network.ktor3.KtorNetworkFetcherFactory
import io.github.alexzhirkevich.compottie.Compottie
import io.github.alexzhirkevich.compottie.LottieCompositionSpec
import io.github.alexzhirkevich.compottie.animateLottieCompositionAsState
import io.github.alexzhirkevich.compottie.rememberLottieComposition
import io.github.alexzhirkevich.compottie.rememberLottiePainter
import io.ktor.client.HttpClient
import io.ktor.client.engine.android.Android
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import java.util.function.Consumer
import org.jetbrains.compose.resources.stringResource
import org.multipaz.compose.branding.Branding
import org.multipaz.compose.cards.CardBadge
import org.multipaz.compose.cards.CardBadges
import org.multipaz.compose.cards.CardInfo
import org.multipaz.compose.cards.CardView
import org.multipaz.compose.cards.VerticalCardList
import org.multipaz.compose.decodeImage
import org.multipaz.compose.document.DocumentInfo
import org.multipaz.compose.document.DocumentModel
import org.multipaz.compose.prompt.PresentmentActivity.Companion.getPendingIntent
import org.multipaz.context.applicationContext
import org.multipaz.context.initializeApplication
import org.multipaz.document.Document
import org.multipaz.multipaz_compose.generated.resources.Res
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_app_name_default
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_authentication_failed
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_canceled
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_cannot_satisfy_request
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_close
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_connecting_to_reader
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_face_match_failed
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_hold_to_reader
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_info_was_shared
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_no_documents_available
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_nfc_only_tip
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_open_wallet
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_pass_cannot_be_sent
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_removed_too_fast
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_something_went_wrong
import org.multipaz.multipaz_compose.generated.resources.presentment_activity_transaction_details_cant_be_shown
import org.multipaz.presentment.AuthenticationFailedException
import org.multipaz.presentment.DocumentChooserData
import org.multipaz.presentment.FaceNotMatchedException
import org.multipaz.presentment.Iso18013PresentmentNfcDisconnectedException
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.PresentmentCannotSatisfyRequestException
import org.multipaz.presentment.PresentmentModel
import org.multipaz.presentment.PresentmentSource
import org.multipaz.prompt.AndroidPromptModel
import org.multipaz.prompt.PromptModel
import org.multipaz.prompt.TransactionDataRendererNotAvailableException
import org.multipaz.util.Logger
import kotlin.math.roundToInt
import kotlin.time.Duration.Companion.seconds

/**
 * A generic activity for presentment on Android.
 *
 * This activity can be used together with [PresentmentModel] and [PromptModel] to drive
 * a full presentment UI and UX.
 *
 * It can also act as a document chooser intended to be used by a [QuickAccessWalletService],
 * see [getPendingIntent].
 */
class PresentmentActivity: FragmentActivity() {
    companion object {
        private const val TAG = "PresentmentActivity"

        /**
         * The shared [AndroidPromptModel] bound to [PresentmentActivity] for displaying prompt dialogs.
         */
        val promptModel = AndroidPromptModel.Builder(
            uiLauncher = { dialogModel ->
                Logger.i(TAG, "Launching UI for $dialogModel")
                startActivity()
                try {
                    withTimeout(5.seconds) { dialogModel.waitUntilBound() }
                } catch (e: TimeoutCancellationException) {
                    Logger.w(TAG, "Failed to bind to PromptModel UI", e)
                }
            }
        ).apply { addCommonDialogs() }.build()

        /**
         * The shared [PresentmentModel] driven by [PresentmentActivity].
         */
        val presentmentModel = PresentmentModel()

        private val imageLoader by lazy {
            ImageLoader.Builder(applicationContext).components {
                add(KtorNetworkFetcherFactory(HttpClient(Android.create())))
            }.build()
        }

        /**
         * Starts [PresentmentActivity] in a new task using the application context.
         */
        fun startActivity() {
            val intent = Intent(applicationContext, PresentmentActivity::class.java)
            intent.addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS or
                        Intent.FLAG_ACTIVITY_NO_ANIMATION
            )
            applicationContext.startActivity(intent)
        }

        /**
         * Get a [PendingIntent] to launch [PresentmentActivity] in document chooser mode.
         *
         * In document chooser mode, the user is presented with a list of documents from [source]
         * rendered using [VerticalCardList]. The document indicated by [initiallySelectedDocumentId]
         * is selected and by tapping the document pile at the bottom the user can select another
         * document. The user is also presented with a "Open Wallet" button (replacing "Wallet"
         * with [Branding.Current.appName] if not `null`) which if pressed will launch
         * [openWalletAppPendingIntentFn].
         *
         * This is intended to be used in [QuickAccessWalletService.getGestureTargetActivityPendingIntent]
         * which is called whenever the user double-clicks the power button.
         *
         * @param source the source of truth of what to present.
         * @param initiallySelectedDocumentId the [Document] identifier for the document to focus
         * in the document chooser.
         * @param openWalletAppPendingIntentFn a function to return a [PendingIntent] to use
         * for when the user presses the "Open Wallet" button.
         * @param preferredService the [ComponentName]s which will be preferred over other
         * services. This is used in [onResume] to pass to [CardEmulation.setPreferredService].
         * @param onDocumentSelected a callback invoked whenever a document is shown as selected
         * (with non-null document ID) or when no document is selected (with null).
         * @param documentSelectedContent optional composable content rendered below the buttons when a document is selected.
         * @return a [PendingIntent] that launches [PresentmentActivity] in document chooser mode.
         */
        fun getPendingIntent(
            source: PresentmentSource,
            initiallySelectedDocumentId: String?,
            openWalletAppPendingIntentFn: (document: Document) -> PendingIntent,
            preferredService: ComponentName,
            onDocumentSelected: ((documentId: String?) -> Unit)? = null,
            documentSelectedContent: (@Composable (documentId: String) -> Unit)? = null
        ): PendingIntent {
            presentmentModel.reset(
                source = source,
                preselectedDocuments = emptyList(),
                showDocumentChooser = ComposeDocumentChooserData(
                    initiallySelectedDocumentId = initiallySelectedDocumentId,
                    openAppPendingIntentFn = openWalletAppPendingIntentFn,
                    preferredService = preferredService,
                    onDocumentSelected = onDocumentSelected,
                    documentSelectedContent = documentSelectedContent
                )
            )

            var modelWatcherJob: Job? = null;
            modelWatcherJob = CoroutineScope(Dispatchers.IO).launch {
                presentmentModel.state.collect { state ->
                    when (state) {
                        is PresentmentModel.State.CanceledByUser -> {
                            presentmentModel.setCompleted(
                                PresentmentCanceledException(null)
                            )
                            modelWatcherJob?.cancel()
                            modelWatcherJob = null
                        }

                        is PresentmentModel.State.Completed -> {
                            modelWatcherJob?.cancel()
                            modelWatcherJob = null
                        }

                        else -> {}
                    }
                }
            }

            val launchIntent = Intent(
                /* packageContext = */ applicationContext,
                /* cls = */ PresentmentActivity::class.java
            ).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                            Intent.FLAG_ACTIVITY_NO_HISTORY or
                            Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS or
                            Intent.FLAG_ACTIVITY_NO_ANIMATION
                )
            }
            val pendingIntentFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            val pendingIntent = PendingIntent.getActivity(
                /* context = */ applicationContext,
                /* requestCode = */ 0,
                /* intent = */ launchIntent,
                /* flags = */ pendingIntentFlags
            )
            return pendingIntent
        }
    }

    override fun onResume() {
        super.onResume()
        val state = presentmentModel.state.value
        if (state is PresentmentModel.State.Reset && presentmentModel.showDocumentChooser != null) {
            NfcAdapter.getDefaultAdapter(this)?.let { adapter ->
                val cardEmulation = CardEmulation.getInstance(adapter)
                val componentName = presentmentModel.showDocumentChooser!!.preferredService
                if (!cardEmulation.setPreferredService(this, componentName)) {
                    Logger.w(TAG, "CardEmulation.setPreferredService() returned false for $componentName")
                }
                if (!cardEmulation.categoryAllowsForegroundPreference(CardEmulation.CATEGORY_OTHER)) {
                    Logger.w(TAG, "CardEmulation.categoryAllowsForegroundPreference(CATEGORY_OTHER) returned false")
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        val state = presentmentModel.state.value
        val isNfcConnected = presentmentModel.isNfcConnected.value
        val isNfcOnly = presentmentModel.isNfcOnly.value
        if (isNfcOnly && !isNfcConnected && (state is PresentmentModel.State.WaitingForReader || state is PresentmentModel.State.Sending || state is PresentmentModel.State.WaitingForUserInput)) {
            Logger.i(TAG, "in onStop() but waiting for NFC re-tap, preserving presentment session")
        } else if (promptModel.numPromptsShowing.value > 0 && state is PresentmentModel.State.WaitingForUserInput) {
            Logger.i(TAG, "in onStop() while prompt is showing, preserving presentment session")
        } else {
            Logger.i(TAG, "in onStop(), canceling presentment")
            presentmentModel.setCanceledByUser()
            finish()
        }
        presentmentModel.showDocumentChooser?.onDocumentSelected?.invoke(null)
    }

    override fun onDestroy() {
        super.onDestroy()
        presentmentModel.showDocumentChooser?.onDocumentSelected?.invoke(null)
    }

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        initializeApplication(this.applicationContext)

        window.isNavigationBarContrastEnforced = false

        setContent {
            val currentBranding = Branding.Current.collectAsState().value
            currentBranding.theme {
                PromptDialogs(
                    promptModel = promptModel,
                    imageLoader = imageLoader,
                )

                PresentmentActivityContent(
                    window = window,
                    getPresentmentModel = { presentmentModel },
                    onFadedIn = {},
                    onFinish = { switchToAppOnFinishPendingIntent ->
                        switchToAppOnFinishPendingIntent?.send()
                        finish()
                    }
                )
            }
        }
    }
}

/**
 * A full-screen composable for credential presentment.
 *
 * The [getPresentmentModel] function will be called a single time the first time the composable is shown.
 *
 * @param window the [Window] of the activity.
 * @param getPresentmentModel a function to return the [PresentmentModel] to use.
 * @param onFadedIn called when the composable has fully faded in.
 * @param onFinish called when the presentment is finished and fully faded out. The passed-in [PendingIntent]
 * is non-null if the user clicked the "Open Wallet" button.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PresentmentActivityContent(
    window: Window,
    getPresentmentModel: suspend () -> PresentmentModel,
    onFadedIn: () -> Unit,
    onFinish: (switchToAppOnFinishPendingIntent: PendingIntent?) -> Unit
) {
    var presentmentModel by remember { mutableStateOf<PresentmentModel?>(null) }
    var documentModel by remember { mutableStateOf<DocumentModel?>(null) }
    var switchToAppOnFinishPendingIntent by remember { mutableStateOf<PendingIntent?>(null) }
    val coroutineScope = rememberCoroutineScope()
    val currentBranding = Branding.Current.collectAsState().value

    var startFadeIn by remember { mutableStateOf(false) }
    val fadeInAlphaState = animateFloatAsState(
        targetValue = if (startFadeIn) 1.0f else 0.0f,
        animationSpec = tween(
            durationMillis = 300
        ),
        finishedListener = {
            if (startFadeIn) {
                onFadedIn()
            }
        }
    )
    var startFadeOut by remember { mutableStateOf(false) }
    val fadeOutAlphaState = animateFloatAsState(
        targetValue = if (startFadeOut) 0.0f else 1.0f,
        animationSpec = tween(
            durationMillis = 300
        ),
        finishedListener = {
            if (startFadeOut) {
                onFinish(switchToAppOnFinishPendingIntent)
            }
        }
    )
    var blurAvailable by remember(window) {
        mutableStateOf(
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                Api31WindowBlurHelper.isCrossWindowBlurEnabled(window)
        )
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        DisposableEffect(window) {
            val listener = Consumer<Boolean> { enabled ->
                blurAvailable = enabled
                if (!enabled) {
                    Api31WindowBlurHelper.setBackgroundBlurRadius(window, 0)
                }
            }
            Api31WindowBlurHelper.addCrossWindowBlurEnabledListener(window, listener)
            onDispose {
                Api31WindowBlurHelper.removeCrossWindowBlurEnabledListener(window, listener)
                Api31WindowBlurHelper.setBackgroundBlurRadius(window, 0)
            }
        }
        LaunchedEffect(window, blurAvailable) {
            if (!blurAvailable) {
                Api31WindowBlurHelper.setBackgroundBlurRadius(window, 0)
                return@LaunchedEffect
            }
            snapshotFlow {
                (80.0 * fadeOutAlphaState.value * fadeInAlphaState.value).roundToInt()
            }
                .distinctUntilChanged()
                .collect { radius ->
                    Api31WindowBlurHelper.setBackgroundBlurRadius(window, radius)
                }
        }
    }

    // We do the initializations that require suspend functions here and fade in when done...
    LaunchedEffect(Unit) {
        val model = getPresentmentModel()
        presentmentModel = model
        if (model.showDocumentChooser != null) {
            documentModel = DocumentModel.create(
                documentStore = model.source.documentStore,
                documentTypeRepository = model.source.documentTypeRepository,
                badgeFunction = { document -> model.source.getBadges(document) }
            )
        }
        startFadeIn = true
    }
    DisposableEffect(documentModel) {
        val currentDocumentModel = documentModel
        onDispose {
            currentDocumentModel?.close()
        }
    }
    if (!startFadeIn) {
        Scaffold(
            modifier = Modifier.graphicsLayer { alpha = 0f },
        ) { innerPadding ->
            Column(modifier = Modifier.padding(innerPadding)) {}
        }
        return
    }

    val state = presentmentModel!!.state.collectAsState().value
    val numRequestsServed = presentmentModel!!.numRequestsServed.collectAsState().value

    when (state) {
        is PresentmentModel.State.Reset -> {}
        is PresentmentModel.State.Connecting -> {}
        is PresentmentModel.State.WaitingForReader -> {}
        is PresentmentModel.State.WaitingForUserInput -> {}
        is PresentmentModel.State.Sending -> {}
        is PresentmentModel.State.ShowingError -> {}
        is PresentmentModel.State.Completed -> {
            val showsErrorBottomSheet = !state.errorAlreadyShown &&
                state.error != null &&
                requiresErrorBottomSheet(state.error!!)
            val skipDelay = state.errorAlreadyShown ||
                (state.error is PresentmentCanceledException && state.error?.message == null)
            LaunchedEffect(showsErrorBottomSheet, skipDelay) {
                if (!showsErrorBottomSheet && !startFadeOut) {
                    if (!skipDelay) {
                        delay(2.seconds)
                    }
                    startFadeOut = true
                }
            }
        }

        is PresentmentModel.State.CanceledByUser -> {}
    }

    // Blend between `background` and `primaryContainer`..
    val backgroundColor = MaterialTheme.colorScheme.background.blend(
        other = MaterialTheme.colorScheme.primaryContainer,
        ratio = 0.5f
    )
    // If blur is available, also make this slightly transparent
    val backgroundAlpha = if (blurAvailable) 0.8f else 1.0f
    Scaffold(
        modifier = Modifier.graphicsLayer {
            alpha = fadeOutAlphaState.value * fadeInAlphaState.value
        },
        containerColor = backgroundColor.copy(alpha = backgroundAlpha)
    ) { innerPadding ->
        CompositionLocalProvider(
            LocalContentColor provides MaterialTheme.colorScheme.onSurface
        ) {
            val docsToShow = presentmentModel!!.documentsSelected.collectAsState().value
            val selectedDocIdFromCardChooser = remember { mutableStateOf<String?>(null) }

            // Wrap in a Box to center the bounded Column on wide screens
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxHeight()
                        .widthIn(max = 600.dp) // Limits width for foldable/tablet support
                        .padding(
                            start = innerPadding.calculateStartPadding(LocalLayoutDirection.current),
                            end = innerPadding.calculateEndPadding(LocalLayoutDirection.current)
                            // Omitting top padding so the card list extends up under the status bar
                            // Omitting the bottom padding since we want to draw under the navigation bar
                        ),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    if (state is PresentmentModel.State.Reset && presentmentModel!!.showDocumentChooser != null) {
                        val isNfcOnly by presentmentModel!!.isNfcOnly.collectAsState()
                        ShowCardChooser(
                            documentModel = documentModel!!,
                            initiallySelectedDocumentId = presentmentModel!!.showDocumentChooser!!.initiallySelectedDocumentId,
                            selectedDocIdFromCardChooser = selectedDocIdFromCardChooser,
                            onDocumentSelected = presentmentModel!!.showDocumentChooser!!.onDocumentSelected,
                            paddingTop = innerPadding.calculateTopPadding() + 16.dp,
                            contentBelow = { documentId ->
                                Column(
                                    modifier = Modifier
                                        .fillMaxHeight()
                                        .verticalScroll(rememberScrollState()),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.SpaceBetween
                                ) {
                                    val isNfcOnly by presentmentModel!!.isNfcOnly.collectAsState()
                                    ShowHoldToReader(isNfcOnly = isNfcOnly)
                                    val customContent = (presentmentModel!!.showDocumentChooser as? ComposeDocumentChooserData)?.documentSelectedContent
                                    if (customContent != null) {
                                        customContent(documentId)
                                    }
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 8.dp, horizontal = 10.dp),
                                        horizontalArrangement = Arrangement.spacedBy(16.dp)
                                    ) {
                                        OutlinedButton(
                                            modifier = Modifier.weight(1.0f),
                                            border = BorderStroke(
                                                width = 0.5.dp,
                                                color = MaterialTheme.colorScheme.onSurface
                                            ),
                                            onClick = {
                                                coroutineScope.launch {
                                                    switchToAppOnFinishPendingIntent =
                                                        presentmentModel!!.showDocumentChooser!!.openAppPendingIntentFn(
                                                            presentmentModel!!.source.documentStore.lookupDocument(
                                                                documentId
                                                            )!!
                                                        )
                                                    startFadeOut = true
                                                }
                                            }
                                        ) {
                                            Text(
                                                modifier = Modifier.padding(vertical = 8.dp),
                                                text = stringResource(
                                                    Res.string.presentment_activity_open_wallet,
                                                    currentBranding.appName ?: Res.string.presentment_activity_app_name_default
                                                ),
                                                style = MaterialTheme.typography.titleMedium
                                            )
                                        }
                                    }
                                }
                            }
                        )
                    } else {
                        ShowCard(
                            source = presentmentModel!!.source,
                            selectedDocuments = docsToShow,
                            fallbackDocumentId = selectedDocIdFromCardChooser.value,
                            documentModel = documentModel,
                            paddingTop = innerPadding.calculateTopPadding() + 16.dp,
                            contentBelow = {
                                val isNfcConnected by presentmentModel!!.isNfcConnected.collectAsState()
                                val isNfcOnly by presentmentModel!!.isNfcOnly.collectAsState()
                                if (isNfcOnly && !isNfcConnected && state is PresentmentModel.State.Sending) {
                                    ShowHoldToReader(isNfcOnly = isNfcOnly)
                                } else {
                                    when (state) {
                                        is PresentmentModel.State.Reset -> {}
                                        is PresentmentModel.State.Connecting -> {
                                            ShowConnectingToReader(isNfcOnly = isNfcOnly)
                                        }
                                        is PresentmentModel.State.WaitingForReader -> {
                                            // Keep showing the NFC logo while waiting for a request...
                                            if (numRequestsServed == 0) {
                                                ShowConnectingToReader(isNfcOnly = isNfcOnly)
                                            } else {
                                                ShowWaiting(isNfcOnly = isNfcOnly)
                                            }
                                        }
                                        is PresentmentModel.State.WaitingForUserInput -> {}
                                        is PresentmentModel.State.Sending -> {
                                            ShowWaiting(isNfcOnly = isNfcOnly)
                                        }
                                        is PresentmentModel.State.ShowingError -> {}
                                        is PresentmentModel.State.Completed -> {
                                            val error = state.error
                                            if (error != null) {
                                                if (!state.errorAlreadyShown && !requiresErrorBottomSheet(error)) {
                                                    when (error) {
                                                        is PresentmentCanceledException -> {
                                                            if (error.message != null) {
                                                                ShowFailure(stringResource(
                                                                    Res.string.presentment_activity_canceled
                                                                ))
                                                            }
                                                        }
                                                        is AuthenticationFailedException -> {
                                                            ShowFailure(stringResource(
                                                                Res.string.presentment_activity_authentication_failed
                                                            ))
                                                        }
                                                        is FaceNotMatchedException -> {
                                                            ShowFailure(stringResource(
                                                                Res.string.presentment_activity_face_match_failed
                                                            ))
                                                        }
                                                        is Iso18013PresentmentNfcDisconnectedException -> {
                                                            ShowFailure(stringResource(
                                                                Res.string.presentment_activity_removed_too_fast
                                                            ))
                                                        }
                                                    }
                                                }
                                            } else {
                                                ShowShared()
                                            }
                                        }
                                        is PresentmentModel.State.CanceledByUser -> {}
                                    }
                                }
                            }
                        )
                    }
                }
            }
        }
    }

    when {
        state is PresentmentModel.State.ShowingError -> {
            PassCannotBeSentBottomSheet(
                error = state.error,
                onDismiss = state.onDismiss,
            )
        }
        state is PresentmentModel.State.Completed &&
            !startFadeOut &&
            !state.errorAlreadyShown &&
            state.error != null &&
            requiresErrorBottomSheet(state.error!!) -> {
            PassCannotBeSentBottomSheet(
                error = state.error!!,
                onDismiss = { startFadeOut = true },
            )
        }
    }
}

internal fun requiresErrorBottomSheet(error: Throwable): Boolean = when (error) {
    is PresentmentCanceledException,
    is AuthenticationFailedException,
    is FaceNotMatchedException,
    is Iso18013PresentmentNfcDisconnectedException -> false
    else -> true
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PassCannotBeSentBottomSheet(
    error: Throwable,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val coroutineScope = rememberCoroutineScope()
    var dismissed by remember(error) { mutableStateOf(false) }
    val dismissOnce = {
        if (!dismissed) {
            dismissed = true
            onDismiss()
        }
    }
    val subtitle = when (error) {
        is PresentmentCannotSatisfyRequestException -> stringResource(
            Res.string.presentment_activity_cannot_satisfy_request
        )
        is TransactionDataRendererNotAvailableException -> stringResource(
            Res.string.presentment_activity_transaction_details_cant_be_shown
        )
        else -> stringResource(
            Res.string.presentment_activity_something_went_wrong
        )
    }

    val errorComposition by rememberLottieComposition {
        LottieCompositionSpec.JsonString(Res.readBytes("files/error_animation.json").decodeToString())
    }
    val errorProgressState = animateLottieCompositionAsState(
        composition = errorComposition,
        iterations = 1,
    )

    ModalBottomSheet(
        onDismissRequest = { dismissOnce() },
        sheetState = sheetState,
        dragHandle = null,
        containerColor = if (isSystemInDarkTheme()) {
            MaterialTheme.colorScheme.surfaceContainerLow
        } else {
            MaterialTheme.colorScheme.surfaceContainer
        },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Image(
                painter = rememberLottiePainter(
                    composition = errorComposition,
                    progress = { errorProgressState.value },
                ),
                contentDescription = null,
                modifier = Modifier.size(80.dp),
            )
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                text = stringResource(Res.string.presentment_activity_pass_cannot_be_sent),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(24.dp))
            Button(
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    coroutineScope.launch {
                        try {
                            sheetState.hide()
                        } finally {
                            dismissOnce()
                        }
                    }
                },
            ) {
                Text(
                    modifier = Modifier.padding(vertical = 8.dp),
                    text = stringResource(Res.string.presentment_activity_close),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
    }
}

@RequiresApi(Build.VERSION_CODES.S)
private object Api31WindowBlurHelper {
    fun isCrossWindowBlurEnabled(window: Window): Boolean =
        window.windowManager.isCrossWindowBlurEnabled

    fun addCrossWindowBlurEnabledListener(window: Window, listener: Consumer<Boolean>) {
        window.windowManager.addCrossWindowBlurEnabledListener(listener)
    }

    fun removeCrossWindowBlurEnabledListener(window: Window, listener: Consumer<Boolean>) {
        window.windowManager.removeCrossWindowBlurEnabledListener(listener)
    }

    fun setBackgroundBlurRadius(window: Window, blurRadius: Int) {
        window.setBackgroundBlurRadius(blurRadius)
    }
}

private const val STACKED_CARD_SCALE_PERCENT = 85

private data class PresentmentCardInfo(
    override val identifier: String,
    override val cardArt: ImageBitmap,
    override val badges: List<CardBadge>,
) : CardInfo

@Composable
private fun ShowCard(
    source: PresentmentSource,
    selectedDocuments: List<Document>,
    fallbackDocumentId: String?,
    documentModel: DocumentModel?,
    paddingTop: Dp = 16.dp,
    contentBelow: @Composable () -> Unit
) {
    val configuration = LocalConfiguration.current
    val maxCardHeight = configuration.screenHeightDp.dp / 3
    val currentBranding = Branding.Current.collectAsState().value

    val chooserDocInfos = documentModel?.documentInfos?.collectAsState()?.value
    // AGP 8.13 Lint's Kotlin 2.2 analyzer mis-infers Kotlin 2.4 metadata for remember { ... } here.
    @SuppressLint("RememberReturnType")
    val cardArtCache = remember { mutableMapOf<String, ImageBitmap>() }
    var directCardInfos by remember { mutableStateOf<List<CardInfo>>(emptyList()) }

    val matchingCardInfos: List<CardInfo> = if (chooserDocInfos != null) {
        val docIds = if (selectedDocuments.isNotEmpty()) {
            selectedDocuments.map { it.identifier }.distinct()
        } else {
            listOfNotNull(fallbackDocumentId)
        }
        remember(chooserDocInfos, docIds) {
            docIds.mapNotNull { id -> chooserDocInfos.find { it.document.identifier == id } }
                .distinctBy { it.identifier }
        }
    } else {
        LaunchedEffect(selectedDocuments, fallbackDocumentId, source, currentBranding) {
            val effectiveDocs = if (selectedDocuments.isNotEmpty()) {
                selectedDocuments.distinctBy { it.identifier }
            } else if (fallbackDocumentId != null) {
                listOfNotNull(source.documentStore.lookupDocument(fallbackDocumentId))
            } else {
                emptyList()
            }
            directCardInfos = effectiveDocs.map { doc ->
                val art = cardArtCache.getOrPut(doc.identifier) {
                    doc.cardArt?.let { decodeImage(it) }
                        ?: currentBranding.renderFallbackCardArt(doc)
                }
                val badges = source.getBadges(doc).map { CardBadge.fromDocumentBadge(it) }
                PresentmentCardInfo(
                    identifier = doc.identifier,
                    cardArt = art,
                    badges = badges
                )
            }
        }
        directCardInfos
    }

    if (matchingCardInfos.isNotEmpty()) {
        BoxWithConstraints(
            modifier = Modifier.fillMaxWidth(),
            contentAlignment = Alignment.TopCenter
        ) {
            val maxWidthDp = maxWidth
            var cardWidthDp = maxWidthDp - 32.dp
            var cardHeightDp = cardWidthDp / 1.586f
            if (cardHeightDp > maxCardHeight) {
                cardHeightDp = maxCardHeight
                cardWidthDp = cardHeightDp * 1.586f
            }

            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Spacer(modifier = Modifier.height(paddingTop))
                Box(
                    modifier = Modifier
                        .width(cardWidthDp)
                        .height(cardHeightDp),
                    contentAlignment = Alignment.TopStart
                ) {
                    if (matchingCardInfos.size == 1) {
                        val cardInfo = matchingCardInfos.first()
                        CardView(
                            cardInfo = cardInfo,
                            modifier = Modifier.fillMaxSize(),
                            shape = RoundedCornerShape(24.dp),
                            elevation = 12.dp
                        )
                    } else {
                        val cardCount = matchingCardInfos.size
                        val scale = STACKED_CARD_SCALE_PERCENT / 100f
                        val cardW = cardWidthDp * scale
                        val cardH = cardHeightDp * scale
                        val maxXOffset = cardWidthDp * (1.0f - scale)
                        val maxYOffset = cardHeightDp * (1.0f - scale)

                        matchingCardInfos.forEachIndexed { index, cardInfo ->
                            val offsetX = maxXOffset * (index.toFloat() / (cardCount - 1))
                            val offsetY = maxYOffset * (index.toFloat() / (cardCount - 1))
                            CardView(
                                cardInfo = cardInfo,
                                modifier = Modifier
                                    .offset(x = offsetX, y = offsetY)
                                    .width(cardW)
                                    .height(cardH)
                                    .zIndex(index.toFloat()),
                                shape = RoundedCornerShape((24 * scale).dp),
                                elevation = 12.dp
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(24.dp))
                contentBelow()
            }
        }
    } else {
        Column(
            modifier = Modifier.fillMaxSize(),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            contentBelow()
        }
    }
}

@Composable
private fun ShowCardChooser(
    documentModel: DocumentModel,
    initiallySelectedDocumentId: String?,
    selectedDocIdFromCardChooser: MutableState<String?>,
    onDocumentSelected: ((documentId: String?) -> Unit)?,
    paddingTop: Dp = 16.dp,
    contentBelow: @Composable (documentId: String) -> Unit
) {
    val configuration = LocalConfiguration.current
    val maxCardHeight = configuration.screenHeightDp.dp / 3

    val docInfos by documentModel.documentInfos.collectAsState()
    var focusedDocumentId by rememberSaveable { mutableStateOf<String?>(
        initiallySelectedDocumentId
    )}
    val focusedDocument = docInfos.find { documentInfo ->
        documentInfo.document.identifier == focusedDocumentId
    }
    val currentSelectedDocId = focusedDocument?.document?.identifier

    DisposableEffect(Unit) {
        onDispose {
            onDocumentSelected?.invoke(null)
        }
    }

    LaunchedEffect(currentSelectedDocId) {
        selectedDocIdFromCardChooser.value = currentSelectedDocId
        onDocumentSelected?.invoke(currentSelectedDocId)
    }

    VerticalCardList(
        cardInfos = docInfos,
        focusedCard = focusedDocument,
        unfocusedVisiblePercent = 25,
        allowCardReordering = false,
        showStackWhileFocused = true,
        cardMaxHeight = maxCardHeight,
        paddingTop = paddingTop,
        showCardInfo = { cardInfo -> contentBelow(cardInfo.identifier) },
        emptyContent = {
            Text(stringResource(
                Res.string.presentment_activity_no_documents_available
            ))
        },
        onCardFocused = { cardInfo ->
            val documentInfo = cardInfo as DocumentInfo
            focusedDocumentId = documentInfo.document.identifier
        },
        onCardFocusedTapped = { _ ->
            focusedDocumentId = null
        },
        onCardFocusedStackTapped = {
            focusedDocumentId = null
        }
    )
}

@Composable
private fun ShowShared() {
    ShowLottieAnimation(
        message = stringResource(Res.string.presentment_activity_info_was_shared),
        animationPath = "files/success_animation.json",
        repeat = false
    )
}

@Composable
private fun ShowFailure(message: String) {
    ShowLottieAnimation(
        message = message,
        animationPath = "files/error_animation.json",
        repeat = false
    )
}

@Composable
private fun ShowWaiting(isNfcOnly: Boolean = false) {
    ShowLottieAnimation(
        message = null,
        animationPath = "files/waiting_animation.json",
        repeat = true,
        tip = if (isNfcOnly) stringResource(Res.string.presentment_activity_nfc_only_tip) else null
    )
}

@Composable
private fun ShowHoldToReader(isNfcOnly: Boolean = false) {
    val isDarkTheme = isSystemInDarkTheme()
    ShowLottieAnimation(
        message = stringResource(Res.string.presentment_activity_hold_to_reader),
        animationPath = if (isDarkTheme) {
            "files/nfc_animation_dark.json"
        } else {
            "files/nfc_animation.json"
        },
        repeat = true,
        tip = if (isNfcOnly) stringResource(Res.string.presentment_activity_nfc_only_tip) else null
    )
}

@Composable
private fun ShowConnectingToReader(isNfcOnly: Boolean = false) {
    val isDarkTheme = isSystemInDarkTheme()
    ShowLottieAnimation(
        message = stringResource(Res.string.presentment_activity_connecting_to_reader),
        animationPath = if (isDarkTheme) {
            "files/nfc_animation_dark.json"
        } else {
            "files/nfc_animation.json"
        },
        repeat = true,
        tip = if (isNfcOnly) stringResource(Res.string.presentment_activity_nfc_only_tip) else null
    )
}

@Composable
private fun ShowLottieAnimation(
    message: String?,
    animationPath: String,
    repeat: Boolean,
    tip: String? = null
) {
    val errorComposition by rememberLottieComposition {
        LottieCompositionSpec.JsonString(Res.readBytes(animationPath).decodeToString())
    }
    val errorProgressState = animateLottieCompositionAsState(
        composition = errorComposition,
        iterations = if (repeat) Compottie.IterateForever else 1
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Image(
            painter = rememberLottiePainter(
                composition = errorComposition,
                progress = { errorProgressState.value },
            ),
            contentDescription = null,
            modifier = Modifier.size(100.dp)
        )

        if (message != null) {
            Spacer(modifier = Modifier.height(16.dp))
            Text(
                text = message,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Center
            )
        }

        if (tip != null) {
            Spacer(modifier = Modifier.height(32.dp))
            Text(
                text = tip,
                modifier = Modifier.fillMaxWidth(0.5f),
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center
            )
        }
    }
}

private fun Color.blend(other: Color, ratio: Float): Color {
    return Color(
        red = this.red * (1 - ratio) + other.red * ratio,
        green = this.green * (1 - ratio) + other.green * ratio,
        blue = this.blue * (1 - ratio) + other.blue * ratio,
        alpha = this.alpha * (1 - ratio) + other.alpha * ratio
    )
}