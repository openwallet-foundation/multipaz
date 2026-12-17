package org.multipaz.facenet

import kotlin.concurrent.Volatile
import kotlin.math.abs
import kotlin.math.sin
import kotlin.random.Random
import kotlin.time.Clock
import kotlinx.coroutines.sync.Mutex
import kotlinx.io.bytestring.ByteString
import org.multipaz.facematch.CameraFrame
import org.multipaz.facematch.FaceMatcherLivenessPromptState
import org.multipaz.facematch.FaceMatcherLivenessSession
import org.multipaz.facematch.FacePose
import org.multipaz.facematch.OverlayFrame
import org.multipaz.util.Logger

private const val TAG = "FaceNetLivenessSessionBase"

private val fallbackJpegBytes = ByteString(
    byteArrayOf(
        0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00.toByte(), 0x10.toByte(),
        0x4A.toByte(), 0x46.toByte(), 0x49.toByte(), 0x46.toByte(), 0x00.toByte(), 0x01.toByte(),
        0x01.toByte(), 0x01.toByte(), 0x00.toByte(), 0x48.toByte(), 0x00.toByte(), 0x48.toByte(),
        0x00.toByte(), 0x00.toByte(), 0xFF.toByte(), 0xDB.toByte(), 0x00.toByte(), 0x43.toByte(),
        0x00.toByte(), 0x08.toByte(), 0x06.toByte(), 0x06.toByte(), 0x07.toByte(), 0x06.toByte(),
        0x05.toByte(), 0x08.toByte(), 0x07.toByte(), 0x07.toByte(), 0x07.toByte(), 0x09.toByte(),
        0x09.toByte(), 0x08.toByte(), 0x0A.toByte(), 0x0C.toByte(), 0x14.toByte(), 0x0D.toByte(),
        0x0C.toByte(), 0x0B.toByte(), 0x0B.toByte(), 0x0C.toByte(), 0x19.toByte(), 0x12.toByte(),
        0x13.toByte(), 0x0F.toByte(), 0x14.toByte(), 0x1D.toByte(), 0x1A.toByte(), 0x1F.toByte(),
        0x1E.toByte(), 0x1D.toByte(), 0x1A.toByte(), 0x1C.toByte(), 0x1C.toByte(), 0x20.toByte(),
        0x24.toByte(), 0x2E.toByte(), 0x27.toByte(), 0x20.toByte(), 0x22.toByte(), 0x2C.toByte(),
        0x23.toByte(), 0x1C.toByte(), 0x1C.toByte(), 0x28.toByte(), 0x37.toByte(), 0x29.toByte(),
        0x2C.toByte(), 0x30.toByte(), 0x31.toByte(), 0x34.toByte(), 0x34.toByte(), 0x34.toByte(),
        0x1F.toByte(), 0x27.toByte(), 0x39.toByte(), 0x3D.toByte(), 0x38.toByte(), 0x32.toByte(),
        0x3C.toByte(), 0x2E.toByte(), 0x33.toByte(), 0x34.toByte(), 0x32.toByte(), 0xFF.toByte(),
        0xC0.toByte(), 0x00.toByte(), 0x0B.toByte(), 0x08.toByte(), 0x00.toByte(), 0x01.toByte(),
        0x00.toByte(), 0x01.toByte(), 0x01.toByte(), 0x01.toByte(), 0x11.toByte(), 0x00.toByte(),
        0xFF.toByte(), 0xC4.toByte(), 0x00.toByte(), 0x1F.toByte(), 0x00.toByte(), 0x00.toByte(),
        0x01.toByte(), 0x05.toByte(), 0x01.toByte(), 0x01.toByte(), 0x01.toByte(), 0x01.toByte(),
        0x01.toByte(), 0x01.toByte(), 0x00.toByte(), 0x00.toByte(), 0x00.toByte(), 0x00.toByte(),
        0x00.toByte(), 0x00.toByte(), 0x00.toByte(), 0x00.toByte(), 0x01.toByte(), 0x02.toByte(),
        0x03.toByte(), 0x04.toByte(), 0x05.toByte(), 0x06.toByte(), 0x07.toByte(), 0x08.toByte(),
        0x09.toByte(), 0x0A.toByte(), 0x0B.toByte(), 0xFF.toByte(), 0xDA.toByte(), 0x00.toByte(),
        0x08.toByte(), 0x01.toByte(), 0x01.toByte(), 0x00.toByte(), 0x00.toByte(), 0x3F.toByte(),
        0x00.toByte(), 0xBF.toByte(), 0x80.toByte(), 0xFF.toByte(), 0xD9.toByte()
    )
)

/**
 * Base class containing the shared liveness verification and sequential pose capture state machine for FaceNet.
 *
 * Implements:
 * - Sequential capture of the caller-requested [poses] in order (defaulting to `[FacePose.FRONT]`).
 * - Passive liveness verification on [FacePose.FRONT]: evaluates `MiniFASNetV2` anti-spoofing
 *   (`livenessScore >= passiveLivenessThreshold`) while the user looks straight at the camera.
 * - Directional head-pose guidance and capture for [FacePose.LOOK_LEFT], [FacePose.LOOK_RIGHT],
 *   [FacePose.LOOK_UP], and [FacePose.LOOK_DOWN].
 * - High-resolution portrait photo capture for each pose across 2 consecutive valid frames.
 * - Dynamic visual feedback via [OverlayFrame] and segmented ring.
 *
 * @property config model and threshold configuration for detection and passive liveness checks.
 * @property debug whether debug overlays and tap-to-complete shortcuts are enabled.
 * @property matcherName stable machine identifier for this face matcher implementation.
 * @property matcherDisplayName human-readable display name for this face matcher implementation.
 * @property clock time source returning epoch milliseconds.
 * @property enablePoseSmoothing whether temporal smoothing is applied to head-pose estimates.
 */
abstract class FaceNetLivenessSessionBase<TFace : DetectedFacePose>(
    val config: FaceNetModelConfig,
    poses: List<FacePose> = listOf(FacePose.FRONT),
    val debug: Boolean = false,
    val matcherName: String = "facenet",
    val matcherDisplayName: String = "MobileFaceNet",
    val clock: () -> Long = { Clock.System.now().toEpochMilliseconds() },
    randomSeed: Long = clock(),
    val enablePoseSmoothing: Boolean = true
) : FaceMatcherLivenessSession(poses) {

    /**
     * Lifecycle phases of a liveness and pose-capture session.
     */
    enum class Phase {
        /** Waiting for the first camera frame to finish loading ML pipelines. */
        INITIALIZING,
        /** Guiding the user through the requested [poses] and checking passive liveness. */
        POSITIONING,
        /** All requested poses were captured successfully. */
        COMPLETED,
        /** Liveness or pose capture timed out or encountered an unrecoverable error. */
        FAILED
    }

    /**
     * Current lifecycle phase of this liveness session.
     */
    var phase = Phase.INITIALIZING
        protected set

    /**
     * Zero-based index of the pose currently being captured in [poses].
     */
    var currentPoseIndex = 0
        protected set

    private val capturedImagesMap = mutableMapOf<FacePose, ByteString>()

    private var startTime: Long? = null
    private var phaseStartTime: Long = 0L

    /**
     * Whether [cancel] has been called on this session.
     */
    @Volatile
    var isCancelled: Boolean = false
        protected set

    /**
     * Highest passive anti-spoofing liveness score observed during this session.
     */
    var bestLivenessScore: Float = 0.0f
        protected set
    private var initializationAttempted = false

    private var currentRingSegments: List<RingSegment> = RingSegment.defaultSegments
    internal val ringSegments: List<RingSegment>
        get() = currentRingSegments

    private var missedFaceFrames = 0
    private var consecutiveMatchFrames = 0
    private var straightFaceStartTime: Long? = null
    private val headPoseFilter = HeadPoseFilter()
    @Volatile
    private var cheatModeRequested = false

    /**
     * Maximum time in milliseconds allowed per pose/liveness step before timing out.
     */
    val livenessTimeoutMs = 8000L

    /**
     * Maximum overall session duration in milliseconds before timing out.
     */
    val sessionTimeoutMs = 25000L

    init {
        updateState(
            message = withStepSuffix(getPosePromptText(poses[0])),
            status = FaceMatcherLivenessPromptState.Status.IN_PROGRESS
        )
    }

    private fun FacePose.toChallengeDirection(): ChallengeDirection = when (this) {
        FacePose.FRONT -> ChallengeDirection.CENTER
        FacePose.LOOK_LEFT -> ChallengeDirection.LEFT
        FacePose.LOOK_RIGHT -> ChallengeDirection.RIGHT
        FacePose.LOOK_UP -> ChallengeDirection.UP
        FacePose.LOOK_DOWN -> ChallengeDirection.DOWN
    }

    private fun getPosePromptText(pose: FacePose): String = when (pose) {
        FacePose.FRONT -> "Position your face and look at the camera"
        FacePose.LOOK_LEFT -> getChallengePromptText(ChallengeDirection.LEFT)
        FacePose.LOOK_RIGHT -> getChallengePromptText(ChallengeDirection.RIGHT)
        FacePose.LOOK_UP -> getChallengePromptText(ChallengeDirection.UP)
        FacePose.LOOK_DOWN -> getChallengePromptText(ChallengeDirection.DOWN)
    }

    private fun withStepSuffix(baseMessage: String): String {
        return if (poses.size > 1) {
            "$baseMessage (Step ${currentPoseIndex + 1} of ${poses.size})"
        } else {
            baseMessage
        }
    }

    /**
     * Initializes platform-specific detector and interpreter pipelines.
     */
    protected abstract suspend fun initializePipeline()

    /**
     * Detects faces in [frame].
     *
     * @param frame camera frame to inspect for faces.
     * @return list of detected faces in [frame].
     */
    protected abstract suspend fun detectFaces(frame: CameraFrame): List<TFace>

    /**
     * Computes the passive anti-spoofing liveness score (real face probability in `[0.0, 1.0]`)
     * for [face] in [frame].
     *
     * @param frame camera frame containing [face].
     * @param face detected face to evaluate for passive liveness.
     * @return bona fide probability in `[0.0, 1.0]`, or `null` if unavailable (defaults to `1.0f`).
     */
    protected open suspend fun computeLivenessScore(frame: CameraFrame, face: TFace): Float? = 1.0f

    /**
     * Releases platform resources when session is closed or cancelled.
     */
    protected abstract fun onSessionClosed()

    /**
     * Captures a high-resolution upright portrait photo from [frame].
     *
     * @param frame camera frame to capture from.
     * @return encoded high-resolution upright portrait image bytes, or `null` if capture fails.
     */
    protected abstract suspend fun captureHighResolutionImage(frame: CameraFrame): ByteString?

    /**
     * Renders an [OverlayFrame] for [frame] depicting [faces], current ring progress, and optional
     * passive liveness diagnostics.
     *
     * @param frame current camera frame being processed.
     * @param faces detected faces with head pose estimates.
     * @param currentLivenessScore latest passive anti-spoofing score, if evaluated.
     * @return rendered [OverlayFrame], or `null` if no overlay should be displayed.
     */
    protected open fun createOverlay(
        frame: CameraFrame,
        faces: List<TFace>,
        currentLivenessScore: Float? = null
    ): OverlayFrame? {
        return renderOverlay(
            frame = frame,
            faces = faces,
            ringSegments = currentRingSegments,
            debug = debug,
            currentSimilarity = null,
            bestSimilarity = 0f,
            matchThreshold = config.matchThreshold,
            currentLivenessScore = currentLivenessScore,
            livenessThreshold = config.passiveLivenessThreshold
        )
    }

    private val frameMutex = Mutex()

    override suspend fun feedFrame(frame: CameraFrame) {
        if (isCancelled || state.value.status == FaceMatcherLivenessPromptState.Status.SUCCESS ||
            state.value.status == FaceMatcherLivenessPromptState.Status.FAILED) {
            return
        }

        if (!frameMutex.tryLock()) {
            return
        }

        try {
            processFrame(frame)
        } finally {
            frameMutex.unlock()
        }
    }

    private suspend fun processFrame(frame: CameraFrame) {
        val now = clock()
        if (startTime == null) {
            startTime = now
            phaseStartTime = now
        }

        if (phase == Phase.INITIALIZING) {
            if (!initializationAttempted) {
                initializationAttempted = true
                try {
                    initializePipeline()
                    phase = Phase.POSITIONING
                    phaseStartTime = now
                    val initialPose = poses[currentPoseIndex]
                    if (initialPose != FacePose.FRONT) {
                        currentRingSegments = computeDirectionSegments(initialPose.toChallengeDirection(), 0.0f)
                    }
                    updateState(
                        message = withStepSuffix(getPosePromptText(initialPose))
                    )
                } catch (e: Exception) {
                    Logger.e(TAG, "Failed to initialize pipeline", e)
                    failSession(e.message ?: "Could not start camera pipeline")
                    return
                }
            } else {
                return
            }
        }

        if (cheatModeRequested) {
            val photoBytes = captureHighResolutionImage(frame) ?: fallbackJpegBytes
            phase = Phase.COMPLETED
            headPoseFilter.reset()
            currentRingSegments = List(RingSegment.NUM_SEGMENTS) {
                RingSegment(color = RingSegment.COLOR_GREEN, scale = 1.2f)
            }
            updateState(
                message = "Portrait captured",
                status = FaceMatcherLivenessPromptState.Status.SUCCESS,
                capturedImages = poses.associateWith { photoBytes },
                overlay = createOverlay(frame, emptyList(), null)
            )
            return
        }

        if (now - startTime!! > sessionTimeoutMs) {
            currentRingSegments = List(RingSegment.NUM_SEGMENTS) {
                RingSegment(color = RingSegment.COLOR_RED, scale = 1.0f)
            }
            failSession(
                message = "Liveness check timed out - please try again",
                overlay = createOverlay(frame, emptyList(), null)
            )
            return
        }

        val detectedFaces = detectFaces(frame)

        if (isCancelled) return

        if (detectedFaces.isEmpty()) {
            missedFaceFrames++
            consecutiveMatchFrames = 0
            straightFaceStartTime = null

            val overlay = createOverlay(frame, emptyList(), null)
            if (missedFaceFrames >= 3) {
                headPoseFilter.reset()
                if (phase == Phase.POSITIONING) {
                    updateState(
                        message = "No face detected",
                        overlay = overlay
                    )
                }
            } else {
                updateState(overlay = overlay)
            }
            return
        }

        if (detectedFaces.size > 1) {
            missedFaceFrames = 0
            consecutiveMatchFrames = 0
            straightFaceStartTime = null
            headPoseFilter.reset()
            currentRingSegments = RingSegment.defaultSegments
            val overlay = createOverlay(frame, detectedFaces, null)
            updateState(
                message = "Ensure only one person is in the frame",
                overlay = overlay
            )
            return
        }

        missedFaceFrames = 0
        val rawFace = detectedFaces[0]
        val (yaw, pitch, roll) = if (enablePoseSmoothing) {
            headPoseFilter.filter(
                yaw = rawFace.yaw,
                pitch = rawFace.pitch,
                roll = rawFace.roll,
                timestampMillis = now
            )
        } else {
            Triple(rawFace.yaw, rawFace.pitch, rawFace.roll)
        }

        @Suppress("UNCHECKED_CAST")
        val face = if (enablePoseSmoothing && rawFace is BlazeFaceDetection) {
            rawFace.copy(yaw = yaw, pitch = pitch, roll = roll) as TFace
        } else {
            rawFace
        }
        val faces = listOf(face)

        val isFacingStraight = abs(yaw) < 12.0f && abs(pitch) < 12.0f && abs(roll) < 15.0f
        var currentLiveness: Float? = null

        if (isCancelled) return

        if (isFacingStraight) {
            try {
                val liveness = computeLivenessScore(frame, face)
                if (liveness != null) {
                    currentLiveness = liveness
                    if (liveness > bestLivenessScore) {
                        bestLivenessScore = liveness
                    }
                }
            } catch (e: Exception) {
                if (!isCancelled) {
                    Logger.w(TAG, "Failed to compute liveness score from camera frame", e)
                }
            }
        }

        if (isCancelled) return

        when (phase) {
            Phase.POSITIONING -> {
                val targetPose = poses[currentPoseIndex]
                if (targetPose == FacePose.FRONT) {
                    val elapsed = now - phaseStartTime
                    val pulse = (sin(elapsed / 250.0) * 0.35 + 0.65).toFloat()
                    val pulseColor = RingSegment.lerpColor(RingSegment.COLOR_DARK_GRAY, RingSegment.COLOR_BLUE, pulse)

                    if (isFacingStraight) {
                        val straightStart = straightFaceStartTime ?: run {
                            straightFaceStartTime = now
                            now
                        }

                        val isLive = currentLiveness != null && currentLiveness >= config.passiveLivenessThreshold
                        if (isLive) {
                            consecutiveMatchFrames++
                            if (consecutiveMatchFrames >= 2) {
                                val photoBytes = captureHighResolutionImage(frame)
                                if (photoBytes == null) {
                                    failSession("Could not capture portrait photo")
                                    return
                                }
                                capturedImagesMap[FacePose.FRONT] = photoBytes
                                advanceToNextPoseOrComplete(frame, faces, currentLiveness, now)
                                return
                            } else {
                                currentRingSegments = List(RingSegment.NUM_SEGMENTS) {
                                    RingSegment(color = RingSegment.COLOR_GREEN, scale = 1.15f)
                                }
                                val overlay = createOverlay(frame, faces, currentLiveness)
                                updateState(
                                    message = withStepSuffix("Hold still..."),
                                    overlay = overlay
                                )
                            }
                        } else {
                            consecutiveMatchFrames = 0
                            if (now - straightStart > livenessTimeoutMs) {
                                currentRingSegments = List(RingSegment.NUM_SEGMENTS) {
                                    RingSegment(color = RingSegment.COLOR_RED, scale = 1.0f)
                                }
                                val overlay = createOverlay(frame, faces, currentLiveness)
                                failSession(
                                    message = "Liveness check failed - ensure you are not using a photo or screen",
                                    overlay = overlay
                                )
                                return
                            }
                            currentRingSegments = List(RingSegment.NUM_SEGMENTS) {
                                RingSegment(color = pulseColor, scale = 1.0f)
                            }
                            val overlay = createOverlay(frame, faces, currentLiveness)
                            updateState(
                                message = withStepSuffix("Hold still and look directly at the camera..."),
                                overlay = overlay
                            )
                        }
                    } else {
                        straightFaceStartTime = null
                        consecutiveMatchFrames = 0
                        val prompt = when {
                            yaw > 12f -> "Turn your head slightly to the right"
                            yaw < -12f -> "Turn your head slightly to the left"
                            pitch > 12f -> "Tilt your head slightly down"
                            pitch < -12f -> "Tilt your head slightly up"
                            roll > 15f || roll < -15f -> "Keep your head level"
                            else -> "Look directly at the camera"
                        }
                        currentRingSegments = List(RingSegment.NUM_SEGMENTS) {
                            RingSegment(color = pulseColor, scale = 1.0f)
                        }
                        val overlay = createOverlay(frame, faces, currentLiveness)
                        updateState(
                            message = withStepSuffix(prompt),
                            overlay = overlay
                        )
                    }
                } else {
                    val direction = targetPose.toChallengeDirection()
                    val progress = computeChallengeProgress(direction, yaw, pitch)
                    currentRingSegments = computeDirectionSegments(direction, progress)

                    if (progress >= 1.0f) {
                        consecutiveMatchFrames++
                        if (consecutiveMatchFrames >= 2) {
                            val photoBytes = captureHighResolutionImage(frame)
                            if (photoBytes == null) {
                                failSession("Could not capture portrait photo")
                                return
                            }
                            capturedImagesMap[targetPose] = photoBytes
                            advanceToNextPoseOrComplete(frame, faces, currentLiveness, now)
                            return
                        } else {
                            val overlay = createOverlay(frame, faces, currentLiveness)
                            updateState(
                                message = withStepSuffix("Hold still..."),
                                overlay = overlay
                            )
                        }
                    } else {
                        consecutiveMatchFrames = 0
                        val overlay = createOverlay(frame, faces, currentLiveness)
                        updateState(
                            message = withStepSuffix(getPosePromptText(targetPose)),
                            overlay = overlay
                        )
                    }
                }
            }

            Phase.COMPLETED, Phase.FAILED, Phase.INITIALIZING -> {}
        }
    }

    private fun advanceToNextPoseOrComplete(
        frame: CameraFrame,
        faces: List<TFace>,
        currentLiveness: Float?,
        now: Long
    ) {
        currentPoseIndex++
        consecutiveMatchFrames = 0
        straightFaceStartTime = null
        phaseStartTime = now
        if (currentPoseIndex >= poses.size) {
            phase = Phase.COMPLETED
            headPoseFilter.reset()
            currentRingSegments = List(RingSegment.NUM_SEGMENTS) {
                RingSegment(color = RingSegment.COLOR_GREEN, scale = 1.2f)
            }
            val successOverlay = createOverlay(frame, faces, currentLiveness)
            updateState(
                message = "Portrait captured",
                status = FaceMatcherLivenessPromptState.Status.SUCCESS,
                capturedImages = capturedImagesMap.toMap(),
                overlay = successOverlay
            )
        } else {
            val nextPose = poses[currentPoseIndex]
            currentRingSegments = if (nextPose == FacePose.FRONT) {
                RingSegment.defaultSegments
            } else {
                computeDirectionSegments(nextPose.toChallengeDirection(), 0.0f)
            }
            val nextOverlay = createOverlay(frame, faces, currentLiveness)
            updateState(
                message = withStepSuffix(getPosePromptText(nextPose)),
                status = FaceMatcherLivenessPromptState.Status.IN_PROGRESS,
                overlay = nextOverlay
            )
        }
    }

    /**
     * Transitions the session to [Phase.FAILED] and updates the UI state with [message] and optional [overlay].
     *
     * @param message user-visible failure message.
     * @param overlay optional overlay frame to display alongside the failure state.
     */
    protected fun failSession(
        message: String,
        overlay: OverlayFrame? = null
    ) {
        phase = Phase.FAILED
        headPoseFilter.reset()
        updateState(
            message = message,
            status = FaceMatcherLivenessPromptState.Status.FAILED,
            overlay = overlay
        )
    }

    override fun onTouchEvent(x: Float, y: Float) {
        if (!debug) return
        if (isCancelled || state.value.status != FaceMatcherLivenessPromptState.Status.IN_PROGRESS) return

        cheatModeRequested = true
        phase = Phase.COMPLETED
        headPoseFilter.reset()
        currentRingSegments = List(RingSegment.NUM_SEGMENTS) {
            RingSegment(color = RingSegment.COLOR_GREEN, scale = 1.2f)
        }
        updateState(
            message = "Portrait captured",
            status = FaceMatcherLivenessPromptState.Status.SUCCESS,
            capturedImages = poses.associateWith { fallbackJpegBytes }
        )
    }

    override fun cancel() {
        isCancelled = true
        headPoseFilter.reset()
        if (frameMutex.tryLock()) {
            try {
                onSessionClosed()
            } finally {
                frameMutex.unlock()
            }
        }
    }
}
