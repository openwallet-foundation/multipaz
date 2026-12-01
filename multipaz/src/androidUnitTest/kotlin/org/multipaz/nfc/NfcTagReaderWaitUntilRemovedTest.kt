package org.multipaz.nfc

import android.app.Application
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.multipaz.context.initializeApplication
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.resume
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Unit tests for [NfcTagReaderAndroidImpl] (built-in Android NFC reader mode)
 * [NfcTagReader.waitUntilRemoved] and post-scan teardown lifecycle.
 *
 * The cross-platform [NfcTagReaderUsb] and [CcidDriver] tests live in `commonTest`
 * ([NfcTagReaderUsbTest]).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class NfcTagReaderWaitUntilRemovedTest {

    @BeforeTest
    fun setUp() {
        // scanNfcWithPromptDialog() accesses applicationContext for haptic feedback when no dialog UI is bound.
        initializeApplication(Application())
    }

    /**
     * Calling [NfcTagReaderAndroidImpl.waitUntilRemoved] before any scan has connected to an
     * `IsoDep` tag should return immediately.
     */
    @Test
    fun androidWaitUntilRemovedBeforeAnyScanReturnsImmediately() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val reader = NfcTagReaderAndroidImpl(
            backgroundScope = backgroundScope,
            ioDispatcher = dispatcher,
        )
        reader.waitUntilRemoved()
    }

    /**
     * Verifies that [NfcTagReaderAndroidImpl.waitUntilRemoved] cancels `disableReaderModeJob` on
     * entry so Android reader mode stays active for as long as the `IsoDep` tag remains connected
     * (even well past `disableReaderModeDelay`), and disables reader mode once—immediately—as soon
     * as the tag disconnects.
     */
    @Test
    fun androidWaitUntilRemovedSuspendsPastDisableDelayUntilTagDisconnected() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val tagConnected = AtomicBoolean(true)
        val disableCount = AtomicInteger(0)
        val reader = NfcTagReaderAndroidImpl(
            disableReaderModeDelay = 500.milliseconds,
            pollInterval = 50.milliseconds,
            backgroundScope = backgroundScope,
            ioDispatcher = dispatcher,
        )

        val result = reader.runScanSession(
            message = null,
            enableReaderMode = { _, _, continuation ->
                reader.onTagConnected { tagConnected.get() }
                continuation.resume("scanned")
            },
            disableReaderMode = {
                disableCount.incrementAndGet()
            }
        )
        assertEquals("scanned", result)
        assertEquals(0, disableCount.get())

        val waitDeferred = async(dispatcher) {
            reader.waitUntilRemoved()
        }
        runCurrent()

        // Hold tag connected past 3x disableReaderModeDelay (1500ms vs 500ms); reader mode must
        // remain enabled so Android does not drop IsoDep or re-dispatch the tag to the OS.
        advanceTimeBy(1500.milliseconds)
        runCurrent()
        assertFalse(waitDeferred.isCompleted)
        assertEquals(0, disableCount.get())

        // Simulate tag leaving the RF field (IsoDep.isConnected == false).
        tagConnected.set(false)
        advanceTimeBy(50.milliseconds)
        runCurrent()
        waitDeferred.await()
        assertEquals(1, disableCount.get())

        // Calling waitUntilRemoved() a second time is a no-op and does not disable again.
        reader.waitUntilRemoved()
        assertEquals(1, disableCount.get())
    }

    /**
     * Verifies that cancelling an active Android NFC scan disables reader mode immediately instead
     * of keeping reader mode enabled for `disableReaderModeDelay`, and clears tag state so
     * [NfcTagReaderAndroidImpl.waitUntilRemoved] returns immediately.
     */
    @Test
    fun androidCancelledScanDisablesReaderModeImmediately() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val disableCount = AtomicInteger(0)
        val scanStarted = CompletableDeferred<Unit>()
        val reader = NfcTagReaderAndroidImpl(
            disableReaderModeDelay = 5.seconds,
            pollInterval = 50.milliseconds,
            backgroundScope = backgroundScope,
            ioDispatcher = dispatcher,
        )

        val scanDeferred = async(dispatcher) {
            reader.runScanSession<String>(
                message = null,
                enableReaderMode = { _, _, _ ->
                    // Stay suspended until cancelled.
                    scanStarted.complete(Unit)
                },
                disableReaderMode = {
                    disableCount.incrementAndGet()
                }
            )
        }
        runCurrent()
        scanStarted.await()
        scanDeferred.cancel()
        assertFailsWith<CancellationException> {
            scanDeferred.await()
        }
        assertEquals(1, disableCount.get())

        reader.waitUntilRemoved()
        assertEquals(1, disableCount.get())
    }

    /**
     * Verifies that starting a second Android scan before the first scan's `disableReaderModeDelay`
     * expires cancels the first scan's pending disable job so it cannot disable reader mode while
     * the second scan is actively scanning or waiting for tag removal.
     */
    @Test
    fun androidBackToBackScansDoNotDisableActiveSecondScan() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val disableScan1Count = AtomicInteger(0)
        val disableScan2Count = AtomicInteger(0)
        val tag2Connected = AtomicBoolean(true)
        val reader = NfcTagReaderAndroidImpl(
            disableReaderModeDelay = 500.milliseconds,
            pollInterval = 50.milliseconds,
            backgroundScope = backgroundScope,
            ioDispatcher = dispatcher,
        )

        reader.runScanSession(
            message = null,
            enableReaderMode = { _, _, continuation ->
                reader.onTagConnected { true }
                continuation.resume("scan1")
            },
            disableReaderMode = {
                disableScan1Count.incrementAndGet()
            }
        )

        // Begin scan #2 at 150ms, before scan #1's 500ms disableReaderModeJob fires.
        advanceTimeBy(150.milliseconds)
        runCurrent()
        assertEquals(0, disableScan1Count.get())

        val scan2Continuation = CompletableDeferred<CancellableContinuation<String>>()
        val scan2Deferred = async(dispatcher) {
            reader.runScanSession<String>(
                message = null,
                enableReaderMode = { _, _, continuation ->
                    scan2Continuation.complete(continuation)
                },
                disableReaderMode = {
                    disableScan2Count.incrementAndGet()
                }
            )
        }
        val cont = scan2Continuation.await()

        // Keep scan #2 active well past scan #1's original 500ms deadline; neither disable
        // callback should have run.
        advanceTimeBy(1000.milliseconds)
        runCurrent()
        assertEquals(0, disableScan1Count.get())
        assertEquals(0, disableScan2Count.get())

        reader.onTagConnected { tag2Connected.get() }
        cont.resume("scan2")

        assertEquals("scan2", scan2Deferred.await())
        assertEquals(0, disableScan1Count.get())
        assertEquals(0, disableScan2Count.get())

        // Once scan #2's tag is removed, only scan #2's disable callback runs.
        tag2Connected.set(false)
        reader.waitUntilRemoved()
        assertEquals(0, disableScan1Count.get())
        assertEquals(1, disableScan2Count.get())
    }
}
