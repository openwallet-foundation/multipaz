package org.multipaz.mdoc.transport

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame

class AndroidBluetoothUtilsTest {

    @Test
    fun nullBluetoothManagerThrowsIllegalStateException() {
        assertFailsWith<IllegalStateException> {
            requireAndroidBluetoothAdapter(null)
        }
        assertFailsWith<IllegalStateException> {
            BleCentralHalAndroid(bluetoothManager = null)
        }
        assertFailsWith<IllegalStateException> {
            BlePeripheralHalAndroid(bluetoothManager = null)
        }
        assertIs<IllegalStateException>(checkAndroidBluetoothEnabled(null))
    }

    @Test
    fun checkBluetoothEnabledStateMapsEnabledDisabledAndSecurityException() {
        assertNull(checkBluetoothEnabledState { true })
        assertIs<BluetoothNotEnabledException>(checkBluetoothEnabledState { false })

        val securityException = SecurityException("missing BLUETOOTH")
        val mapped = checkBluetoothEnabledState { throw securityException }
        val perm = assertIs<BluetoothPermissionException>(mapped)
        assertSame(securityException, perm.cause)
    }

    @Test
    fun mapBluetoothFailureDistinguishesPermissionDisabledAndUnsupported() {
        val existingNotEnabled = BluetoothNotEnabledException("off")
        assertSame(
            existingNotEnabled,
            mapBluetoothFailure(isEnabled = { true }, fallbackMessage = "fallback", cause = existingNotEnabled),
        )

        val existingPermission = BluetoothPermissionException("denied")
        assertSame(
            existingPermission,
            mapBluetoothFailure(isEnabled = { false }, fallbackMessage = "fallback", cause = existingPermission),
        )

        val securityException = SecurityException("missing BLUETOOTH_SCAN")
        val fromSecurity = mapBluetoothFailure(
            isEnabled = { true },
            fallbackMessage = "scan failed",
            cause = securityException,
        )
        assertIs<BluetoothPermissionException>(fromSecurity)
        assertSame(securityException, fromSecurity.cause)

        // Null scanner/advertiser when Bluetooth is off -> BluetoothNotEnabledException
        assertIs<BluetoothNotEnabledException>(
            mapBluetoothFailure(isEnabled = { false }, fallbackMessage = "scanner unavailable"),
        )

        // Null advertiser when Bluetooth is on (e.g. advertising unsupported) -> IllegalStateException
        val unsupported = mapBluetoothFailure(isEnabled = { true }, fallbackMessage = "advertiser unavailable")
        assertIs<IllegalStateException>(unsupported)
        assertEquals("advertiser unavailable", unsupported.message)

        // TOCTOU IllegalStateException after Bluetooth turned off -> BluetoothNotEnabledException with cause
        val toctouCause = IllegalStateException("BT adapter is not turned ON")
        val toctouMapped = assertIs<BluetoothNotEnabledException>(
            mapBluetoothFailure(
                isEnabled = { false },
                fallbackMessage = "startScan failed",
                cause = toctouCause,
            ),
        )
        assertSame(toctouCause, toctouMapped.cause)

        // IllegalStateException while Bluetooth is still on -> IllegalStateException with cause
        val cause = IllegalStateException("internal stack error")
        val whileOn = mapBluetoothFailure(
            isEnabled = { true },
            fallbackMessage = "startScan failed",
            cause = cause,
        )
        assertIs<IllegalStateException>(whileOn)
        assertSame(cause, whileOn.cause)

        // Missing adapter callback -> IllegalStateException
        assertIs<IllegalStateException>(
            mapBluetoothFailure(isEnabled = null, fallbackMessage = "no adapter"),
        )
    }

    @Test
    fun runBluetoothCleanupSafelyIgnoresSecurityAndIllegalStateOnly() {
        runBluetoothCleanupSafely("Test", "stopping scan") {
            throw SecurityException("no permission")
        }
        runBluetoothCleanupSafely("Test", "stopping scan") {
            throw IllegalStateException("adapter off")
        }
        assertFailsWith<IllegalArgumentException> {
            runBluetoothCleanupSafely("Test", "stopping scan") {
                throw IllegalArgumentException("unexpected")
            }
        }
    }
}
