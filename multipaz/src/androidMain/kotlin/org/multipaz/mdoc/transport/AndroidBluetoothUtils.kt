package org.multipaz.mdoc.transport

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import org.multipaz.context.applicationContext
import org.multipaz.util.Logger

internal fun getAndroidBluetoothManager(): BluetoothManager? =
    applicationContext.getSystemService(BluetoothManager::class.java)

internal fun requireAndroidBluetoothAdapter(bluetoothManager: BluetoothManager?): BluetoothAdapter =
    bluetoothManager?.adapter
        ?: throw IllegalStateException("Bluetooth is not available on this device")

internal fun checkAndroidBluetoothEnabled(bluetoothManager: BluetoothManager?): Throwable? {
    val adapter = bluetoothManager?.adapter
        ?: return IllegalStateException("Bluetooth is not available on this device")
    return checkBluetoothEnabledState { adapter.isEnabled }
}

internal fun checkBluetoothEnabledState(isEnabled: () -> Boolean): Throwable? =
    try {
        if (!isEnabled()) {
            BluetoothNotEnabledException("Bluetooth is not enabled")
        } else {
            null
        }
    } catch (e: SecurityException) {
        BluetoothPermissionException("Missing Bluetooth permission to query adapter state", e)
    }

internal fun mapAndroidBluetoothNullOrError(
    adapter: BluetoothAdapter?,
    fallbackMessage: String,
    cause: Throwable? = null,
): Throwable = mapBluetoothFailure(
    isEnabled = adapter?.let { { it.isEnabled } },
    fallbackMessage = fallbackMessage,
    cause = cause,
)

internal fun mapBluetoothFailure(
    isEnabled: (() -> Boolean)?,
    fallbackMessage: String,
    cause: Throwable? = null,
): Throwable {
    if (cause is BluetoothNotEnabledException || cause is BluetoothPermissionException) {
        return cause
    }
    if (cause is SecurityException) {
        return BluetoothPermissionException(fallbackMessage, cause)
    }
    if (isEnabled != null) {
        val disabledOrPermission = checkBluetoothEnabledState(isEnabled)
        if (disabledOrPermission != null) {
            return if (cause != null && disabledOrPermission is BluetoothNotEnabledException) {
                BluetoothNotEnabledException("Bluetooth is not enabled", cause)
            } else {
                disabledOrPermission
            }
        }
    }
    return if (cause != null) {
        IllegalStateException(fallbackMessage, cause)
    } else {
        IllegalStateException(fallbackMessage)
    }
}

internal inline fun runBluetoothCleanupSafely(tag: String, action: String, block: () -> Unit) {
    try {
        block()
    } catch (e: SecurityException) {
        Logger.w(tag, "Ignoring SecurityException while $action", e)
    } catch (e: IllegalStateException) {
        Logger.w(tag, "Ignoring IllegalStateException while $action", e)
    }
}
