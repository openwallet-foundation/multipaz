package org.multipaz.mdoc.transport

/**
 * Thrown when a BLE [MdocTransport] or legacy Bluetooth data transport operation cannot proceed
 * because the application lacks a required Bluetooth permission.
 *
 * On platforms where an underlying security exception is raised (such as `SecurityException` on
 * Android), it is preserved as the exception's cause.
 */
class BluetoothPermissionException : MdocTransportException {
    /**
     * Constructs a new exception.
     */
    constructor()

    /**
     * Constructs a new exception with the given detail message.
     *
     * @param message the detail message.
     */
    constructor(message: String) : super(message)

    /**
     * Constructs a new exception with the given detail message and cause.
     *
     * @param message the detail message.
     * @param cause the cause.
     */
    constructor(
        message: String,
        cause: Throwable,
    ) : super(message, cause)

    /**
     * Constructs a new exception with the given cause.
     *
     * @param cause the cause.
     */
    constructor(cause: Throwable) : super(cause)
}
