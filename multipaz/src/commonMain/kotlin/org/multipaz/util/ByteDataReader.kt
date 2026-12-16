package org.multipaz.util

import kotlinx.io.bytestring.ByteString

/**
 * This class provides methods for reading various data types from a [ByteString].
 *
 * It maintains an internal cursor that indicates the current reading position within the byte string. The `peek...()`
 * methods allow reading data without moving the cursor, while the `get...()` methods read and advance the cursor.
 *
 * @constructor Creates a ByteDataReader with a given byte string.
 *
 * @param byteString The byte string to read from.
 */
class ByteDataReader(val byteString: ByteString) {

    /**
     * Current position in the byte string.
     */
    private var cursor: Int = 0

    /**
     * Checks if the end of the byte string has been reached.
     *
     * @return `true` if the cursor is at or beyond the end of the byte string, `false` otherwise.
     */
    fun exhausted(): Boolean = cursor >= byteString.size

    /**
     * Skips a specified number of bytes in the byte string.
     *
     * @param numBytes The number of bytes to skip.
     * @return This ByteDataReader instance to chain method calls.
     *
     * @throws IllegalArgumentException If `numBytes` is negative or would extend beyond the end of the
     *     byte string to indicate potential code error in calculating the skipping distance.
     */
    fun skip(numBytes: Int): ByteDataReader {
        if (numBytes >= 0 && cursor <= byteString.size - numBytes) cursor += numBytes
        else throw IllegalArgumentException()

        return this
    }

    /**
     * Gets the number of bytes remaining to be read from the current cursor position.
     *
     * @return The number of remaining bytes.
     */
    fun numBytesRemaining(): Int = byteString.size - cursor

    /**
     * Reads an Int8 value from the byte string without advancing the cursor.
     *
     * @return The Byte value at the current cursor position.
     */
    fun peekInt8(): Byte = byteString[cursor]

    /**
     * Reads an Int16 value from the byte string without advancing the cursor.
     *
     * @return The Int16 value at the current cursor position.
     */
    fun peekInt16(): Short = byteString.withUnsafeByteArray { it.getInt16(cursor) }

    /**
     * Reads an Int16 value in little-endian order from the byte string without advancing the cursor.
     *
     * @return The Int16 value at the current cursor position.
     */
    fun peekInt16Le(): Short = byteString.withUnsafeByteArray { it.getInt16Le(cursor) }

    /**
     * Reads an Int32 value from the byte string without advancing the cursor.
     *
     * @return The Int32 value at the current cursor position.
     */
    fun peekInt32(): Int = byteString.withUnsafeByteArray { it.getInt32(cursor) }

    /**
     * Reads an Int32 value in little-endian order from the byte string without advancing the cursor.
     *
     * @return The Int32 value at the current cursor position.
     */
    fun peekInt32Le(): Int = byteString.withUnsafeByteArray { it.getInt32Le(cursor) }

    /**
     * Reads an Int64 value from the byte string without advancing the cursor.
     *
     * @return The Int64 value at the current cursor position.
     */
    fun peekInt64(): Long = byteString.withUnsafeByteArray { it.getInt64(cursor) }

    /**
     * Reads an Int64 value in little-endian order from the byte string without advancing the cursor.
     *
     * @return The Int64 value at the current cursor position.
     */
    fun peekInt64Le(): Long = byteString.withUnsafeByteArray { it.getInt64Le(cursor) }

    /**
     * Reads a UInt8 value from the byte string without advancing the cursor.
     *
     * @return The UInt8 value at the current cursor position.
     */
    fun peekUInt8(): UByte = byteString.withUnsafeByteArray { it.getUInt8(cursor) }

    /**
     * Reads a UInt16 value from the byte string without advancing the cursor.
     *
     * @return The UInt16 value at the current cursor position.
     */
    fun peekUInt16(): UShort = byteString.withUnsafeByteArray { it.getUInt16(cursor) }

    /**
     * Reads a UInt16 value in little-endian order from the byte string without advancing the cursor.
     *
     * @return The UInt16 value at the current cursor position.
     */
    fun peekUInt16Le(): UShort = byteString.withUnsafeByteArray { it.getUInt16Le(cursor) }

    /**
     * Reads a UInt32 value from the byte string without advancing the cursor.
     *
     * @return The UInt32 value at the current cursor position.
     */
    fun peekUInt32(): UInt = byteString.withUnsafeByteArray { it.getUInt32(cursor) }

    /**
     * Reads a UInt32 value in little-endian order from the byte string without advancing the cursor.
     *
     * @return The UInt32 value at the current cursor position.
     */
    fun peekUInt32Le(): UInt = byteString.withUnsafeByteArray { it.getUInt32Le(cursor) }

    /**
     * Reads a UInt64 value from the byte string without advancing the cursor.
     *
     * @return The UInt64 value at the current cursor position.
     */
    fun peekUInt64(): ULong = byteString.withUnsafeByteArray { it.getUInt64(cursor) }

    /**
     * Reads a UInt64 value in little-endian order from the byte string without advancing the cursor.
     *
     * @return The UInt64 value at the current cursor position.
     */
    fun peekUInt64Le(): ULong = byteString.withUnsafeByteArray { it.getUInt64Le(cursor) }

    /**
     * Reads a [ByteString] from the byte string without advancing the cursor.
     *
     * @param numBytes The number of bytes to read.
     * @return A [ByteString] containing the bytes.
     *
     * @throws IllegalArgumentException If `numBytes` is negative or if the requested range (cursor + numBytes)
     *    extends beyond the bounds of the [ByteString].
     */
    fun peekByteString(numBytes: Int): ByteString {
        require(numBytes >= 0) { "Number of bytes must be non-negative" }
        require(numBytes <= byteString.size - cursor) {
            "Offset and number of bytes must be within the bounds of the byte string"
        }
        return byteString.substring(cursor, cursor + numBytes)
    }

    /**
     * Reads a String from the byte string without advancing the cursor.
     *
     * @param numBytes The number of bytes to read.
     * @return A String containing the decoded characters.
     *
     * @throws IndexOutOfBoundsException If the requested range (cursor + numBytes) extends beyond
     *     the bounds of the [ByteString].
     * @throws IllegalArgumentException If `numBytes` is negative.
     * @throws CharacterCodingException If the bytes do not form a valid UTF-8 sequence.
     */
    fun peekString(numBytes: Int): String = byteString.withUnsafeByteArray { it.getString(cursor, numBytes) }

    /**
     * Reads an Int8 value from the byte array and advances the cursor.
     *
     * @return The Int8 value at the current cursor position.
     */
    fun getInt8(): Byte = peekInt8().also { cursor += Byte.SIZE_BYTES }

    /**
     * Reads an Int16 value from the byte array and advances the cursor.
     *
     * @return The Int16 value at the current cursor position.
     */
    fun getInt16(): Short = peekInt16().also { cursor += Short.SIZE_BYTES }

    /**
     * Reads an Int16 value in little-endian order from the byte array and advances the cursor.
     *
     * @return The Int16 value at the current cursor position.
     */
    fun getInt16Le(): Short = peekInt16Le().also { cursor += Short.SIZE_BYTES }

    /**
     * Reads an Int32 value from the byte array and advances the cursor.
     *
     * @return The Int32 value at the current cursor position.
     */
    fun getInt32(): Int = peekInt32().also { cursor += Int.SIZE_BYTES }

    /**
     * Reads an Int32 value in little-endian order from the byte array and advances the cursor.
     *
     * @return The Int32 value at the current cursor position.
     */
    fun getInt32Le(): Int = peekInt32Le().also { cursor += Int.SIZE_BYTES }

    /**
     * Reads an Int64 value from the byte array and advances the cursor.
     *
     * @return The Int64 value at the current cursor position.
     */
    fun getInt64(): Long = peekInt64().also { cursor += Long.SIZE_BYTES }

    /**
     * Reads an Int64 value in little-endian order from the byte array and advances the cursor.
     *
     * @return The Int64 value at the current cursor position.
     */
    fun getInt64Le(): Long = peekInt64Le().also { cursor += Long.SIZE_BYTES }

    /**
     * Reads a UInt8 value from the byte array and advances the cursor.
     *
     * @return The UInt8 value at the current cursor position.
     */
    fun getUInt8(): UByte = peekUInt8().also { cursor += UByte.SIZE_BYTES }

    /**
     * Reads a UInt16 value from the byte array and advances the cursor.
     *
     * @return The UInt16 value at the current cursor position.
     */
    fun getUInt16(): UShort = peekUInt16().also { cursor += UShort.SIZE_BYTES }

    /**
     * Reads a UInt16 value in little-endian order from the byte array and advances the cursor.
     *
     * @return The UInt16 value at the current cursor position.
     */
    fun getUInt16Le(): UShort = peekUInt16Le().also { cursor += UShort.SIZE_BYTES }

    /**
     * Reads a UInt32 value from the byte array and advances the cursor.
     *
     * @return The UInt32 value at the current cursor position.
     */
    fun getUInt32(): UInt = peekUInt32().also { cursor += UInt.SIZE_BYTES }

    /**
     * Reads a UInt32 value in little-endian order from the byte array and advances the cursor.
     *
     * @return The UInt32 value at the current cursor position.
     */
    fun getUInt32Le(): UInt = peekUInt32Le().also { cursor += UInt.SIZE_BYTES }

    /**
     * Reads a UInt64 value from the byte array and advances the cursor.
     *
     * @return The UInt64 value at the current cursor position.
     */
    fun getUInt64(): ULong = peekUInt64().also { cursor += ULong.SIZE_BYTES }

    /**
     * Reads a UInt64 value in little-endian order from the byte array and advances the cursor.
     *
     * @return The UInt64 value at the current cursor position.
     */
    fun getUInt64Le(): ULong = peekUInt64Le().also { cursor += ULong.SIZE_BYTES }

    /**
     * Reads a ByteString from the byte array and advances the cursor.
     *
     * @param numBytes The number of bytes to read.
     * @return A ByteString containing the bytes.
     *
     * @throws IllegalArgumentException If the `numBytes` is negative or if the requested range (cursor + numBytes)
     *     extends beyond the bounds of the `ByteArray`.
     */
    fun getByteString(numBytes: Int): ByteString = peekByteString(numBytes).also { cursor += numBytes }

    /**
     * Reads a String from the byte array and advances the cursor.
     *
     * @param numBytes The number of bytes to read.
     * @return A String containing the decoded characters.
     *
     * @throws IllegalArgumentException If the `numBytes` is negative or if the requested range (cursor + numBytes)
     *     extends beyond the bounds of the `ByteArray`.
     */
    fun getString(numBytes: Int): String = peekString(numBytes).also { cursor += numBytes }

}