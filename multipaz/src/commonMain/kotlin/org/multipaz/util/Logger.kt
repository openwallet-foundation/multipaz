/*
 * Copyright 2022 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.multipaz.util

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import kotlin.time.Clock
import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.TimeZone
import kotlinx.datetime.format
import kotlinx.datetime.toLocalDateTime
import kotlinx.io.Sink
import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import org.multipaz.cbor.DataItem
import org.multipaz.util.Logger.LogPrinter.Level

/**
 * Logging facility.
 */
object Logger {
    private const val TAG = "Logger"

    /**
     * Log printer interface that receives every emitted log entry. Default implementation from
     * [getPlatformLogPrinter] routes every message to the platform-specific logging facility.
     *
     * @see logPrinter
     */
    fun interface LogPrinter {
        /**
         * The log level, from the lowest to the highest priority.
         */
        enum class Level {
            /**
             * This level contains debug information, including traces of structures that may contain PII.
             *
             * This is disabled by default, use [isDebugEnabled] to enable.
             */
            DEBUG,

            /**
             * This level contains information messages which may help developers and should never contain
             * any PII since it's enabled by default.
             */
            INFO,

            /**
             * This level contains warning messages for unexpected conditions, recoverable failures, or non-fatal
             * events (such as retries, fallback behavior, or degraded functionality) that do not prevent the app
             * or operation from continuing.
             *
             * Like [INFO], this level is enabled by default and should never contain any PII.
             */
            WARNING,

            /**
             * This level contains error messages for severe issues, unhandled exceptions, or unrecoverable failures
             * where an operation or process failed to complete successfully.
             *
             * Like [INFO], this level is enabled by default and should never contain any PII.
             */
            ERROR,
        }

        /**
         * Print the given log [msg], with the [level], [tag], and an optional [throwable].
         *
         * @param level the [Level] of the log message.
         * @param tag the tag identifying the log source.
         * @param msg the log message to print.
         * @param throwable an optional [Throwable] associated with the log message, or `null`.
         */
        fun print(level: Level, tag: String, msg: String, throwable: Throwable?)
    }

    private val debugEnabledByEnvironment = isDebugEnabledByEnvironment()

    /**
     * Whether to print debug messages or not.
     *
     * If the `MULTIPAZ_DEBUG` environment variable is set to a non-empty value other than `"0"` or
     * `"false"`, this property always evaluates to `true`, overriding any value set programmatically.
     *
     * **Note**: turning on debug messages significantly increasing the amount of messages being
     * printed and these messages may include PII. Use with caution.
     *
     * Note that this is process-wide so library code should never touch this.
     */
    var isDebugEnabled = debugEnabledByEnvironment
        get() = debugEnabledByEnvironment || field

    /**
     * Optional [LogPrinter] property for overriding the default functionality with a custom
     * implementation.
     */
    var logPrinter: LogPrinter? = null

    private var fileWriter: Sink? = null
    private var fileWriterPath: Path? = null

    /**
     * Starts writing subsequent log entries to the file at [logPath].
     *
     * If logging to a file is already active, the previous file is closed first.
     *
     * @param logPath the path of the log file to write to.
     */
    fun startLoggingToFile(logPath: Path) {
        if (fileWriter != null) {
            w(TAG, "startLoggingToFile: Already logging to file $fileWriterPath")
            fileWriter!!.close()
            fileWriter = null
            fileWriterPath = null
        }
        d(TAG, "Starting logging to file $fileWriterPath")
        fileWriter = SystemFileSystem.sink(logPath).buffered()
        fileWriterPath = logPath
    }

    /**
     * Stops writing log entries to the active log file and closes it, if file logging is active.
     */
    fun stopLoggingToFile() {
        if (fileWriter == null) {
            w(TAG, "startLoggingToFile: Not logging to file")
            return
        }
        fileWriter!!.close()
        fileWriter = null
        d(TAG, "Stopped logging to file ${fileWriterPath!!.name}")
        fileWriterPath = null
    }

    internal fun prepareLine(
        level: Level,
        tag: String,
        msg: String,
        throwable: Throwable?
    ): String {
        val sb = StringBuilder()
        val now = Clock.System.now()
        val dt = now.toLocalDateTime(TimeZone.currentSystemDefault())
        val timeStamp = dt.format(LocalDateTime.Formats.ISO)
        sb.append(timeStamp)
        sb.append(": ")
        when (level) {
            Level.DEBUG -> sb.append("DEBUG")
            Level.INFO -> sb.append("INFO")
            Level.WARNING -> sb.append("WARNING")
            Level.ERROR -> sb.append("ERROR")
        }
        sb.append(": ")
        sb.append(tag)
        sb.append(": ")
        sb.append(msg)
        if (throwable != null) {
            sb.append("\nEXCEPTION: ")
            sb.append(throwable)
        }
        return sb.toString()
    }

    private fun printLine(
        level: Level,
        tag: String,
        msg: String,
        throwable: Throwable?
    ) {
        val printer = this.logPrinter ?: getPlatformLogPrinter()
        var logLine: String? = null
        printer.print(level, tag, msg, throwable)
        if (fileWriter != null) {
            if (logLine == null) {
                logLine = prepareLine(level, tag, msg, throwable)
            }
            try {
                fileWriter!!.write((logLine + "\n").encodeToByteArray())
                fileWriter!!.flush()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                printer.print(Level.ERROR, tag, "Error writing log message to file", e)
                e.printStackTrace()
            }
        }
    }

    /**
     * Logs [msg] at DEBUG level if [isDebugEnabled] is `true`.
     *
     * @param tag the tag identifying the log source.
     * @param msg the log message.
     */
    fun d(tag: String, msg: String) {
        if (isDebugEnabled) {
            printLine(Level.DEBUG, tag, msg, null)
        }
    }

    /**
     * Logs [msg] and [throwable] at DEBUG level if [isDebugEnabled] is `true`.
     *
     * @param tag the tag identifying the log source.
     * @param msg the log message.
     * @param throwable the [Throwable] associated with the log message.
     */
    fun d(tag: String, msg: String, throwable: Throwable) {
        if (isDebugEnabled) {
            printLine(Level.DEBUG, tag, msg, throwable)
        }
    }

    /**
     * Logs [msg] at INFO level.
     *
     * @param tag the tag identifying the log source.
     * @param msg the log message.
     */
    fun i(tag: String, msg: String) {
        printLine(Level.INFO, tag, msg, null)
    }

    /**
     * Logs [msg] and [throwable] at INFO level.
     *
     * @param tag the tag identifying the log source.
     * @param msg the log message.
     * @param throwable the [Throwable] associated with the log message.
     */
    fun i(tag: String, msg: String, throwable: Throwable) {
        printLine(Level.INFO, tag, msg, throwable)
    }

    /**
     * Logs [msg] at WARNING level.
     *
     * @param tag the tag identifying the log source.
     * @param msg the log message.
     */
    fun w(tag: String, msg: String) {
        printLine(Level.WARNING, tag, msg, null)
    }

    /**
     * Logs [msg] and [throwable] at WARNING level.
     *
     * @param tag the tag identifying the log source.
     * @param msg the log message.
     * @param throwable the [Throwable] associated with the log message.
     */
    fun w(tag: String, msg: String, throwable: Throwable) {
        printLine(Level.WARNING, tag, msg, throwable)
    }

    /**
     * Logs [msg] at ERROR level.
     *
     * @param tag the tag identifying the log source.
     * @param msg the log message.
     */
    fun e(tag: String, msg: String) {
        printLine(Level.ERROR, tag, msg, null)
    }

    /**
     * Logs [msg] and [throwable] at ERROR level.
     *
     * @param tag the tag identifying the log source.
     * @param msg the log message.
     * @param throwable the [Throwable] associated with the log message.
     */
    fun e(tag: String, msg: String, throwable: Throwable) {
        printLine(Level.ERROR, tag, msg, throwable)
    }

    private fun hex(level: Level, tag: String, message: String, data: ByteString) {
        val sb = "$message: ${data.size} bytes of data: " + data.toHex()
        printLine(level, tag, sb, null)
    }

    /**
     * Logs [data] as hex at DEBUG level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the hex output.
     * @param data the [ByteString] to log as hex.
     */
    fun dHex(tag: String, message: String, data: ByteString) {
        if (isDebugEnabled) {
            hex(Level.DEBUG, tag, message, data)
        }
    }

    /**
     * Logs [data] as hex at INFO level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the hex output.
     * @param data the [ByteString] to log as hex.
     */
    fun iHex(tag: String, message: String, data: ByteString) {
        hex(Level.INFO, tag, message, data)
    }

    /**
     * Logs [data] as hex at WARNING level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the hex output.
     * @param data the [ByteString] to log as hex.
     */
    fun wHex(tag: String, message: String, data: ByteString) {
        hex(Level.WARNING, tag, message, data)
    }

    /**
     * Logs [data] as hex at ERROR level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the hex output.
     * @param data the [ByteString] to log as hex.
     */
    fun eHex(tag: String, message: String, data: ByteString) {
        hex(Level.ERROR, tag, message, data)
    }

    private fun cbor(
        level: Level,
        tag: String,
        message: String,
        encodedCbor: ByteString? = null,
        dataItem: DataItem? = null
    ) {
        val bytes = encodedCbor ?: Cbor.encode(dataItem!!)
        try {
            val cdnString = if (dataItem != null) {
                Cdn.encode(dataItem, CdnGeneratorOptions.Pretty)
            } else {
                Cdn.encode(bytes, CdnGeneratorOptions.Pretty)
            }
            val sb = "$message: ${bytes.size} bytes of CBOR: " + bytes.toHex() +
                    "\n" +
                    "In Concise Diagnostic Notation:\n" +
                    cdnString
            printLine(
                level = level,
                tag = tag,
                msg = sb,
                throwable = null
            )
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            if (encodedCbor != null) {
                printLine(
                    level = level,
                    tag = tag,
                    msg = "$message: ${encodedCbor.size} bytes of invalid CBOR: ${encodedCbor.toHex()}",
                    throwable = null
                )
            } else {
                throw e
            }
        }
    }

    /**
     * Logs [encodedCbor] as hex and diagnostic notation at DEBUG level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the CBOR output.
     * @param encodedCbor the CBOR-encoded [ByteString] to log.
     */
    fun dCbor(tag: String, message: String, encodedCbor: ByteString) {
        if (isDebugEnabled) {
            cbor(Level.DEBUG, tag, message, encodedCbor = encodedCbor)
        }
    }

    /**
     * Logs [encodedCbor] as hex and diagnostic notation at INFO level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the CBOR output.
     * @param encodedCbor the CBOR-encoded [ByteString] to log.
     */
    fun iCbor(tag: String, message: String, encodedCbor: ByteString) {
        cbor(Level.INFO, tag, message, encodedCbor = encodedCbor)
    }

    /**
     * Logs [encodedCbor] as hex and diagnostic notation at WARNING level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the CBOR output.
     * @param encodedCbor the CBOR-encoded [ByteString] to log.
     */
    fun wCbor(tag: String, message: String, encodedCbor: ByteString) {
        cbor(Level.WARNING, tag, message, encodedCbor = encodedCbor)
    }

    /**
     * Logs [encodedCbor] as hex and diagnostic notation at ERROR level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the CBOR output.
     * @param encodedCbor the CBOR-encoded [ByteString] to log.
     */
    fun eCbor(tag: String, message: String, encodedCbor: ByteString) {
        cbor(Level.ERROR, tag, message, encodedCbor = encodedCbor)
    }

    /**
     * Logs [dataItem] as hex and diagnostic notation at DEBUG level if [isDebugEnabled] is `true`.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the CBOR output.
     * @param dataItem the CBOR [DataItem] to encode and log.
     */
    fun dCbor(tag: String, message: String, dataItem: DataItem) {
        if (isDebugEnabled) {
            cbor(Level.DEBUG, tag, message, dataItem = dataItem)
        }
    }

    /**
     * Logs [dataItem] as hex and diagnostic notation at INFO level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the CBOR output.
     * @param dataItem the CBOR [DataItem] to encode and log.
     */
    fun iCbor(tag: String, message: String, dataItem: DataItem) {
        cbor(Level.INFO, tag, message, dataItem = dataItem)
    }

    /**
     * Logs [dataItem] as hex and diagnostic notation at WARNING level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the CBOR output.
     * @param dataItem the CBOR [DataItem] to encode and log.
     */
    fun wCbor(tag: String, message: String, dataItem: DataItem) {
        cbor(Level.WARNING, tag, message, dataItem = dataItem)
    }

    /**
     * Logs [dataItem] as hex and diagnostic notation at ERROR level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the CBOR output.
     * @param dataItem the CBOR [DataItem] to encode and log.
     */
    fun eCbor(tag: String, message: String, dataItem: DataItem) {
        cbor(Level.ERROR, tag, message, dataItem = dataItem)
    }

    @OptIn(ExperimentalSerializationApi::class)
    private fun json(level: Level, tag: String, message: String, json: JsonElement) {
        val prettyJson = Json {
            prettyPrint = true
            prettyPrintIndent = "  "
        }
        printLine(level, tag, "${message}: " + prettyJson.encodeToString(json), null)
    }

    /**
     * Pretty-prints and logs [json] at DEBUG level if [isDebugEnabled] is `true`.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the JSON output.
     * @param json the [JsonElement] to pretty-print and log.
     */
    fun dJson(tag: String, message: String, json: JsonElement) {
        if (isDebugEnabled) {
            json(Level.DEBUG, tag, message, json)
        }
    }

    /**
     * Pretty-prints and logs [json] at INFO level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the JSON output.
     * @param json the [JsonElement] to pretty-print and log.
     */
    fun iJson(tag: String, message: String, json: JsonElement) {
        json(Level.INFO, tag, message, json)
    }

    /**
     * Pretty-prints and logs [json] at WARNING level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the JSON output.
     * @param json the [JsonElement] to pretty-print and log.
     */
    fun wJson(tag: String, message: String, json: JsonElement) {
        json(Level.WARNING, tag, message, json)
    }

    /**
     * Pretty-prints and logs [json] at ERROR level.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the JSON output.
     * @param json the [JsonElement] to pretty-print and log.
     */
    fun eJson(tag: String, message: String, json: JsonElement) {
        json(Level.ERROR, tag, message, json)
    }

    private fun jwt(level: Level, tag: String, message: String, jwtString: String) {
        if (jwtString.contains('~')) {
            val sdParts = jwtString.split('~')
            val mainJwt = sdParts.first()
            jwt(level, tag, "$message (SD-JWT issuer JWT)", mainJwt)
            if (sdParts.size > 1 && sdParts.last().count { it == '.' } == 2) {
                val kbJwt = sdParts.last()
                jwt(level, tag, "$message (SD-JWT key binding JWT)", kbJwt)
            }
            return
        }

        try {
            val parts = jwtString.split('.')
            if (parts.size == 3 || parts.size == 5) {
                val header = Json.parseToJsonElementBounded(parts[0].fromBase64Url().decodeToString())
                json(level, tag, "$message (header)", header)
                if (parts.size == 3) {
                    val payload = Json.parseToJsonElementBounded(parts[1].fromBase64Url().decodeToString())
                    json(level, tag, "$message (payload)", payload)
                }
                return
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
        }
        printLine(level, tag, "$message: $jwtString", null)
    }

    /**
     * Prints a debug log message pretty-printing the decoded header and payload of a JWT string.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the JWT output.
     * @param jwtString the compact JWT or SD-JWT string to decode and log.
     */
    fun dJwt(tag: String, message: String, jwtString: String) {
        if (isDebugEnabled) {
            jwt(Level.DEBUG, tag, message, jwtString)
        }
    }

    /**
     * Prints an info log message pretty-printing the decoded header and payload of a JWT string.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the JWT output.
     * @param jwtString the compact JWT or SD-JWT string to decode and log.
     */
    fun iJwt(tag: String, message: String, jwtString: String) {
        jwt(Level.INFO, tag, message, jwtString)
    }

    /**
     * Prints a warning log message pretty-printing the decoded header and payload of a JWT string.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the JWT output.
     * @param jwtString the compact JWT or SD-JWT string to decode and log.
     */
    fun wJwt(tag: String, message: String, jwtString: String) {
        jwt(Level.WARNING, tag, message, jwtString)
    }

    /**
     * Prints an error log message pretty-printing the decoded header and payload of a JWT string.
     *
     * @param tag the tag identifying the log source.
     * @param message descriptive message prefixing the JWT output.
     * @param jwtString the compact JWT or SD-JWT string to decode and log.
     */
    fun eJwt(tag: String, message: String, jwtString: String) {
        jwt(Level.ERROR, tag, message, jwtString)
    }
}

// Low-level platform-specific printer
internal expect fun getPlatformLogPrinter(): Logger.LogPrinter

internal expect fun isDebugEnabledByEnvironment(): Boolean

internal fun parseDebugEnvValue(raw: String?): Boolean {
    val trimmed = raw?.trim()
    if (trimmed.isNullOrEmpty()) return false
    return !trimmed.equals("0", ignoreCase = true) &&
        !trimmed.equals("false", ignoreCase = true)
}
