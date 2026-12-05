@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import emotion.react.css
import kotlinx.browser.window
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.buildJsonArray
import org.multipaz.tools.frontend.downloadBinaryFile
import react.FC
import react.Props
import react.dom.html.ReactHTML.button
import react.dom.html.ReactHTML.div
import react.dom.html.ReactHTML.h3
import react.dom.html.ReactHTML.input
import react.dom.html.ReactHTML.p
import react.dom.html.ReactHTML.span
import react.useState
import web.cssom.AlignItems
import web.cssom.Border
import web.cssom.Color
import web.cssom.Cursor
import web.cssom.Display
import web.cssom.FlexDirection
import web.cssom.FlexWrap
import web.cssom.FontFamily
import web.cssom.FontWeight
import web.cssom.JustifyContent
import web.cssom.LineStyle
import web.cssom.None
import web.cssom.Overflow
import web.cssom.Padding
import web.cssom.pct
import web.cssom.px
import web.cssom.vh
import web.html.InputType
import kotlin.time.Instant

external interface TransactionLogPanelProps : Props {
    var entries: List<VerifierTransactionLogEntry>
    var selectedLogId: String?
    var onSelectEntry: (VerifierTransactionLogEntry) -> Unit
    var onReplayEntry: (VerifierTransactionLogEntry) -> Unit
    var onDeleteEntry: (id: String) -> Unit
    var onClearAll: () -> Unit
}

val TransactionLogPanel: FC<TransactionLogPanelProps> = FC { props ->
    var searchText by useState("")
    var transportFilter by useState("all") // "all" | "annex_c" | "annex_a" | "proximity_ble_reader_qr" | "proximity_ble_device_qr"
    var statusFilter by useState("all") // "all" | "success" | "error"

    val q = searchText.trim().lowercase()
    val filtered = props.entries.filter { entry ->
        val matchesQuery = q.isEmpty() ||
            entry.title.lowercase().contains(q) ||
            entry.docTypes.any { it.lowercase().contains(q) } ||
            entry.errorMessage.lowercase().contains(q) ||
            entry.verificationError.lowercase().contains(q)
        val matchesTransport = transportFilter == "all" || entry.transport == transportFilter
        val matchesStatus = when (statusFilter) {
            "success" -> entry.status == "success" && entry.verificationPassed
            "error" -> entry.status != "success" || !entry.verificationPassed
            else -> true
        }
        matchesQuery && matchesTransport && matchesStatus
    }

    fun formatTimestamp(epochMs: Long): String {
        if (epochMs <= 0L) return "—"
        val ldt = Instant.fromEpochMilliseconds(epochMs).toLocalDateTime(TimeZone.currentSystemDefault())
        val month = ldt.monthNumber.toString().padStart(2, '0')
        val day = ldt.dayOfMonth.toString().padStart(2, '0')
        val hour = ldt.hour.toString().padStart(2, '0')
        val min = ldt.minute.toString().padStart(2, '0')
        val sec = ldt.second.toString().padStart(2, '0')
        return "${ldt.year}-$month-$day $hour:$min:$sec"
    }

    div {
        css {
            background = Color(VerifierColors.SLATE_900)
            border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
            borderRadius = 14.px
            padding = 16.px
            display = Display.flex
            flexDirection = FlexDirection.column
            gap = 12.px
            maxHeight = 82.vh
        }

        div {
            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; flexWrap = FlexWrap.wrap; gap = 8.px }
            div {
                h3 {
                    css { fontSize = 15.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                    +"Transaction Log (${props.entries.size})"
                }
                p {
                    css { fontSize = 11.px; color = Color(VerifierColors.SLATE_400); marginTop = 2.px }
                    +"Saved locally in browser IndexedDB."
                }
            }
            div {
                css { display = Display.flex; gap = 6.px }
                button {
                    css {
                        padding = Padding(5.px, 10.px)
                        borderRadius = 6.px
                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                        background = Color(VerifierColors.SLATE_800)
                        color = Color(VerifierColors.SKY_400)
                        fontSize = 11.px
                        fontWeight = FontWeight.bold
                        cursor = Cursor.pointer
                    }
                    disabled = props.entries.isEmpty()
                    onClick = {
                        val jsonArr = buildJsonArray {
                            props.entries.forEach { add(it.toJsonObject()) }
                        }
                        val pretty = Json { prettyPrint = true }.encodeToString(JsonArray.serializer(), jsonArr)
                        downloadBinaryFile(
                            fileName = "multipaz-verifier-log.json",
                            bytes = pretty.encodeToByteArray(),
                            mimeType = "application/json",
                        )
                    }
                    +"Export JSON"
                }
                if (props.entries.isNotEmpty()) {
                    button {
                        css {
                            padding = Padding(5.px, 10.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(VerifierColors.RED_400))
                            background = Color("#450a0a")
                            color = Color("#fecaca")
                            fontSize = 11.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = {
                            if (window.confirm("Clear all ${props.entries.size} saved transaction log entries?")) {
                                props.onClearAll()
                            }
                        }
                        +"Clear"
                    }
                }
            }
        }

        // Search & filters
        input {
            type = "text".unsafeCast<InputType>()
            placeholder = "Search docType, title, or error..."
            value = searchText
            onChange = { searchText = it.target.value }
            css {
                width = 100.pct
                background = Color(VerifierColors.SLATE_950)
                border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_700))
                borderRadius = 8.px
                padding = Padding(7.px, 10.px)
                color = Color(VerifierColors.SLATE_100)
                fontSize = 12.px
            }
        }

        div {
            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; justifyContent = JustifyContent.spaceBetween }
            div {
                css { display = Display.flex; gap = 4.px }
                listOf(
                    "all" to "All",
                    "annex_c" to "Annex C",
                    "annex_a" to "Annex A",
                    "proximity_ble_reader_qr" to "BLE Reader QR",
                    "proximity_ble_device_qr" to "BLE Device QR",
                ).forEach { (id, label) ->
                    val active = transportFilter == id
                    button {
                        css {
                            padding = Padding(4.px, 8.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.BLUE_500 else VerifierColors.SLATE_700))
                            background = Color(if (active) VerifierColors.BLUE_600 else VerifierColors.SLATE_800)
                            color = Color("#ffffff")
                            fontSize = 10.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { transportFilter = id }
                        +label
                    }
                }
            }
            div {
                css { display = Display.flex; gap = 4.px }
                listOf("all" to "Any Status", "success" to "Verified", "error" to "Errors").forEach { (id, label) ->
                    val active = statusFilter == id
                    button {
                        css {
                            padding = Padding(4.px, 8.px)
                            borderRadius = 6.px
                            border = Border(1.px, LineStyle.solid, Color(if (active) VerifierColors.SKY_400 else VerifierColors.SLATE_700))
                            background = Color(if (active) "#0c4a6e" else VerifierColors.SLATE_800)
                            color = Color("#ffffff")
                            fontSize = 10.px
                            fontWeight = FontWeight.bold
                            cursor = Cursor.pointer
                        }
                        onClick = { statusFilter = id }
                        +label
                    }
                }
            }
        }

        // Log Entries
        div {
            css {
                display = Display.flex
                flexDirection = FlexDirection.column
                gap = 8.px
                overflowY = "auto".unsafeCast<Overflow>()
                flexGrow = web.cssom.number(1.0)
            }
            if (filtered.isEmpty()) {
                div {
                    css {
                        background = Color(VerifierColors.SLATE_800)
                        border = Border(1.px, LineStyle.dashed, Color(VerifierColors.SLATE_600))
                        borderRadius = 10.px
                        padding = 20.px
                        color = Color(VerifierColors.SLATE_400)
                        fontSize = 12.px
                    }
                    +if (props.entries.isEmpty()) {
                        "No transactions recorded yet. Invoke an Annex C, Annex A, or Proximity BLE request to see results here."
                    } else {
                        "No log entries match your current filter."
                    }
                }
            } else {
                filtered.forEach { entry ->
                    val selected = entry.id == props.selectedLogId
                    val ok = entry.status == "success" && entry.verificationPassed
                    div {
                        key = entry.id
                        css {
                            background = Color(if (selected) "#172554" else VerifierColors.SLATE_800)
                            border = Border(1.px, LineStyle.solid, Color(if (selected) VerifierColors.BLUE_500 else VerifierColors.SLATE_700))
                            borderRadius = 10.px
                            padding = 12.px
                            display = Display.flex
                            flexDirection = FlexDirection.column
                            gap = 6.px
                        }
                        div {
                            css { display = Display.flex; justifyContent = JustifyContent.spaceBetween; alignItems = AlignItems.center; gap = 6.px }
                            span {
                                css { fontSize = 13.px; fontWeight = FontWeight.bold; color = Color(VerifierColors.SLATE_100) }
                                +entry.title
                            }
                            span {
                                css { fontSize = 10.px; fontFamily = FontFamily.monospace; color = Color(VerifierColors.SLATE_400) }
                                +formatTimestamp(entry.timestampEpochMs)
                            }
                        }

                        div {
                            css { display = Display.flex; gap = 6.px; flexWrap = FlexWrap.wrap; alignItems = AlignItems.center }
                            span {
                                css {
                                    background = Color(
                                        when (entry.transport) {
                                            "annex_c" -> "#312e81"
                                            "proximity_ble_reader_qr" -> "#065f46"
                                            "proximity_ble_device_qr" -> "#155e75"
                                            else -> "#1e3a8a"
                                        }
                                    )
                                    color = Color("#e0e7ff")
                                    padding = Padding(2.px, 6.px)
                                    borderRadius = 4.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +when (entry.transport) {
                                    "annex_c" -> "ANNEX C"
                                    "proximity_ble_reader_qr" -> "BLE READER QR"
                                    "proximity_ble_device_qr" -> "BLE DEVICE QR"
                                    else -> "ANNEX A"
                                }
                            }
                            span {
                                css {
                                    background = Color(if (ok) "#064e3b" else "#7f1d1d")
                                    color = Color(if (ok) VerifierColors.EMERALD_400 else "#fecaca")
                                    padding = Padding(2.px, 6.px)
                                    borderRadius = 4.px
                                    fontSize = 10.px
                                    fontWeight = FontWeight.bold
                                }
                                +if (ok) "VERIFIED" else if (entry.verificationError.isNotEmpty()) "VERIFY FAILED" else entry.status.uppercase()
                            }
                            if (entry.issuerTrustSummary.isNotEmpty()) {
                                span {
                                    css {
                                        background = Color(VerifierColors.SLATE_900)
                                        color = Color(VerifierColors.SLATE_300)
                                        padding = Padding(2.px, 6.px)
                                        borderRadius = 4.px
                                        fontSize = 10.px
                                    }
                                    +entry.issuerTrustSummary
                                }
                            }
                        }

                        if (entry.docTypes.isNotEmpty()) {
                            div {
                                css { display = Display.flex; gap = 4.px; flexWrap = FlexWrap.wrap }
                                entry.docTypes.forEach { dt ->
                                    span {
                                        css {
                                            fontSize = 10.px
                                            fontFamily = FontFamily.monospace
                                            color = Color(VerifierColors.SKY_400)
                                            background = Color(VerifierColors.SLATE_950)
                                            padding = Padding(2.px, 6.px)
                                            borderRadius = 4.px
                                        }
                                        +dt
                                    }
                                }
                            }
                        }

                        val errText = entry.errorMessage.ifEmpty { entry.verificationError }
                        if (errText.isNotEmpty()) {
                            div {
                                css { fontSize = 11.px; color = Color("#fca5a5") }
                                +errText
                            }
                        }

                        div {
                            css { display = Display.flex; gap = 6.px; justifyContent = JustifyContent.flexEnd; marginTop = 2.px }
                            button {
                                css {
                                    padding = Padding(4.px, 9.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                    background = Color(VerifierColors.SLATE_900)
                                    color = Color(VerifierColors.SKY_400)
                                    fontSize = 11.px
                                    fontWeight = FontWeight.bold
                                    cursor = Cursor.pointer
                                }
                                onClick = { props.onSelectEntry(entry) }
                                +"View"
                            }
                            if (entry.requestConfigJson.isNotEmpty()) {
                                button {
                                    css {
                                        padding = Padding(4.px, 9.px)
                                        borderRadius = 6.px
                                        border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                        background = Color(VerifierColors.SLATE_900)
                                        color = Color(VerifierColors.EMERALD_400)
                                        fontSize = 11.px
                                        fontWeight = FontWeight.bold
                                        cursor = Cursor.pointer
                                    }
                                    onClick = { props.onReplayEntry(entry) }
                                    +"Replay in Editor"
                                }
                            }
                            button {
                                css {
                                    padding = Padding(4.px, 9.px)
                                    borderRadius = 6.px
                                    border = Border(1.px, LineStyle.solid, Color(VerifierColors.SLATE_600))
                                    background = Color(VerifierColors.SLATE_900)
                                    color = Color(VerifierColors.RED_400)
                                    fontSize = 11.px
                                    cursor = Cursor.pointer
                                }
                                onClick = { props.onDeleteEntry(entry.id) }
                                +"Delete"
                            }
                        }
                    }
                }
            }
        }
    }
}
