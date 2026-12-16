import SwiftUI
import UIKit

private enum CborTokenType {
    case plain
    case string
    case hexString
    case embedded
    case tag
    case bool
    case number
    case punctuation
    case comment
}

private struct CborToken {
    let text: String
    let type: CborTokenType
}

private func cborIsAsciiDigit(_ scalar: UnicodeScalar) -> Bool {
    scalar.value >= 48 && scalar.value <= 57
}

private func cborIsAsciiLetter(_ scalar: UnicodeScalar) -> Bool {
    (scalar.value >= 65 && scalar.value <= 90) || (scalar.value >= 97 && scalar.value <= 122)
}

private func cborIsLetterOrDigit(_ scalar: UnicodeScalar) -> Bool {
    cborIsAsciiLetter(scalar) || cborIsAsciiDigit(scalar)
}

private func cborColorFromHex(_ rgb: UInt32) -> Color {
    Color(
        red: Double((rgb >> 16) & 0xFF) / 255.0,
        green: Double((rgb >> 8) & 0xFF) / 255.0,
        blue: Double(rgb & 0xFF) / 255.0
    )
}

private func tokenizeCborDiagnostics(_ diagText: String) -> [CborToken] {
    var tokens: [CborToken] = []
    let scalars = Array(diagText.unicodeScalars)
    let len = scalars.count
    var i = 0

    func slice(_ start: Int, _ end: Int) -> String {
        String(String.UnicodeScalarView(scalars[start..<end]))
    }

    while i < len {
        let ch = scalars[i]

        // Triple-single-quoted string: '''...''' or cert'''...'''
        if ch == "'" && i + 2 < len && scalars[i + 1] == "'" && scalars[i + 2] == "'" {
            let start = i
            i += 3
            while i + 2 < len && !(scalars[i] == "'" && scalars[i + 1] == "'" && scalars[i + 2] == "'") {
                i += 1
            }
            if i + 2 < len {
                i += 3
            } else {
                i = len
            }
            tokens.append(CborToken(text: slice(start, i), type: .string))
            continue
        }

        // Triple-double-quoted string: """..."""
        if ch == "\"" && i + 2 < len && scalars[i + 1] == "\"" && scalars[i + 2] == "\"" {
            let start = i
            i += 3
            while i + 2 < len && !(scalars[i] == "\"" && scalars[i + 1] == "\"" && scalars[i + 2] == "\"") {
                i += 1
            }
            if i + 2 < len {
                i += 3
            } else {
                i = len
            }
            tokens.append(CborToken(text: slice(start, i), type: .string))
            continue
        }

        // Single-line Comment: // or #
        if ch == "#" || (ch == "/" && i + 1 < len && scalars[i + 1] == "/") {
            let start = i
            while i < len && scalars[i] != "\n" {
                i += 1
            }
            tokens.append(CborToken(text: slice(start, i), type: .comment))
            continue
        }

        // Multi-line Comment: /* ... */
        if ch == "/" && i + 1 < len && scalars[i + 1] == "*" {
            let start = i
            i += 2
            while i + 1 < len && !(scalars[i] == "*" && scalars[i + 1] == "/") {
                i += 1
            }
            if i + 1 < len {
                i += 2
            } else {
                i = len
            }
            tokens.append(CborToken(text: slice(start, i), type: .comment))
            continue
        }

        // Hex/base64 byte string: h'...', b'...', or b64'...'
        let isShortByteString = (ch == "h" || ch == "b") && i + 1 < len && scalars[i + 1] == "'"
        let isB64ByteString = ch == "b" && i + 3 < len && scalars[i + 1] == "6" &&
            scalars[i + 2] == "4" && scalars[i + 3] == "'"
        if isShortByteString || isB64ByteString {
            let start = i
            i += isB64ByteString ? 4 : 2
            while i < len && scalars[i] != "'" && scalars[i] != "\n" {
                i += 1
            }
            if i < len && scalars[i] == "'" {
                i += 1
            }
            tokens.append(CborToken(text: slice(start, i), type: .hexString))
            continue
        }

        // Single-quoted string: '...'
        if ch == "'" {
            let start = i
            i += 1
            while i < len && scalars[i] != "'" && scalars[i] != "\n" {
                if scalars[i] == "\\" && i + 1 < len {
                    i += 2
                } else {
                    i += 1
                }
            }
            if i < len && scalars[i] == "'" {
                i += 1
            }
            tokens.append(CborToken(text: slice(start, i), type: .string))
            continue
        }

        // Double-quoted text string: "..."
        if ch == "\"" {
            let start = i
            i += 1
            while i < len && scalars[i] != "\n" {
                if scalars[i] == "\\" && i + 1 < len {
                    i += 2
                } else if scalars[i] == "\"" {
                    i += 1
                    break
                } else {
                    i += 1
                }
            }
            tokens.append(CborToken(text: slice(start, i), type: .string))
            continue
        }

        // Embedded CBOR: << or >>
        if i + 1 < len && ((ch == "<" && scalars[i + 1] == "<") || (ch == ">" && scalars[i + 1] == ">")) {
            tokens.append(CborToken(text: slice(i, i + 2), type: .embedded))
            i += 2
            continue
        }

        // Tag: e.g. 18( or 24( or 24_0(
        if cborIsAsciiDigit(ch) {
            var j = i
            while j < len && (cborIsAsciiDigit(scalars[j]) ||
                (scalars[j] == "_" && j + 1 < len && cborIsAsciiDigit(scalars[j + 1]))) {
                j += 1
            }
            if j < len && scalars[j] == "(" {
                tokens.append(CborToken(text: slice(i, j + 1), type: .tag))
                i = j + 1
                continue
            }
        }

        // Identifiers & Keywords
        if cborIsAsciiLetter(ch) || ch == "_" || ch == "$" {
            let start = i
            while i < len && (cborIsLetterOrDigit(scalars[i]) || scalars[i] == "_" ||
                scalars[i] == "-" || scalars[i] == "$") {
                i += 1
            }
            let word = slice(start, i)
            if word == "true" || word == "false" || word == "null" || word == "undefined" {
                tokens.append(CborToken(text: word, type: .bool))
            } else {
                tokens.append(CborToken(text: word, type: .plain))
            }
            continue
        }

        // Numbers
        if cborIsAsciiDigit(ch) || (ch == "-" && i + 1 < len && cborIsAsciiDigit(scalars[i + 1])) {
            let start = i
            if ch == "-" {
                i += 1
            }
            while i < len && (cborIsAsciiDigit(scalars[i]) || scalars[i] == ".") {
                i += 1
            }
            if i < len && (scalars[i] == "e" || scalars[i] == "E") {
                i += 1
                if i < len && (scalars[i] == "+" || scalars[i] == "-") {
                    i += 1
                }
                while i < len && cborIsAsciiDigit(scalars[i]) {
                    i += 1
                }
            }
            tokens.append(CborToken(text: slice(start, i), type: .number))
            continue
        }

        // Punctuation
        if ch == "{" || ch == "}" || ch == "[" || ch == "]" || ch == "," || ch == ":" || ch == "(" || ch == ")" {
            tokens.append(CborToken(text: String(ch), type: .punctuation))
            i += 1
            continue
        }

        // Newline
        if ch == "\n" {
            tokens.append(CborToken(text: "\n", type: .plain))
            i += 1
            continue
        }

        // Whitespace and other characters
        let start = i
        while i < len {
            let c = scalars[i]
            if c == "\n" || c == "#" || c == "/" || c == "\"" || c == "'" ||
                c == "{" || c == "}" || c == "[" || c == "]" || c == "(" || c == ")" || c == "," || c == ":" ||
                cborIsLetterOrDigit(c) || c == "_" || c == "$" ||
                (c == "-" && i + 1 < len && cborIsAsciiDigit(scalars[i + 1])) ||
                (i + 1 < len && ((c == "<" && scalars[i + 1] == "<") || (c == ">" && scalars[i + 1] == ">"))) {
                break
            }
            i += 1
        }
        if i > start {
            tokens.append(CborToken(text: slice(start, i), type: .plain))
        } else {
            tokens.append(CborToken(text: String(scalars[i]), type: .plain))
            i += 1
        }
    }

    var merged: [CborToken] = []
    var pendingType: CborTokenType? = nil
    var pendingText = ""
    for token in tokens {
        if let currentType = pendingType,
           currentType == token.type,
           pendingText.utf8.last != UInt8(ascii: "\n"),
           token.text != "\n",
           token.type != .embedded,
           token.type != .tag {
            pendingText.append(token.text)
        } else {
            if let currentType = pendingType {
                merged.append(CborToken(text: pendingText, type: currentType))
            }
            pendingType = token.type
            pendingText = token.text
        }
    }
    if let currentType = pendingType {
        merged.append(CborToken(text: pendingText, type: currentType))
    }
    return merged
}

/// Formats CBOR Concise Diagnostic Notation text `cdnText` as a syntax-highlighted `AttributedString`.
///
/// - Parameters:
///   - cdnText: The CBOR Concise Diagnostic Notation text to highlight.
///   - isDarkTheme: Whether to use the dark-theme color palette instead of light-theme colors.
/// - Returns: An `AttributedString` styled with monospace font and token colors.
public func formatCborAttributedString(_ cdnText: String, isDarkTheme: Bool) -> AttributedString {
    let tokens = tokenizeCborDiagnostics(cdnText)
    var result = AttributedString()
    for token in tokens {
        let color: Color
        if isDarkTheme {
            switch token.type {
            case .string: color = cborColorFromHex(0x4ADE80)
            case .hexString: color = cborColorFromHex(0xFBBF24)
            case .embedded: color = cborColorFromHex(0x38BDF8)
            case .tag: color = cborColorFromHex(0xC084FC)
            case .bool: color = cborColorFromHex(0xF43F5E)
            case .number: color = cborColorFromHex(0xA855F7)
            case .punctuation: color = cborColorFromHex(0x94A3B8)
            case .comment: color = cborColorFromHex(0x64748B)
            case .plain: color = cborColorFromHex(0xE2E8F0)
            }
        } else {
            switch token.type {
            case .string: color = cborColorFromHex(0x15803D)
            case .hexString: color = cborColorFromHex(0xB45309)
            case .embedded: color = cborColorFromHex(0x0369A1)
            case .tag: color = cborColorFromHex(0x7E22CE)
            case .bool: color = cborColorFromHex(0xBE123C)
            case .number: color = cborColorFromHex(0x6D28D9)
            case .punctuation: color = cborColorFromHex(0x475569)
            case .comment: color = cborColorFromHex(0x64748B)
            case .plain: color = cborColorFromHex(0x0F172A)
            }
        }
        var attributes = AttributeContainer()
        attributes.foregroundColor = color
        let baseFont = Font.system(size: 13, design: .monospaced)
        attributes.font = token.type == .comment ? baseFont.italic() : baseFont
        result.append(AttributedString(token.text, attributes: attributes))
    }
    return result
}

/// Embedded viewer that formats CBOR as Concise Diagnostic Notation (CDN) and displays it with
/// syntax highlighting inside a horizontally scrollable, selectable segmented container.
public struct CborViewer: View {
    private let cdnText: String
    private let byteCount: Int
    private let showSize: Bool
    @Environment(\.colorScheme) private var colorScheme

    /// Creates a CBOR viewer from encoded CBOR `Data`.
    ///
    /// - Parameters:
    ///   - cborData: The encoded CBOR bytes to decode and display.
    ///   - showSize: Whether to show the encoded CBOR byte size header above the container.
    ///   - cdnOptions: Options passed to `Cdn.shared.encode`. Defaults to `CdnGeneratorOptions.companion.Pretty`.
    public init(
        cborData: Data,
        showSize: Bool = true,
        cdnOptions: CdnGeneratorOptions = CdnGeneratorOptions.companion.Pretty
    ) {
        self.init(cborBytes: cborData.toByteArray(), showSize: showSize, cdnOptions: cdnOptions)
    }

    /// Creates a CBOR viewer from a `KotlinByteArray` of encoded CBOR.
    ///
    /// - Parameters:
    ///   - cborBytes: The encoded CBOR bytes to decode and display.
    ///   - showSize: Whether to show the encoded CBOR byte size header above the container.
    ///   - cdnOptions: Options passed to `Cdn.shared.encode`. Defaults to `CdnGeneratorOptions.companion.Pretty`.
    public init(
        cborBytes: KotlinByteArray,
        showSize: Bool = true,
        cdnOptions: CdnGeneratorOptions = CdnGeneratorOptions.companion.Pretty
    ) {
        let cborByteString = ByteString(bytes: cborBytes)
        do {
            self.cdnText = try Cdn.shared.encode(encodedCbor: cborByteString, options: cdnOptions)
        } catch {
            let hex = cborByteString.toHex(upperCase: false, byteDivider: "", decodeAsString: false)
            self.cdnText = "Error decoding CBOR into CDN: \(error.localizedDescription)\n\nHex:\n\(hex)"
        }
        self.byteCount = showSize ? Int(cborBytes.size) : 0
        self.showSize = showSize
    }

    /// Creates a CBOR viewer from a decoded CBOR ``DataItem``.
    ///
    /// - Parameters:
    ///   - dataItem: The ``DataItem`` to display.
    ///   - showSize: Whether to show the encoded CBOR byte size header above the container.
    ///   - cdnOptions: Options passed to `Cdn.shared.encode`. Defaults to `CdnGeneratorOptions.companion.Pretty`.
    public init(
        dataItem: DataItem,
        showSize: Bool = true,
        cdnOptions: CdnGeneratorOptions = CdnGeneratorOptions.companion.Pretty
    ) {
        self.cdnText = Cdn.shared.encode(item: dataItem, options: cdnOptions)
        self.byteCount = showSize ? Int(Cbor.shared.encode(item: dataItem).size) : 0
        self.showSize = showSize
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if showSize {
                let unit = byteCount == 1 ? "byte" : "bytes"
                Text("Encoded CBOR size: \(formatNumberWithCommas(byteCount)) \(unit)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            SegmentedItemContainer(index: 0, count: 1) {
                ScrollView(.horizontal, showsIndicators: true) {
                    Text(formatCborAttributedString(cdnText, isDarkTheme: colorScheme == .dark))
                        .lineSpacing(4)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
