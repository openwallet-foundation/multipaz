import SwiftUI
import UIKit

private enum JsonTokenType {
    case plain
    case key
    case string
    case number
    case bool
    case punctuation
    case comment
}

private struct JsonToken {
    let text: String
    let type: JsonTokenType
}

private func isJsonWhitespace(_ scalar: UnicodeScalar) -> Bool {
    scalar == " " || scalar == "\t" || scalar == "\r" || scalar == "\n"
}

private func isAsciiDigit(_ scalar: UnicodeScalar) -> Bool {
    scalar.value >= 48 && scalar.value <= 57
}

private func isAsciiLetter(_ scalar: UnicodeScalar) -> Bool {
    (scalar.value >= 65 && scalar.value <= 90) || (scalar.value >= 97 && scalar.value <= 122)
}

internal func formatNumberWithCommas(_ number: Int) -> String {
    let raw = String(number)
    let isNegative = raw.hasPrefix("-")
    let digits = isNegative ? String(raw.dropFirst()) : raw
    if digits.count <= 3 {
        return raw
    }
    var result = isNegative ? "-" : ""
    let chars = Array(digits)
    let firstGroupLen = chars.count % 3
    var index = firstGroupLen == 0 ? 3 : firstGroupLen
    result += String(chars[0..<index])
    while index < chars.count {
        result += ","
        result += String(chars[index..<(index + 3)])
        index += 3
    }
    return result
}

internal func checkJsonNestingDepth(_ jsonString: String, maxDepth: Int = 100) -> Bool {
    guard maxDepth >= 0 else { return false }
    var depth = 0
    var inString = false
    var escaped = false
    for scalar in jsonString.unicodeScalars {
        if inString {
            if escaped {
                escaped = false
            } else if scalar == "\\" {
                escaped = true
            } else if scalar == "\"" {
                inString = false
            }
        } else {
            if scalar == "\"" {
                inString = true
            } else if scalar == "{" || scalar == "[" {
                depth += 1
                if depth > maxDepth {
                    return false
                }
            } else if scalar == "}" || scalar == "]" {
                if depth > 0 {
                    depth -= 1
                }
            }
        }
    }
    return true
}

/// Formats `jsonString` with 2-space indentation, or returns `jsonString` unchanged if it cannot be
/// parsed or exceeds 100 nesting levels.
///
/// - Parameter jsonString: The raw JSON text to format.
/// - Returns: The pretty-printed JSON string, or `jsonString` on parse/depth errors.
public func prettyPrintJson(_ jsonString: String) -> String {
    guard checkJsonNestingDepth(jsonString, maxDepth: 100),
          let data = jsonString.data(using: .utf8),
          (try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])) != nil else {
        return jsonString
    }

    let scalars = Array(jsonString.unicodeScalars)
    let count = scalars.count
    var out = ""
    out.reserveCapacity(count + count / 4)
    var depth = 0
    var i = 0

    func appendIndent(_ level: Int) {
        for _ in 0..<level {
            out += "  "
        }
    }

    while i < count {
        let ch = scalars[i]
        if isJsonWhitespace(ch) {
            i += 1
            continue
        }

        if ch == "\"" {
            out.unicodeScalars.append(ch)
            i += 1
            while i < count {
                let sc = scalars[i]
                out.unicodeScalars.append(sc)
                i += 1
                if sc == "\\" && i < count {
                    out.unicodeScalars.append(scalars[i])
                    i += 1
                } else if sc == "\"" {
                    break
                }
            }
            continue
        }

        if ch == "{" || ch == "[" {
            let expectedClose: UnicodeScalar = ch == "{" ? "}" : "]"
            var lookahead = i + 1
            while lookahead < count && isJsonWhitespace(scalars[lookahead]) {
                lookahead += 1
            }
            if lookahead < count && scalars[lookahead] == expectedClose {
                out.unicodeScalars.append(ch)
                out.unicodeScalars.append(expectedClose)
                i = lookahead + 1
            } else {
                out.unicodeScalars.append(ch)
                out.append("\n")
                depth += 1
                appendIndent(depth)
                i += 1
            }
            continue
        }

        if ch == "}" || ch == "]" {
            depth = max(0, depth - 1)
            out.append("\n")
            appendIndent(depth)
            out.unicodeScalars.append(ch)
            i += 1
            continue
        }

        if ch == ":" {
            out += ": "
            i += 1
            continue
        }

        if ch == "," {
            out += ",\n"
            appendIndent(depth)
            i += 1
            continue
        }

        out.unicodeScalars.append(ch)
        i += 1
    }

    return out
}

private func colorFromHex(_ rgb: UInt32) -> Color {
    Color(
        red: Double((rgb >> 16) & 0xFF) / 255.0,
        green: Double((rgb >> 8) & 0xFF) / 255.0,
        blue: Double(rgb & 0xFF) / 255.0
    )
}

private func tokenizeJson(_ jsonText: String) -> [JsonToken] {
    var tokens: [JsonToken] = []
    let scalars = Array(jsonText.unicodeScalars)
    let len = scalars.count
    var i = 0

    func slice(_ start: Int, _ end: Int) -> String {
        String(String.UnicodeScalarView(scalars[start..<end]))
    }

    while i < len {
        let ch = scalars[i]

        // Single-line comment: //
        if ch == "/" && i + 1 < len && scalars[i + 1] == "/" {
            let start = i
            while i < len && scalars[i] != "\n" {
                i += 1
            }
            tokens.append(JsonToken(text: slice(start, i), type: .comment))
            continue
        }

        // Multi-line comment: /* ... */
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
            tokens.append(JsonToken(text: slice(start, i), type: .comment))
            continue
        }

        // String or key
        if ch == "\"" {
            let start = i
            i += 1
            while i < len {
                if scalars[i] == "\\" && i + 1 < len {
                    i += 2
                } else if scalars[i] == "\"" {
                    i += 1
                    break
                } else {
                    i += 1
                }
            }
            let str = slice(start, i)
            var peek = i
            while peek < len && isJsonWhitespace(scalars[peek]) {
                peek += 1
            }
            let isKey = peek < len && scalars[peek] == ":"
            tokens.append(JsonToken(text: str, type: isKey ? .key : .string))
            continue
        }

        // Number
        if isAsciiDigit(ch) || (ch == "-" && i + 1 < len && isAsciiDigit(scalars[i + 1])) {
            let start = i
            if ch == "-" {
                i += 1
            }
            while i < len && (isAsciiDigit(scalars[i]) || scalars[i] == ".") {
                i += 1
            }
            if i < len && (scalars[i] == "e" || scalars[i] == "E") {
                i += 1
                if i < len && (scalars[i] == "+" || scalars[i] == "-") {
                    i += 1
                }
                while i < len && isAsciiDigit(scalars[i]) {
                    i += 1
                }
            }
            tokens.append(JsonToken(text: slice(start, i), type: .number))
            continue
        }

        // Keyword literals: true, false, null
        if isAsciiLetter(ch) {
            let start = i
            while i < len && isAsciiLetter(scalars[i]) {
                i += 1
            }
            let word = slice(start, i)
            if word == "true" || word == "false" || word == "null" {
                tokens.append(JsonToken(text: word, type: .bool))
            } else {
                tokens.append(JsonToken(text: word, type: .plain))
            }
            continue
        }

        // Punctuation
        if ch == "{" || ch == "}" || ch == "[" || ch == "]" || ch == "," || ch == ":" {
            tokens.append(JsonToken(text: String(ch), type: .punctuation))
            i += 1
            continue
        }

        // Whitespace and newline
        let start = i
        while i < len {
            let c = scalars[i]
            if c == "\"" || c == "/" || isAsciiDigit(c) ||
                (c == "-" && i + 1 < len && isAsciiDigit(scalars[i + 1])) ||
                isAsciiLetter(c) || c == "{" || c == "}" || c == "[" || c == "]" || c == "," || c == ":" {
                break
            }
            i += 1
        }
        if i > start {
            tokens.append(JsonToken(text: slice(start, i), type: .plain))
        } else {
            tokens.append(JsonToken(text: String(scalars[i]), type: .plain))
            i += 1
        }
    }

    var merged: [JsonToken] = []
    var pendingType: JsonTokenType? = nil
    var pendingText = ""
    for token in tokens {
        if let currentType = pendingType,
           currentType == token.type,
           pendingText.utf8.last != UInt8(ascii: "\n"),
           token.text != "\n" {
            pendingText.append(token.text)
        } else {
            if let currentType = pendingType {
                merged.append(JsonToken(text: pendingText, type: currentType))
            }
            pendingType = token.type
            pendingText = token.text
        }
    }
    if let currentType = pendingType {
        merged.append(JsonToken(text: pendingText, type: currentType))
    }
    return merged
}

/// Formats `jsonText` as a syntax-highlighted `AttributedString`.
///
/// - Parameters:
///   - jsonText: The JSON text to highlight (typically pretty-printed via ``prettyPrintJson(_:)``).
///   - isDarkTheme: Whether to use the dark-theme color palette instead of light-theme colors.
/// - Returns: An `AttributedString` styled with monospace font and token colors.
public func formatJsonAttributedString(_ jsonText: String, isDarkTheme: Bool) -> AttributedString {
    let tokens = tokenizeJson(jsonText)
    var result = AttributedString()
    for token in tokens {
        let color: Color
        if isDarkTheme {
            switch token.type {
            case .key: color = colorFromHex(0x38BDF8)
            case .string: color = colorFromHex(0x4ADE80)
            case .number: color = colorFromHex(0xA855F7)
            case .bool: color = colorFromHex(0xF43F5E)
            case .punctuation: color = colorFromHex(0x94A3B8)
            case .comment: color = colorFromHex(0x64748B)
            case .plain: color = colorFromHex(0xE2E8F0)
            }
        } else {
            switch token.type {
            case .key: color = colorFromHex(0x0369A1)
            case .string: color = colorFromHex(0x15803D)
            case .number: color = colorFromHex(0x6D28D9)
            case .bool: color = colorFromHex(0xBE123C)
            case .punctuation: color = colorFromHex(0x475569)
            case .comment: color = colorFromHex(0x64748B)
            case .plain: color = colorFromHex(0x0F172A)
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

internal struct JsonCodeBox: View {
    let jsonText: String
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        SegmentedItemContainer(index: 0, count: 1) {
            ScrollView(.horizontal, showsIndicators: true) {
                Text(formatJsonAttributedString(jsonText, isDarkTheme: colorScheme == .dark))
                    .lineSpacing(4)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

/// Embedded viewer that pretty-prints and syntax-highlights JSON inside a horizontally
/// scrollable, selectable segmented container.
public struct JsonViewer: View {
    private let prettyJsonText: String
    private let byteCount: Int
    private let showSize: Bool

    /// Creates a JSON viewer from a raw JSON string.
    ///
    /// - Parameters:
    ///   - jsonString: The raw JSON string to display.
    ///   - showSize: Whether to show the UTF-8 payload byte size header above the container.
    public init(jsonString: String, showSize: Bool = true) {
        self.prettyJsonText = prettyPrintJson(jsonString)
        self.byteCount = showSize ? jsonString.utf8.count : 0
        self.showSize = showSize
    }

    /// Creates a JSON viewer from a Kotlin ``JsonElement``.
    ///
    /// - Parameters:
    ///   - jsonElement: The ``JsonElement`` to display.
    ///   - showSize: Whether to show the compact UTF-8 payload byte size header above the container.
    public init(jsonElement: JsonElement, showSize: Bool = true) {
        let rawJson = jsonElement.description
        self.init(jsonString: rawJson, showSize: showSize)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if showSize {
                let unit = byteCount == 1 ? "byte" : "bytes"
                Text("JSON payload size: \(formatNumberWithCommas(byteCount)) \(unit)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            JsonCodeBox(jsonText: prettyJsonText)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
