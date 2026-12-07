import SwiftUI
import UIKit

private struct JwtParts {
    let headerPrettyJson: String
    let payloadPrettyJson: String
    let signature: String?
}

private struct DisclosurePart {
    let index: Int
    let claimName: String?
    let prettyJson: String
    let rawBase64Url: String
}

private struct JwsSignaturePart {
    let index: Int
    let clientId: String?
    let protectedHeaderPrettyJson: String?
    let unprotectedHeaderPrettyJson: String?
    let signature: String?
}

private enum ParsedJwtToken {
    case standardJwt(jwt: JwtParts, rawToken: String)
    case jwsJson(payloadPrettyJson: String, signatures: [JwsSignaturePart], rawTokenPrettyJson: String)
    case sdJwt(issuerJwt: JwtParts, disclosures: [DisclosurePart], keyBindingJwt: JwtParts?, rawToken: String)
    case parseError(message: String, rawToken: String)

    var isParseError: Bool {
        if case .parseError = self {
            return true
        }
        return false
    }
}

private struct JwtParseFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

private func decodeBase64UrlData(_ input: String) throws -> Data {
    var base64 = input
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    let remainder = base64.count % 4
    if remainder == 1 {
        throw JwtParseFailure(message: "Invalid base64url length")
    }
    if remainder > 0 {
        base64 += String(repeating: "=", count: 4 - remainder)
    }
    guard let data = Data(base64Encoded: base64) else {
        throw JwtParseFailure(message: "Invalid base64url characters")
    }
    return data
}

private func decodeBase64UrlUtf8(_ input: String) throws -> String {
    let data = try decodeBase64UrlData(input)
    guard let string = String(data: data, encoding: .utf8) else {
        throw JwtParseFailure(message: "Decoded base64url bytes are not valid UTF-8")
    }
    return string
}

private func parseJwtParts(_ jwtString: String) throws -> JwtParts {
    let parts = jwtString.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    guard parts.count == 2 || parts.count == 3 else {
        throw JwtParseFailure(message: "JWT must have 2 or 3 dot-separated parts (found \(parts.count))")
    }
    let headerJson = try decodeBase64UrlUtf8(parts[0])
    let payloadJson = try decodeBase64UrlUtf8(parts[1])
    let sig: String? = (parts.count == 3 && !parts[2].isEmpty) ? parts[2] : nil
    return JwtParts(
        headerPrettyJson: prettyPrintJson(headerJson),
        payloadPrettyJson: prettyPrintJson(payloadJson),
        signature: sig
    )
}

private func parseJwsSignatureEntry(index: Int, entry: [String: Any]) throws -> JwsSignaturePart {
    guard let rawSignature = entry["signature"] as? String else {
        throw JwtParseFailure(message: "Signature entry #\(index) missing string 'signature'")
    }
    let signature: String? = rawSignature.isEmpty ? nil : rawSignature

    let protectedHeaderPrettyJson: String?
    let clientId: String?
    if let protectedAny = entry["protected"] {
        guard let protectedB64 = protectedAny as? String else {
            throw JwtParseFailure(message: "Signature entry #\(index) 'protected' must be a base64url string")
        }
        let headerJson = try decodeBase64UrlUtf8(protectedB64)
        protectedHeaderPrettyJson = prettyPrintJson(headerJson)
        if checkJsonNestingDepth(headerJson, maxDepth: 100),
           let headerData = headerJson.data(using: .utf8),
           let headerObj = try? JSONSerialization.jsonObject(with: headerData, options: []) as? [String: Any],
           let rawClientId = headerObj["client_id"] as? String,
           !rawClientId.isEmpty {
            clientId = rawClientId
        } else {
            clientId = nil
        }
    } else {
        protectedHeaderPrettyJson = nil
        clientId = nil
    }

    let unprotectedHeaderPrettyJson: String?
    if let unprotectedAny = entry["header"] {
        guard let unprotectedObj = unprotectedAny as? [String: Any] else {
            throw JwtParseFailure(message: "Signature entry #\(index) 'header' must be a JSON object")
        }
        let data = try JSONSerialization.data(withJSONObject: unprotectedObj, options: [.withoutEscapingSlashes])
        let compactHeader = String(data: data, encoding: .utf8) ?? "{}"
        unprotectedHeaderPrettyJson = prettyPrintJson(compactHeader)
    } else {
        unprotectedHeaderPrettyJson = nil
    }

    return JwsSignaturePart(
        index: index,
        clientId: clientId,
        protectedHeaderPrettyJson: protectedHeaderPrettyJson,
        unprotectedHeaderPrettyJson: unprotectedHeaderPrettyJson,
        signature: signature
    )
}

private func parseJwsJson(rawTrimmed: String) throws -> ParsedJwtToken {
    guard checkJsonNestingDepth(rawTrimmed, maxDepth: 100) else {
        throw JwtParseFailure(message: "Maximum JSON nesting depth (100) exceeded")
    }
    guard let data = rawTrimmed.data(using: .utf8),
          let jwsObj = try JSONSerialization.jsonObject(with: data, options: []) as? [String: Any] else {
        throw JwtParseFailure(message: "JWS JSON must be a JSON object")
    }
    guard let payloadB64 = jwsObj["payload"] as? String else {
        throw JwtParseFailure(message: "JWS JSON object missing base64url 'payload'")
    }
    let payloadJson = try decodeBase64UrlUtf8(payloadB64)
    let payloadPrettyJson = prettyPrintJson(payloadJson)

    let signatures: [JwsSignaturePart]
    if let sigsAny = jwsObj["signatures"] {
        guard let sigArray = sigsAny as? [[String: Any]], !sigArray.isEmpty else {
            throw JwtParseFailure(message: "'signatures' must be a non-empty JSON array of objects")
        }
        signatures = try sigArray.enumerated().map { index, entry in
            try parseJwsSignatureEntry(index: index, entry: entry)
        }
    } else {
        signatures = [try parseJwsSignatureEntry(index: 0, entry: jwsObj)]
    }

    return .jwsJson(
        payloadPrettyJson: payloadPrettyJson,
        signatures: signatures,
        rawTokenPrettyJson: prettyPrintJson(rawTrimmed)
    )
}

private func parseJwtToken(_ rawTokenString: String) -> ParsedJwtToken {
    let trimmed = rawTokenString.trimmingCharacters(in: .whitespacesAndNewlines)
    do {
        if trimmed.hasPrefix("{") {
            return try parseJwsJson(rawTrimmed: trimmed)
        } else if !trimmed.contains("~") {
            let jwtParts = try parseJwtParts(trimmed)
            return .standardJwt(jwt: jwtParts, rawToken: trimmed)
        } else {
            let tildeParts = trimmed.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
            let issuerJwtParts = try parseJwtParts(tildeParts[0])
            let endsWithTilde = trimmed.hasSuffix("~")
            let rawDisclosureSlice: ArraySlice<String> = endsWithTilde
                ? tildeParts.dropFirst().dropLast()
                : tildeParts[1..<max(1, tildeParts.count - 1)]
            let disclosureStrings = rawDisclosureSlice.filter { !$0.isEmpty }

            let disclosures: [DisclosurePart] = disclosureStrings.enumerated().map { index, discB64 in
                let decodedText = (try? decodeBase64UrlUtf8(discB64)) ?? discB64
                let prettyJson = prettyPrintJson(decodedText)
                var claimName: String? = nil
                if checkJsonNestingDepth(decodedText, maxDepth: 100),
                   let data = decodedText.data(using: .utf8),
                   let array = try? JSONSerialization.jsonObject(with: data, options: []) as? [Any],
                   array.count >= 3,
                   let name = array[1] as? String {
                    claimName = name
                }
                return DisclosurePart(
                    index: index,
                    claimName: claimName,
                    prettyJson: prettyJson,
                    rawBase64Url: discB64
                )
            }

            let kbJwtParts: JwtParts?
            if !endsWithTilde, let last = tildeParts.last, !last.isEmpty {
                kbJwtParts = try parseJwtParts(last)
            } else {
                kbJwtParts = nil
            }

            return .sdJwt(
                issuerJwt: issuerJwtParts,
                disclosures: disclosures,
                keyBindingJwt: kbJwtParts,
                rawToken: trimmed
            )
        }
    } catch {
        return .parseError(
            message: error.localizedDescription.isEmpty ? "Failed to parse token" : error.localizedDescription,
            rawToken: trimmed
        )
    }
}

private struct PlainCodeBox: View {
    let text: String

    var body: some View {
        SegmentedItemContainer(index: 0, count: 1) {
            ScrollView(.horizontal, showsIndicators: true) {
                Text(text)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundStyle(.primary)
                    .lineSpacing(4)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

private struct SectionHeadingView: View {
    let title: String

    var body: some View {
        Text(title)
            .font(.headline)
            .foregroundStyle(.primary)
            .padding(.top, 8)
            .padding(.bottom, 2)
    }
}

private struct SubSectionHeadingView: View {
    let title: String
    let textToCopy: String?

    var body: some View {
        HStack {
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.primary)
            Spacer()
            if let textToCopy = textToCopy {
                Button {
                    UIPasteboard.general.string = textToCopy
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Copy \(title)")
            }
        }
        .padding(.top, 4)
        .padding(.bottom, 2)
    }
}

private struct JwtPartsSectionView: View {
    let jwt: JwtParts

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            SubSectionHeadingView(title: "Header", textToCopy: jwt.headerPrettyJson)
            JsonCodeBox(jsonText: jwt.headerPrettyJson)
                .padding(.bottom, 6)

            SubSectionHeadingView(title: "Payload", textToCopy: jwt.payloadPrettyJson)
            JsonCodeBox(jsonText: jwt.payloadPrettyJson)
                .padding(.bottom, 6)

            SubSectionHeadingView(title: "Signature", textToCopy: jwt.signature)
            PlainCodeBox(text: jwt.signature ?? "Unsigned")
        }
    }
}

/// Embedded viewer that parses and displays a JWT, SD-JWT / SD-JWT+KB, or RFC 7515 JWS JSON
/// Serialization token with syntax-highlighted sections and per-section copy buttons.
public struct JwtViewer: View {
    private let parsedToken: ParsedJwtToken
    private let rawCopyString: String
    private let byteCount: Int
    private let showSize: Bool
    private let showRawToken: Bool

    @State private var isRawTokenExpanded: Bool = false

    /// Creates a JWT viewer from a compact JWS/JWT, SD-JWT, or JWS JSON Serialization string.
    ///
    /// - Parameters:
    ///   - jwtString: The compact JWS/JWT, SD-JWT, or JWS JSON Serialization string.
    ///   - showSize: Whether to show the UTF-8 byte size header above the parsed sections.
    ///   - showRawToken: Whether to show the collapsible raw token section at the bottom.
    public init(
        jwtString: String,
        showSize: Bool = true,
        showRawToken: Bool = true
    ) {
        self.parsedToken = parseJwtToken(jwtString)
        self.rawCopyString = jwtString
        self.byteCount = showSize ? jwtString.utf8.count : 0
        self.showSize = showSize
        self.showRawToken = showRawToken
    }

    private var sizeText: String {
        let formattedSize = formatNumberWithCommas(byteCount)
        let unit = byteCount == 1 ? "byte" : "bytes"
        switch parsedToken {
        case .sdJwt(_, _, let kbJwt, _):
            if kbJwt != nil {
                return "SD-JWT+KB size: \(formattedSize) \(unit)"
            } else {
                return "SD-JWT size: \(formattedSize) \(unit)"
            }
        case .jwsJson(_, let signatures, _):
            if signatures.count > 1 {
                return "Multisigned JWT size: \(formattedSize) \(unit)"
            } else {
                return "JWT size: \(formattedSize) \(unit)"
            }
        case .standardJwt, .parseError:
            return "JWT size: \(formattedSize) \(unit)"
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if showSize {
                Text(sizeText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.bottom, 4)
            }

            switch parsedToken {
            case .standardJwt(let jwt, _):
                JwtPartsSectionView(jwt: jwt)

            case .jwsJson(let payloadPrettyJson, let signatures, _):
                SubSectionHeadingView(title: "Payload", textToCopy: payloadPrettyJson)
                JsonCodeBox(jsonText: payloadPrettyJson)
                    .padding(.bottom, 12)

                SectionHeadingView(title: "Signatures (\(signatures.count))")
                ForEach(0..<signatures.count, id: \.self) { idx in
                    let sig = signatures[idx]
                    let sigTitle = sig.clientId.map { "Signature \(sig.index + 1) (\($0))" }
                        ?? "Signature \(sig.index + 1)"
                    if signatures.count > 1 || sig.clientId != nil {
                        SectionHeadingView(title: sigTitle)
                    }
                    if let protectedJson = sig.protectedHeaderPrettyJson {
                        SubSectionHeadingView(title: "Protected header", textToCopy: protectedJson)
                        JsonCodeBox(jsonText: protectedJson)
                            .padding(.bottom, 6)
                    }
                    if let unprotectedJson = sig.unprotectedHeaderPrettyJson {
                        SubSectionHeadingView(title: "Unprotected header", textToCopy: unprotectedJson)
                        JsonCodeBox(jsonText: unprotectedJson)
                            .padding(.bottom, 6)
                    }
                    SubSectionHeadingView(title: "Signature", textToCopy: sig.signature)
                    PlainCodeBox(text: sig.signature ?? "Unsigned")
                        .padding(.bottom, 6)
                }

            case .sdJwt(let issuerJwt, let disclosures, let keyBindingJwt, _):
                SectionHeadingView(title: "Issuer-signed JWT")
                JwtPartsSectionView(jwt: issuerJwt)

                if !disclosures.isEmpty {
                    SectionHeadingView(title: "Disclosures (\(disclosures.count))")
                        .padding(.top, 10)
                    ForEach(0..<disclosures.count, id: \.self) { idx in
                        let disclosure = disclosures[idx]
                        let disclosureTitle = disclosure.claimName.map { "Disclosure \(disclosure.index + 1) (\($0))" }
                            ?? "Disclosure \(disclosure.index + 1)"
                        SubSectionHeadingView(title: disclosureTitle, textToCopy: disclosure.prettyJson)
                        JsonCodeBox(jsonText: disclosure.prettyJson)
                            .padding(.bottom, 6)
                    }
                }

                if let kbJwt = keyBindingJwt {
                    SectionHeadingView(title: "Key Binding JWT")
                        .padding(.top, 10)
                    JwtPartsSectionView(jwt: kbJwt)
                }

            case .parseError(let message, let rawToken):
                Text("Unable to parse as JWT / SD-JWT: \(message)")
                    .font(.subheadline)
                    .foregroundStyle(.red)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .padding(.bottom, 8)

                SubSectionHeadingView(title: "Raw token", textToCopy: rawToken)
                PlainCodeBox(text: rawToken)
            }

            if showRawToken && !parsedToken.isParseError {
                let rawCopyText: String = {
                    if case .jwsJson(_, _, let rawPretty) = parsedToken {
                        return rawPretty
                    } else {
                        return rawCopyString
                    }
                }()
                HStack {
                    Button {
                        isRawTokenExpanded.toggle()
                    } label: {
                        HStack(spacing: 4) {
                            Text("Raw token")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Image(systemName: isRawTokenExpanded ? "chevron.up" : "chevron.down")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                    .buttonStyle(.plain)

                    Spacer()

                    Button {
                        UIPasteboard.general.string = rawCopyText
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Copy Raw token")
                }
                .padding(.top, 10)

                if isRawTokenExpanded {
                    if case .jwsJson(_, _, let rawPretty) = parsedToken {
                        JsonCodeBox(jsonText: rawPretty)
                    } else {
                        PlainCodeBox(text: rawCopyString)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
