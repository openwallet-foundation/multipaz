#include <cmath>
#include <cstdint>
#include <map>
#include <set>
#include <algorithm>
#include <sstream>

#include "base64.h"
#include "cppbor_parse.h"
#include "x509_aki.h"

#include "Request.h"
#include "logger.h"

using namespace std;

namespace {

bool hasNonWhitespace(const char* s) {
    if (s == nullptr) {
        return false;
    }
    for (size_t i = 0; s[i] != '\0'; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            return true;
        }
    }
    return false;
}

bool isValidBase64UrlNoPad(const char* s) {
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    size_t len = 0;
    for (; s[len] != '\0'; ++len) {
        unsigned char c = static_cast<unsigned char>(s[len]);
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return len > 0 && (len % 4 != 1);
}

bool parseInt32Array(cJSON* arr, std::vector<int64_t>& out) {
    if (!cJSON_IsArray(arr) || cJSON_GetArraySize(arr) == 0) {
        return false;
    }
    cJSON* elem;
    cJSON_ArrayForEach(elem, arr) {
        if (!cJSON_IsNumber(elem)) {
            return false;
        }
        double d = elem->valuedouble;
        if (!std::isfinite(d) || std::floor(d) != d ||
            d < -2147483648.0 || d > 2147483647.0) {
            return false;
        }
        out.push_back(static_cast<int64_t>(d));
    }
    return true;
}

bool parseNonEmptyStringArray(cJSON* arr, std::vector<std::string>& out, bool requireNonBlank) {
    if (!cJSON_IsArray(arr) || cJSON_GetArraySize(arr) == 0) {
        return false;
    }
    cJSON* elem;
    cJSON_ArrayForEach(elem, arr) {
        const char* raw = cJSON_IsString(elem) ? cJSON_GetStringValue(elem) : nullptr;
        if (raw == nullptr || raw[0] == '\0') {
            return false;
        }
        if (requireNonBlank && !hasNonWhitespace(raw)) {
            return false;
        }
        out.push_back(std::string(raw));
    }
    return true;
}

bool isSupportedJweEnc(const std::string& enc) {
    return enc == "A128GCM" ||
           enc == "A192GCM" ||
           enc == "A256GCM" ||
           enc == "A128CBC-HS256" ||
           enc == "A192CBC-HS384" ||
           enc == "A256CBC-HS512";
}

bool parseVpFormatsSupported(cJSON* vpFormatsObj, VpFormatsSupported& out) {
    if (!cJSON_IsObject(vpFormatsObj) || vpFormatsObj->child == nullptr) {
        return false;
    }
    out.present = true;
    for (cJSON* entry = vpFormatsObj->child; entry != nullptr; entry = entry->next) {
        if (entry->string == nullptr || !cJSON_IsObject(entry)) {
            return false;
        }
        std::string fmtName(entry->string);
        if (fmtName == "mso_mdoc" || fmtName == "mso_mdoc_zk") {
            MdocVpFormat& fmt = (fmtName == "mso_mdoc") ? out.msoMdoc : out.msoMdocZk;
            fmt.present = true;
            cJSON* issuerAlgs = cJSON_GetObjectItemCaseSensitive(entry, "issuerauth_alg_values");
            if (issuerAlgs != nullptr) {
                fmt.hasIssuerAuthAlgValues = true;
                if (!parseInt32Array(issuerAlgs, fmt.issuerAuthAlgValues)) {
                    return false;
                }
            }
            cJSON* deviceAlgs = cJSON_GetObjectItemCaseSensitive(entry, "deviceauth_alg_values");
            if (deviceAlgs != nullptr) {
                fmt.hasDeviceAuthAlgValues = true;
                if (!parseInt32Array(deviceAlgs, fmt.deviceAuthAlgValues)) {
                    return false;
                }
            }
        } else if (fmtName == "dc+sd-jwt") {
            out.dcSdJwt.present = true;
            cJSON* sdAlgs = cJSON_GetObjectItemCaseSensitive(entry, "sd-jwt_alg_values");
            if (sdAlgs != nullptr) {
                out.dcSdJwt.hasSdJwtAlgValues = true;
                if (!parseNonEmptyStringArray(sdAlgs, out.dcSdJwt.sdJwtAlgValues, true)) {
                    return false;
                }
            }
            cJSON* kbAlgs = cJSON_GetObjectItemCaseSensitive(entry, "kb-jwt_alg_values");
            if (kbAlgs != nullptr) {
                out.dcSdJwt.hasKbJwtAlgValues = true;
                if (!parseNonEmptyStringArray(kbAlgs, out.dcSdJwt.kbJwtAlgValues, true)) {
                    return false;
                }
            }
        }
    }
    return true;
}

enum class EncJwkStatus {
    NotEligible,
    Eligible,
    InvalidKid,
};

bool isSupportedEcCurve(const std::string& crv) {
    return crv == "P-256" ||
           crv == "P-384" ||
           crv == "P-521" ||
           crv == "brainpoolP256r1" ||
           crv == "brainpoolP320r1" ||
           crv == "brainpoolP384r1" ||
           crv == "brainpoolP512r1";
}

bool isSupportedOkpCurve(const std::string& crv) {
    return crv == "X25519" || crv == "X448";
}

EncJwkStatus checkEncryptionJwk(cJSON* jwk, bool requireExplicitUseEnc) {
    if (!cJSON_IsObject(jwk)) {
        return EncJwkStatus::NotEligible;
    }
    cJSON* useItem = cJSON_GetObjectItemCaseSensitive(jwk, "use");
    if (requireExplicitUseEnc) {
        const char* useRaw = cJSON_IsString(useItem) ? cJSON_GetStringValue(useItem) : nullptr;
        if (useRaw == nullptr || std::string(useRaw) != "enc") {
            return EncJwkStatus::NotEligible;
        }
    } else if (useItem != nullptr) {
        return EncJwkStatus::NotEligible;
    }

    cJSON* keyOpsItem = cJSON_GetObjectItemCaseSensitive(jwk, "key_ops");
    if (keyOpsItem != nullptr) {
        if (!cJSON_IsArray(keyOpsItem)) {
            return EncJwkStatus::NotEligible;
        }
        bool hasKeyAgreementOp = false;
        cJSON* opElem;
        cJSON_ArrayForEach(opElem, keyOpsItem) {
            const char* opRaw = cJSON_IsString(opElem) ? cJSON_GetStringValue(opElem) : nullptr;
            if (opRaw == nullptr) {
                return EncJwkStatus::NotEligible;
            }
            std::string opStr(opRaw);
            if (opStr == "deriveKey" || opStr == "deriveBits") {
                hasKeyAgreementOp = true;
            }
        }
        if (!hasKeyAgreementOp) {
            return EncJwkStatus::NotEligible;
        }
    }

    cJSON* algItem = cJSON_GetObjectItemCaseSensitive(jwk, "alg");
    const char* algRaw = cJSON_IsString(algItem) ? cJSON_GetStringValue(algItem) : nullptr;
    if (algRaw == nullptr || std::string(algRaw) != "ECDH-ES") {
        return EncJwkStatus::NotEligible;
    }

    cJSON* ktyItem = cJSON_GetObjectItemCaseSensitive(jwk, "kty");
    const char* ktyRaw = cJSON_IsString(ktyItem) ? cJSON_GetStringValue(ktyItem) : nullptr;
    if (ktyRaw == nullptr) {
        return EncJwkStatus::NotEligible;
    }
    std::string kty(ktyRaw);

    cJSON* crvItem = cJSON_GetObjectItemCaseSensitive(jwk, "crv");
    const char* crvRaw = cJSON_IsString(crvItem) ? cJSON_GetStringValue(crvItem) : nullptr;
    if (crvRaw == nullptr) {
        return EncJwkStatus::NotEligible;
    }
    std::string crv(crvRaw);

    if (kty == "EC") {
        if (!isSupportedEcCurve(crv)) {
            return EncJwkStatus::NotEligible;
        }
        cJSON* xItem = cJSON_GetObjectItemCaseSensitive(jwk, "x");
        cJSON* yItem = cJSON_GetObjectItemCaseSensitive(jwk, "y");
        const char* xRaw = cJSON_IsString(xItem) ? cJSON_GetStringValue(xItem) : nullptr;
        const char* yRaw = cJSON_IsString(yItem) ? cJSON_GetStringValue(yItem) : nullptr;
        if (!isValidBase64UrlNoPad(xRaw) || !isValidBase64UrlNoPad(yRaw)) {
            return EncJwkStatus::NotEligible;
        }
    } else if (kty == "OKP") {
        if (!isSupportedOkpCurve(crv)) {
            return EncJwkStatus::NotEligible;
        }
        cJSON* xItem = cJSON_GetObjectItemCaseSensitive(jwk, "x");
        const char* xRaw = cJSON_IsString(xItem) ? cJSON_GetStringValue(xItem) : nullptr;
        if (!isValidBase64UrlNoPad(xRaw)) {
            return EncJwkStatus::NotEligible;
        }
    } else {
        return EncJwkStatus::NotEligible;
    }

    cJSON* kidItem = cJSON_GetObjectItemCaseSensitive(jwk, "kid");
    if (kidItem != nullptr) {
        const char* kidRaw = cJSON_IsString(kidItem) ? cJSON_GetStringValue(kidItem) : nullptr;
        if (!hasNonWhitespace(kidRaw)) {
            return EncJwkStatus::InvalidKid;
        }
    }
    return EncJwkStatus::Eligible;
}

bool hasEligibleEncryptionJwk(cJSON* keysArr) {
    for (int pass = 0; pass < 2; ++pass) {
        bool requireExplicitUseEnc = (pass == 0);
        cJSON* jwk;
        cJSON_ArrayForEach(jwk, keysArr) {
            EncJwkStatus status = checkEncryptionJwk(jwk, requireExplicitUseEnc);
            if (status == EncJwkStatus::InvalidKid) {
                return false;
            }
            if (status == EncJwkStatus::Eligible) {
                return true;
            }
        }
    }
    return false;
}

} // namespace

// Helper to extract AKIs from a COSE_Sign1 structure
static void extractAkisFromCoseSign1(const cppbor::Item* coseSign1Item, std::vector<std::vector<uint8_t>>& outAkis) {
    if (!coseSign1Item) return;
    const cppbor::Array* arr = nullptr;
    if (coseSign1Item->asSemanticTag() && coseSign1Item->asSemanticTag()->asArray()) {
        arr = coseSign1Item->asSemanticTag()->asArray();
    } else if (coseSign1Item->asArray()) {
        arr = coseSign1Item->asArray();
    }
    if (!arr || arr->size() < 4) return;

    auto extractFromMap = [&](const cppbor::Map* map) {
        if (!map) return;
        for (auto it = map->begin(); it != map->end(); ++it) {
            bool isX5Chain = false;
            if (it->first->asUint() && it->first->asUint()->value() == 33) {
                isX5Chain = true;
            } else if (it->first->asInt() && it->first->asInt()->value() == 33) {
                isX5Chain = true;
            }
            if (isX5Chain) {
                if (it->second->asBstr()) {
                    const auto& bstrVal = it->second->asBstr()->value();
                    std::vector<uint8_t> aki;
                    if (x509::extractAkiFromDerCert(bstrVal.data(), bstrVal.size(), aki)) {
                        outAkis.push_back(aki);
                    }
                } else if (it->second->asArray()) {
                    auto chainArr = it->second->asArray();
                    for (size_t c = 0; c < chainArr->size(); ++c) {
                        const auto& certElem = chainArr->get(c);
                        if (certElem && certElem->asBstr()) {
                            const auto& bstrVal = certElem->asBstr()->value();
                            std::vector<uint8_t> aki;
                            if (x509::extractAkiFromDerCert(bstrVal.data(), bstrVal.size(), aki)) {
                                outAkis.push_back(aki);
                            }
                        }
                    }
                }
            }
        }
    };

    // 1. Check unprotected header (arr->get(1))
    if (arr->get(1) && arr->get(1)->asMap()) {
        extractFromMap(arr->get(1)->asMap());
    }

    // 2. Check protected header (arr->get(0)) which is a bstr containing CBOR map
    if (arr->get(0) && arr->get(0)->asBstr()) {
        const auto& protBytes = arr->get(0)->asBstr()->value();
        if (!protBytes.empty()) {
            auto [parsedProt, pos, msg] = cppbor::parse(protBytes.data(), protBytes.size());
            if (parsedProt && parsedProt->asMap()) {
                extractFromMap(parsedProt->asMap());
            }
        }
    }
}

// Helper struct for generating permutations
struct PermutationResult {
    std::vector<std::string> claimIds;
    int score;
};

namespace {
constexpr size_t kMaxPermutationDepth = 32;
constexpr size_t kMaxPermutations = 1024;
}

// Recursive function to generate Cartesian product of options
bool generatePermutations(
        size_t depth,
        const std::vector<std::string>& currentClaims,
        int currentScore,
        const std::vector<std::vector<std::vector<std::string>>>& logicalRequirements,
        std::vector<PermutationResult>& results
) {
    if (results.size() >= kMaxPermutations) {
        return false;
    }
    if (depth == logicalRequirements.size()) {
        results.push_back({currentClaims, currentScore});
        return true;
    }

    const auto& fieldOptions = logicalRequirements[depth];
    for (size_t i = 0; i < fieldOptions.size(); ++i) {
        const auto& optionClaimIds = fieldOptions[i];
        int newScore = currentScore + (int)i;

        std::vector<std::string> newClaims = currentClaims;
        newClaims.insert(newClaims.end(), optionClaimIds.begin(), optionClaimIds.end());

        if (!generatePermutations(depth + 1, newClaims, newScore, logicalRequirements, results)) {
            return false;
        }
    }
    return true;
}

std::unique_ptr<MdocRequest> MdocRequest::parseMdocApi(
        const std::string& protocolName,
        cJSON* dataJson,
        int requestIndex
) {
    if (!cJSON_IsObject(dataJson)) {
        return nullptr;
    }
    cJSON* deviceRequestJson = cJSON_GetObjectItemCaseSensitive(dataJson, "deviceRequest");
    const char* deviceRequestRaw = cJSON_IsString(deviceRequestJson)
        ? cJSON_GetStringValue(deviceRequestJson)
        : nullptr;
    if (deviceRequestRaw == nullptr) {
        LOG("Error: deviceRequest not found or not a string");
        return nullptr;
    }
    std::string deviceRequestBase64(deviceRequestRaw);

    std::string deviceRequestBytes = base64UrlDecode(deviceRequestBase64);
    auto [item, pos, message] = cppbor::parse(
            (const uint8_t*) deviceRequestBytes.data(), deviceRequestBytes.size());

    if (!item) {
        LOG("Error parsing DeviceRequest CBOR: %s", message.c_str());
        return nullptr;
    }

    auto map = item->asMap();
    if (!map) {
        LOG("Error: DeviceRequest is not a map");
        return nullptr;
    }

    std::string version = "1.0";
    const auto& versionItem = map->get("version");
    if (versionItem && versionItem->asTstr()) {
        version = versionItem->asTstr()->value();
    }
    int major = 1;
    int minor = 0;
    bool isVersion10 = true;
    if (sscanf(version.c_str(), "%d.%d", &major, &minor) >= 2) {
        isVersion10 = (major < 1 || (major == 1 && minor < 1));
    } else {
        isVersion10 = (version == "1.0");
    }

    // --- Parse DocRequests ---
    const auto& docRequestsArrayItem = map->get("docRequests");
    if (!docRequestsArrayItem || !docRequestsArrayItem->asArray()) {
        LOG("Error: docRequests missing or not an array");
        return nullptr;
    }
    auto docRequestsArray = docRequestsArrayItem->asArray();

    std::vector<std::vector<uint8_t>> topLevelReaderAkis;
    if (!isVersion10) {
        const auto& readerAuthAllItem = map->get("readerAuthAll");
        if (readerAuthAllItem && readerAuthAllItem->asArray()) {
            auto arr = readerAuthAllItem->asArray();
            for (size_t k = 0; k < arr->size(); ++k) {
                extractAkisFromCoseSign1(arr->get(k).get(), topLevelReaderAkis);
            }
        }
    }

    std::vector<DcqlCredentialQuery> credentialQueries;

    for (size_t i = 0; i < docRequestsArray->size(); ++i) {
        const auto& docRequestItem = docRequestsArray->get(i);
        if (!docRequestItem || !docRequestItem->asMap()) continue;
        auto docRequestMap = docRequestItem->asMap();

        std::vector<std::vector<uint8_t>> readerAuthAkis = topLevelReaderAkis;
        const auto& readerAuthItem = docRequestMap->get("readerAuth");
        if (readerAuthItem) {
            extractAkisFromCoseSign1(readerAuthItem.get(), readerAuthAkis);
        }

        const auto& itemsRequestItem = docRequestMap->get("itemsRequest");
        if (!itemsRequestItem) continue;

        // itemsRequest is usually Tagged(24, bstr)
        const uint8_t* irData = nullptr;
        size_t irSize = 0;

        if (itemsRequestItem->asSemanticTag()) {
            auto bstr = itemsRequestItem->asSemanticTag()->asBstr();
            if (bstr) {
                irData = bstr->value().data();
                irSize = bstr->value().size();
            }
        } else if (itemsRequestItem->asBstr()) {
            // Handle case where it might just be a bstr
            irData = itemsRequestItem->asBstr()->value().data();
            irSize = itemsRequestItem->asBstr()->value().size();
        }

        if (!irData) continue;

        auto [itemsRequestParsed, pos2, message2] = cppbor::parse(irData, irSize);
        if (!itemsRequestParsed) continue;

        auto itemsRequestMap = itemsRequestParsed->asMap();
        if (!itemsRequestMap) continue;

        const auto& docTypeItem = itemsRequestMap->get("docType");
        if (!docTypeItem || !docTypeItem->asTstr()) continue;
        std::string docType = docTypeItem->asTstr()->value();

        std::string credId = "cred" + std::to_string(i);

        // Registry to track unique claims: "namespace/element" -> "claimID"
        std::map<std::string, std::string> claimIdRegistry;
        std::vector<DcqlRequestedClaim> dcqlClaims;
        int claimCounter = 0;

        // --- Handle AlternativeDataElements (DocRequestInfo) ---
        std::vector<std::vector<std::vector<std::string>>> logicalRequirements;

        const auto& nameSpacesItem = itemsRequestMap->get("nameSpaces");
        if (!nameSpacesItem || !nameSpacesItem->asMap()) continue;
        auto nameSpacesMap = nameSpacesItem->asMap();

        // Check for requestInfo / alternativeDataElements
        cppbor::Array* altDataElementsArray = nullptr;
        std::string docFormat = "mso_mdoc";
        std::map<std::string, std::vector<std::string>> dataElementIdentifierMapping;
        std::vector<std::vector<uint8_t>> issuerIdentifiers;
        bool multiple = false;
        bool hasZkRequest = false;
        bool zkRequired = false;
        bool nonKeyBoundSupported = false;
        bool hasTransactionData = nameSpacesMap->get("org.iso.transactiondata") != nullptr;

        const auto& requestInfoItem = itemsRequestMap->get("requestInfo");
        if (requestInfoItem) {
            auto riMap = requestInfoItem->asMap();
            if (riMap) {
                const auto& altItem = riMap->get("alternativeDataElements");
                if (altItem) altDataElementsArray = altItem->asArray();

                const auto& docFormatItem = riMap->get("docFormat");
                if (docFormatItem && docFormatItem->asTstr()) {
                    docFormat = docFormatItem->asTstr()->value();
                }

                // TODO: Enforce docResponseEncryption.matchSameDocuments during picker matching.

                if (!isVersion10) {
                    const auto& uniqueDocSetRequiredItem = riMap->get("uniqueDocSetRequired");
                    if (uniqueDocSetRequiredItem && uniqueDocSetRequiredItem->asBool()) {
                        multiple = !uniqueDocSetRequiredItem->asBool()->value();
                    }

                    const auto& nkbsItem = riMap->get("nonKeyBoundSupported");
                    if (nkbsItem && nkbsItem->asBool() && nkbsItem->asBool()->value()) {
                        nonKeyBoundSupported = true;
                    }

                    const auto& zkReqItem = riMap->get("zkRequest");
                    if (zkReqItem && zkReqItem->asMap()) {
                        hasZkRequest = true;
                        const auto& zkReqFlag = zkReqItem->asMap()->get("zkRequired");
                        if (zkReqFlag && zkReqFlag->asBool() && zkReqFlag->asBool()->value()) {
                            zkRequired = true;
                        }
                    }

                    const auto& txDataItem = riMap->get("transactionData");
                    if (txDataItem && txDataItem->asMap() && txDataItem->asMap()->size() > 0) {
                        hasTransactionData = true;
                    }
                }

                const auto& issuerIdentifiersItem = riMap->get("issuerIdentifiers");
                if (issuerIdentifiersItem && issuerIdentifiersItem->asArray()) {
                    auto arr = issuerIdentifiersItem->asArray();
                    for (size_t k = 0; k < arr->size(); ++k) {
                        const auto& elem = arr->get(k);
                        if (elem && elem->asBstr()) {
                            issuerIdentifiers.push_back(elem->asBstr()->value());
                        }
                    }
                }

                const auto& deimItem = riMap->get("dataElementIdentifierMapping");
                if (deimItem && deimItem->asMap()) {
                    auto deimMap = deimItem->asMap();
                    for (auto it = deimMap->begin(); it != deimMap->end(); ++it) {
                        if (!it->first->asTstr()) continue;
                        std::string deName = it->first->asTstr()->value();
                        auto pathArray = it->second ? it->second->asArray() : nullptr;
                        if (pathArray) {
                            std::vector<std::string> path;
                            for (size_t k = 0; k < pathArray->size(); ++k) {
                                const auto& pElem = pathArray->get(k);
                                if (pElem->asTstr()) {
                                    path.push_back(pElem->asTstr()->value());
                                } else if (pElem->asUint()) {
                                    path.push_back(std::to_string(pElem->asUint()->value()));
                                } else if (pElem->asInt()) {
                                    path.push_back(std::to_string(pElem->asInt()->value()));
                                } else if (pElem->asNull()) {
                                    path.push_back("null");
                                }
                            }
                            dataElementIdentifierMapping[deName] = path;
                        }
                    }
                }
            }
        }

        auto registerClaim = [&](const std::string& ns, const std::string& elem, bool intent) -> std::string {
            std::string key = ns + "/" + elem;
            if (claimIdRegistry.find(key) != claimIdRegistry.end()) {
                return claimIdRegistry[key];
            }
            std::string id = "claim" + std::to_string(claimCounter++);
            std::vector<std::string> path;
            if (ns == "_") {
                if (dataElementIdentifierMapping.count(elem) > 0) {
                    path = dataElementIdentifierMapping[elem];
                } else {
                    LOG("Warning: No mapping for element %s in namespace _", elem.c_str());
                    path = {ns, elem};
                }
            } else {
                path = {ns, elem};
            }

            bool useMdlAgeOverSubstitution =
                    docFormat != "dc+sd-jwt" && isMdlAgeOverDataElement(docType, ns, elem);
            dcqlClaims.push_back(DcqlRequestedClaim(id, {}, path, intent, useMdlAgeOverSubstitution));
            claimIdRegistry[key] = id;
            return id;
        };

        int mdlAgeOverRequirementsAdded = 0;
        for (auto nsIt = nameSpacesMap->begin(); nsIt != nameSpacesMap->end(); ++nsIt) {
            if (!nsIt->first->asTstr()) continue;
            std::string nsName = nsIt->first->asTstr()->value();
            auto elemsMap = nsIt->second ? nsIt->second->asMap() : nullptr;
            if (!elemsMap) continue;

            for (auto elemIt = elemsMap->begin(); elemIt != elemsMap->end(); ++elemIt) {
                if (!elemIt->first->asTstr()) continue;
                std::string elemName = elemIt->first->asTstr()->value();
                if (docFormat != "dc+sd-jwt" && isMdlAgeOverDataElement(docType, nsName, elemName)) {
                    if (mdlAgeOverRequirementsAdded >= 2) {
                        continue;
                    }
                    mdlAgeOverRequirementsAdded++;
                }
                bool intentToRetain = false;
                if (elemIt->second->asBool()) {
                    intentToRetain = elemIt->second->asBool()->value();
                }

                // Option 0: Base Claim
                std::string baseClaimId = registerClaim(nsName, elemName, intentToRetain);
                std::vector<std::vector<std::string>> optionsForThisField;
                optionsForThisField.push_back({baseClaimId});

                // Find Alternatives
                if (altDataElementsArray) {
                    for (size_t a = 0; a < altDataElementsArray->size(); ++a) {
                        const auto& altSetItem = altDataElementsArray->get(a);
                        if (!altSetItem || !altSetItem->asMap()) continue;
                        auto altSetMap = altSetItem->asMap();

                        const auto& reqElemItem = altSetMap->get("requestedElement");
                        if (!reqElemItem) continue;

                        std::string reqNs, reqElem;

                        // Support both Map ({"nameSpace": "...", "dataElement": "..."})
                        // and Array (["nameSpace", "dataElement"]) formats.
                        if (reqElemItem->asMap()) {
                            auto reqElemMap = reqElemItem->asMap();
                            const auto& reqNsItem = reqElemMap->get("nameSpace");
                            const auto& reqDeItem = reqElemMap->get("dataElement");
                            if (reqNsItem && reqNsItem->asTstr() && reqDeItem && reqDeItem->asTstr()) {
                                reqNs = reqNsItem->asTstr()->value();
                                reqElem = reqDeItem->asTstr()->value();
                            }
                        } else if (reqElemItem->asArray()) {
                            auto reqElemArray = reqElemItem->asArray();
                            if (reqElemArray->size() >= 2) {
                                const auto& reqNsItem = reqElemArray->get(0);
                                const auto& reqDeItem = reqElemArray->get(1);
                                if (reqNsItem && reqNsItem->asTstr() && reqDeItem && reqDeItem->asTstr()) {
                                    reqNs = reqNsItem->asTstr()->value();
                                    reqElem = reqDeItem->asTstr()->value();
                                }
                            }
                        }

                        if (!reqNs.empty() && reqNs == nsName && reqElem == elemName) {
                            const auto& altElemSetsItem = altSetMap->get("alternativeElementSets");
                            if (!altElemSetsItem || !altElemSetsItem->asArray()) continue;
                            auto altElemSets = altElemSetsItem->asArray();

                            for (size_t b = 0; b < altElemSets->size(); ++b) {
                                const auto& altSetArrayItem = altElemSets->get(b);
                                if (!altSetArrayItem || !altSetArrayItem->asArray()) continue;
                                auto altSet = altSetArrayItem->asArray();

                                std::vector<std::string> altOptionClaimIds;
                                bool setValid = true;
                                for (size_t c = 0; c < altSet->size(); ++c) {
                                    const auto& altRefItem = altSet->get(c);
                                    if (!altRefItem) { setValid = false; break; }

                                    std::string altNs, altDe;

                                    if (altRefItem->asMap()) {
                                        auto altRef = altRefItem->asMap();
                                        const auto& altNsItem = altRef->get("nameSpace");
                                        const auto& altDeItem = altRef->get("dataElement");
                                        if (altNsItem && altNsItem->asTstr() && altDeItem && altDeItem->asTstr()) {
                                            altNs = altNsItem->asTstr()->value();
                                            altDe = altDeItem->asTstr()->value();
                                        }
                                    } else if (altRefItem->asArray()) {
                                        auto altRefArray = altRefItem->asArray();
                                        if (altRefArray->size() >= 2) {
                                            const auto& altNsItem = altRefArray->get(0);
                                            const auto& altDeItem = altRefArray->get(1);
                                            if (altNsItem && altNsItem->asTstr() && altDeItem && altDeItem->asTstr()) {
                                                altNs = altNsItem->asTstr()->value();
                                                altDe = altDeItem->asTstr()->value();
                                            }
                                        }
                                    }

                                    if (altNs.empty() || altDe.empty()) {
                                        setValid = false;
                                        break;
                                    }

                                    // Register with original intent
                                    altOptionClaimIds.push_back(registerClaim(altNs, altDe, intentToRetain));
                                }
                                if (setValid) {
                                    optionsForThisField.push_back(altOptionClaimIds);
                                }
                            }
                        }
                    }
                }
                logicalRequirements.push_back(optionsForThisField);
            }
        }

        std::vector<DcqlClaimSet> claimSets;
        bool hasAlternatives = false;
        for (const auto& req : logicalRequirements) {
            if (req.size() > 1) { hasAlternatives = true; break; }
        }

        if (hasAlternatives) {
            if (logicalRequirements.size() > kMaxPermutationDepth) {
                return nullptr;
            }
            std::vector<PermutationResult> permutations;
            if (!generatePermutations(0, {}, 0, logicalRequirements, permutations)) {
                return nullptr;
            }

            // Sort by score (ascending)
            std::sort(permutations.begin(), permutations.end(),
                      [](const PermutationResult& a, const PermutationResult& b) {
                          return a.score < b.score;
                      });

            for (const auto& perm : permutations) {
                claimSets.push_back(DcqlClaimSet{perm.claimIds});
            }
        }

        std::string format = "mso_mdoc";
        std::string mdocDocType = "";
        std::vector<std::string> vctValues;

        if (docFormat == "dc+sd-jwt") {
            format = "dc+sd-jwt";
            vctValues.push_back(docType);
        } else {
            if (zkRequired) {
                format = "mso_mdoc_zk";
            }
            mdocDocType = docType;
        }

        bool keyBindingRequired = isVersion10 || !nonKeyBoundSupported || zkRequired;

        credentialQueries.push_back(DcqlCredentialQuery(
                credId,
                format,
                mdocDocType,
                vctValues,
                issuerIdentifiers,
                readerAuthAkis,
                dcqlClaims,
                claimSets,
                isVersion10,
                multiple,
                keyBindingRequired,
                hasTransactionData,
                !issuerIdentifiers.empty()
        ));
    }

    // --- Parse DeviceRequestInfo (UseCases) ---
    std::vector<DcqlCredentialSetQuery> credentialSetQueries;

    std::unique_ptr<cppbor::Item> drItem;
    cppbor::Map* drInfoMap = nullptr;

    if (!isVersion10) {
        const auto& deviceRequestInfoItem = map->get("deviceRequestInfo");
        if (deviceRequestInfoItem) {
            if (deviceRequestInfoItem->asSemanticTag()) {
                auto innerBytes = deviceRequestInfoItem->asSemanticTag()->asBstr();
                if (innerBytes) {
                    auto parseResult = cppbor::parse(innerBytes->value());
                    drItem = std::move(std::get<0>(parseResult));
                    if (drItem) drInfoMap = drItem->asMap();
                }
            }
        }
    }

    if (drInfoMap) {
        const auto& useCasesItem = drInfoMap->get("useCases");
        if (useCasesItem && useCasesItem->asArray()) {
            auto useCasesArray = useCasesItem->asArray();
            for (size_t u = 0; u < useCasesArray->size(); ++u) {
                const auto& useCaseItem = useCasesArray->get(u);
                if (!useCaseItem || !useCaseItem->asMap()) continue;
                auto useCaseMap = useCaseItem->asMap();

                bool mandatory = true;
                if (const auto& m = useCaseMap->get("mandatory")) {
                    if (m->asBool()) mandatory = m->asBool()->value();
                }

                const auto& documentSetsItem = useCaseMap->get("documentSets");
                if (!documentSetsItem || !documentSetsItem->asArray()) continue;
                auto documentSetsArray = documentSetsItem->asArray();

                std::vector<DcqlCredentialSetOption> options;

                for (size_t d = 0; d < documentSetsArray->size(); ++d) {
                    const auto& docSetItem = documentSetsArray->get(d);
                    if (!docSetItem) continue;

                    const cppbor::Array* docRequestIdsArray = nullptr;

                    // Support both Map (with "docRequestIds" key) and direct Array formats
                    if (docSetItem->asArray()) {
                        docRequestIdsArray = docSetItem->asArray();
                    } else if (docSetItem->asMap()) {
                        const auto& drIds = docSetItem->asMap()->get("docRequestIds");
                        if (drIds) docRequestIdsArray = drIds->asArray();
                    }

                    if (docRequestIdsArray) {
                        std::vector<std::string> credentialIds;
                        for (size_t r = 0; r < docRequestIdsArray->size(); ++r) {
                            const auto& idItem = docRequestIdsArray->get(r);
                            if (!idItem || !idItem->asUint()) continue;

                            uint64_t idx = idItem->asUint()->value();
                            if (idx < credentialQueries.size()) {
                                credentialIds.push_back(credentialQueries[idx].id);
                            }
                        }
                        // Only add if we found valid request IDs
                        if (!credentialIds.empty()) {
                            options.push_back(DcqlCredentialSetOption{credentialIds});
                        }
                    }
                }

                credentialSetQueries.push_back(DcqlCredentialSetQuery(mandatory, options));
            }
        }
    }

    DcqlQuery dcqlQuery(credentialQueries, credentialSetQueries);
    // dcqlQuery.log();

    return std::unique_ptr<MdocRequest> { new MdocRequest(protocolName, dcqlQuery, requestIndex) };
}

std::vector<Combination> MdocRequest::getCredentialCombinations(const CredentialDatabase* db, const std::string& protocol) {
    auto result = dcqlQuery.execute((CredentialDatabase*)db, protocol);
    if (result.has_value()) {
        return result.value().getCredentialCombinations();
    }
    return {};
}

std::unique_ptr<OpenID4VPRequest> OpenID4VPRequest::parseOpenID4VP(
        cJSON* dataJson,
        std::string protocolName,
        int requestIndex
) {
    if (!cJSON_IsObject(dataJson)) {
        return nullptr;
    }

    std::vector<std::vector<uint8_t>> readerAuthAkis;
    cJSON* parsedPayload = nullptr;
    cJSON* payloadJson = nullptr;

    auto extractX5cAkis = [&](cJSON* headerObj) {
        cJSON* x5c = cJSON_GetObjectItemCaseSensitive(headerObj, "x5c");
        if (x5c && cJSON_IsArray(x5c)) {
            cJSON* certObj;
            cJSON_ArrayForEach(certObj, x5c) {
                if (cJSON_IsString(certObj)) {
                    const char* certRaw = cJSON_GetStringValue(certObj);
                    if (certRaw != nullptr) {
                        std::string certDer = base64UrlDecode(certRaw);
                        std::vector<uint8_t> aki;
                        if (x509::extractAkiFromDerCert((const uint8_t*)certDer.data(), certDer.size(), aki)) {
                            readerAuthAkis.push_back(aki);
                        }
                    }
                }
            }
        }
    };

    if (protocolName == "openid4vp-v1-unsigned") {
        if (cJSON_GetObjectItemCaseSensitive(dataJson, "request") != nullptr ||
            cJSON_GetObjectItemCaseSensitive(dataJson, "signatures") != nullptr ||
            cJSON_GetObjectItemCaseSensitive(dataJson, "payload") != nullptr) {
            return nullptr;
        }
        payloadJson = dataJson;
    } else if (protocolName == "openid4vp-v1-signed") {
        cJSON* request = cJSON_GetObjectItemCaseSensitive(dataJson, "request");
        const char* jwtRaw = cJSON_IsString(request) ? cJSON_GetStringValue(request) : nullptr;
        if (jwtRaw == nullptr || jwtRaw[0] == '\0') {
            return nullptr;
        }
        std::string jwtStr(jwtRaw);
        size_t firstDot = jwtStr.find('.');
        if (firstDot == std::string::npos || firstDot == 0) {
            return nullptr;
        }
        size_t secondDot = jwtStr.find('.', firstDot + 1);
        if (secondDot == std::string::npos || secondDot == firstDot + 1) {
            return nullptr;
        }
        if (jwtStr.find('.', secondDot + 1) != std::string::npos ||
            secondDot + 1 >= jwtStr.size()) {
            return nullptr;
        }

        std::string headerBase64 = jwtStr.substr(0, firstDot);
        std::string headerJsonStr = base64UrlDecode(headerBase64);
        cJSON* headerJson = cJSON_ParseWithLength(headerJsonStr.data(), headerJsonStr.size());
        if (!cJSON_IsObject(headerJson)) {
            cJSON_Delete(headerJson);
            return nullptr;
        }
        extractX5cAkis(headerJson);
        cJSON_Delete(headerJson);

        std::string payloadBase64 = jwtStr.substr(firstDot + 1, secondDot - firstDot - 1);
        std::string payload = base64UrlDecode(payloadBase64);
        parsedPayload = cJSON_ParseWithLength(payload.data(), payload.size());
        if (!cJSON_IsObject(parsedPayload)) {
            cJSON_Delete(parsedPayload);
            return nullptr;
        }
        payloadJson = parsedPayload;
    } else if (protocolName == "openid4vp-v1-multisigned") {
        // OpenID4VP 1.0 Appendix A.3.2.2 allows the JWS JSON Serialization either at the root of
        // `data` or nested under `data.request`.
        cJSON* multisignedObj = dataJson;
        cJSON* request = cJSON_GetObjectItemCaseSensitive(dataJson, "request");
        if (request != nullptr) {
            if (!cJSON_IsObject(request)) {
                return nullptr;
            }
            multisignedObj = request;
        }

        cJSON* payloadItem = cJSON_GetObjectItemCaseSensitive(multisignedObj, "payload");
        const char* rawPayload = cJSON_IsString(payloadItem) ? cJSON_GetStringValue(payloadItem) : nullptr;
        if (rawPayload == nullptr || rawPayload[0] == '\0') {
            return nullptr;
        }
        cJSON* signaturesItem = cJSON_GetObjectItemCaseSensitive(multisignedObj, "signatures");
        if (!cJSON_IsArray(signaturesItem) || cJSON_GetArraySize(signaturesItem) == 0) {
            return nullptr;
        }
        cJSON* sig;
        cJSON_ArrayForEach(sig, signaturesItem) {
            if (!cJSON_IsObject(sig)) {
                return nullptr;
            }
            cJSON* prot = cJSON_GetObjectItemCaseSensitive(sig, "protected");
            cJSON* signature = cJSON_GetObjectItemCaseSensitive(sig, "signature");
            const char* protRaw = cJSON_IsString(prot) ? cJSON_GetStringValue(prot) : nullptr;
            const char* sigRaw = cJSON_IsString(signature) ? cJSON_GetStringValue(signature) : nullptr;
            if (protRaw == nullptr || protRaw[0] == '\0' || sigRaw == nullptr || sigRaw[0] == '\0') {
                return nullptr;
            }
            std::string protJsonStr = base64UrlDecode(protRaw);
            cJSON* protJson = cJSON_ParseWithLength(protJsonStr.data(), protJsonStr.size());
            if (!cJSON_IsObject(protJson)) {
                cJSON_Delete(protJson);
                return nullptr;
            }
            extractX5cAkis(protJson);
            cJSON_Delete(protJson);
        }

        std::string payload = base64UrlDecode(rawPayload);
        parsedPayload = cJSON_ParseWithLength(payload.data(), payload.size());
        if (!cJSON_IsObject(parsedPayload)) {
            cJSON_Delete(parsedPayload);
            return nullptr;
        }
        if (cJSON_GetObjectItemCaseSensitive(parsedPayload, "client_id") != nullptr) {
            cJSON_Delete(parsedPayload);
            return nullptr;
        }
        payloadJson = parsedPayload;
    } else {
        return nullptr;
    }

    cJSON* responseTypeItem = cJSON_GetObjectItemCaseSensitive(payloadJson, "response_type");
    if (responseTypeItem != nullptr) {
        const char* rtRaw = cJSON_IsString(responseTypeItem) ? cJSON_GetStringValue(responseTypeItem) : nullptr;
        if (rtRaw == nullptr || std::string(rtRaw) != "vp_token") {
            cJSON_Delete(parsedPayload);
            return nullptr;
        }
    }

    cJSON* responseModeItem = cJSON_GetObjectItemCaseSensitive(payloadJson, "response_mode");
    const char* rmRaw = cJSON_IsString(responseModeItem) ? cJSON_GetStringValue(responseModeItem) : nullptr;
    if (rmRaw == nullptr) {
        cJSON_Delete(parsedPayload);
        return nullptr;
    }
    std::string responseMode(rmRaw);
    if (responseMode != "dc_api" && responseMode != "dc_api.jwt") {
        cJSON_Delete(parsedPayload);
        return nullptr;
    }

    if (cJSON_GetObjectItemCaseSensitive(payloadJson, "redirect_uri") != nullptr ||
        cJSON_GetObjectItemCaseSensitive(payloadJson, "response_uri") != nullptr) {
        cJSON_Delete(parsedPayload);
        return nullptr;
    }

    VpFormatsSupported vpFormats;
    cJSON* clientMetaItem = cJSON_GetObjectItemCaseSensitive(payloadJson, "client_metadata");
    if (responseMode == "dc_api.jwt" && !cJSON_IsObject(clientMetaItem)) {
        cJSON_Delete(parsedPayload);
        return nullptr;
    }
    if (clientMetaItem != nullptr) {
        if (!cJSON_IsObject(clientMetaItem)) {
            cJSON_Delete(parsedPayload);
            return nullptr;
        }
        if (cJSON_GetObjectItemCaseSensitive(clientMetaItem, "jwks_uri") != nullptr) {
            cJSON_Delete(parsedPayload);
            return nullptr;
        }
        std::vector<std::string> encValues;
        cJSON* encValuesItem = cJSON_GetObjectItemCaseSensitive(
            clientMetaItem, "encrypted_response_enc_values_supported");
        if (encValuesItem != nullptr) {
            if (!parseNonEmptyStringArray(encValuesItem, encValues, true)) {
                cJSON_Delete(parsedPayload);
                return nullptr;
            }
            if (responseMode == "dc_api.jwt") {
                bool anySupported = false;
                for (const auto& enc : encValues) {
                    if (isSupportedJweEnc(enc)) {
                        anySupported = true;
                        break;
                    }
                }
                if (!anySupported) {
                    cJSON_Delete(parsedPayload);
                    return nullptr;
                }
            }
        }
        cJSON* vpFormatsItem = cJSON_GetObjectItemCaseSensitive(clientMetaItem, "vp_formats_supported");
        if (vpFormatsItem != nullptr) {
            if (!parseVpFormatsSupported(vpFormatsItem, vpFormats)) {
                cJSON_Delete(parsedPayload);
                return nullptr;
            }
        }
        cJSON* jwksItem = cJSON_GetObjectItemCaseSensitive(clientMetaItem, "jwks");
        cJSON* keysArr = nullptr;
        if (jwksItem != nullptr) {
            if (!cJSON_IsObject(jwksItem)) {
                cJSON_Delete(parsedPayload);
                return nullptr;
            }
            keysArr = cJSON_GetObjectItemCaseSensitive(jwksItem, "keys");
            if (!cJSON_IsArray(keysArr)) {
                cJSON_Delete(parsedPayload);
                return nullptr;
            }
            cJSON* keyObj;
            cJSON_ArrayForEach(keyObj, keysArr) {
                if (!cJSON_IsObject(keyObj)) {
                    cJSON_Delete(parsedPayload);
                    return nullptr;
                }
            }
        }
        if (responseMode == "dc_api.jwt") {
            if (keysArr == nullptr || cJSON_GetArraySize(keysArr) == 0 ||
                !hasEligibleEncryptionJwk(keysArr)) {
                cJSON_Delete(parsedPayload);
                return nullptr;
            }
        }
    }

    cJSON* query = cJSON_GetObjectItemCaseSensitive(payloadJson, "dcql_query");
    auto dcqlQueryOpt = DcqlQuery::parse(query);
    if (!dcqlQueryOpt.has_value()) {
        cJSON_Delete(parsedPayload);
        return nullptr;
    }
    DcqlQuery dcqlQuery = std::move(*dcqlQueryOpt);
    dcqlQuery.vpFormatsSupported = std::move(vpFormats);
    if (!readerAuthAkis.empty()) {
        for (auto& cq : dcqlQuery.dcqlCredentialQueries) {
            cq.readerAuthAkis = readerAuthAkis;
        }
    }
    cJSON* txDataArr = cJSON_GetObjectItemCaseSensitive(payloadJson, "transaction_data");
    if (txDataArr && cJSON_IsArray(txDataArr)) {
        cJSON* txEntry;
        cJSON_ArrayForEach(txEntry, txDataArr) {
            if (cJSON_IsString(txEntry)) {
                const char* txRaw = cJSON_GetStringValue(txEntry);
                if (txRaw == nullptr) {
                    continue;
                }
                std::string txJsonStr = base64UrlDecode(txRaw);
                cJSON* txJson = cJSON_ParseWithLength(txJsonStr.data(), txJsonStr.size());
                if (cJSON_IsObject(txJson)) {
                    cJSON* credIds = cJSON_GetObjectItemCaseSensitive(txJson, "credential_ids");
                    if (credIds && cJSON_IsArray(credIds)) {
                        cJSON* cid;
                        cJSON_ArrayForEach(cid, credIds) {
                            if (cJSON_IsString(cid)) {
                                const char* cidRaw = cJSON_GetStringValue(cid);
                                if (cidRaw == nullptr) {
                                    continue;
                                }
                                std::string cidStr(cidRaw);
                                for (auto& cq : dcqlQuery.dcqlCredentialQueries) {
                                    if (cq.id == cidStr) {
                                        cq.hasTransactionData = true;
                                    }
                                }
                            }
                        }
                    }
                }
                cJSON_Delete(txJson);
            }
        }
    }
    cJSON_Delete(parsedPayload);

    return std::unique_ptr<OpenID4VPRequest> { new OpenID4VPRequest(
            protocolName,
            dcqlQuery,
            requestIndex
    )};
}