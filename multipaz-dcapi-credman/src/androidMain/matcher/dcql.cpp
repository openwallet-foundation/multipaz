
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <set>

#include "dcql.h"
#include "logger.h"
#include "paths.h"
#include "base64.h"

extern "C" {
#include "credentialmanager.h"
}

namespace {
constexpr int kMaxPathSegments = 32;

bool isValidDcqlId(const std::string& s) {
    if (s.empty()) {
        return false;
    }
    for (unsigned char c : s) {
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool isValidBase64UrlNoPad(const std::string& s) {
    if (s.empty() || (s.size() % 4 == 1)) {
        return false;
    }
    for (unsigned char c : s) {
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}
}

std::optional<DcqlQuery> DcqlQuery::parse(cJSON* dcqlQuery) {
    if (!cJSON_IsObject(dcqlQuery)) {
        return std::nullopt;
    }

    auto dcqlCredentialQueries = std::vector<DcqlCredentialQuery>();
    auto dcqlCredentialSetQueries = std::vector<DcqlCredentialSetQuery>();

    cJSON* credentials = cJSON_GetObjectItemCaseSensitive(dcqlQuery, "credentials");
    if (!cJSON_IsArray(credentials) || cJSON_GetArraySize(credentials) == 0) {
        return std::nullopt;
    }
    cJSON* credentialSets = cJSON_GetObjectItemCaseSensitive(dcqlQuery, "credential_sets");
    if (credentialSets != nullptr &&
        (!cJSON_IsArray(credentialSets) || cJSON_GetArraySize(credentialSets) == 0)) {
        return std::nullopt;
    }

    std::set<std::string> seenCredentialIds;
    cJSON* credential;
    cJSON_ArrayForEach(credential, credentials) {
        if (!cJSON_IsObject(credential)) {
            return std::nullopt;
        }
        std::vector<std::string> vctValues;
        std::vector<DcqlRequestedClaim> requestedClaims;
        std::vector<DcqlClaimSet> claimSets;
        std::string mdocDocType;

        cJSON* idJson = cJSON_GetObjectItemCaseSensitive(credential, "id");
        const char* idRaw = cJSON_IsString(idJson) ? cJSON_GetStringValue(idJson) : nullptr;
        if (idRaw == nullptr) {
            return std::nullopt;
        }
        std::string id(idRaw);
        if (!isValidDcqlId(id) || !seenCredentialIds.insert(id).second) {
            return std::nullopt;
        }

        cJSON* formatJson = cJSON_GetObjectItemCaseSensitive(credential, "format");
        const char* formatRaw = cJSON_IsString(formatJson) ? cJSON_GetStringValue(formatJson) : nullptr;
        if (formatRaw == nullptr || formatRaw[0] == '\0') {
            return std::nullopt;
        }
        std::string format(formatRaw);

        cJSON* meta = cJSON_GetObjectItemCaseSensitive(credential, "meta");
        if (!cJSON_IsObject(meta)) {
            return std::nullopt;
        }
        if (format == "mso_mdoc" || format == "mso_mdoc_zk") {
            cJSON* doctypeJson = cJSON_GetObjectItemCaseSensitive(meta, "doctype_value");
            const char* doctypeRaw = cJSON_IsString(doctypeJson) ? cJSON_GetStringValue(doctypeJson) : nullptr;
            if (doctypeRaw == nullptr || doctypeRaw[0] == '\0') {
                return std::nullopt;
            }
            mdocDocType = std::string(doctypeRaw);
            cJSON* zkSystemType = cJSON_GetObjectItemCaseSensitive(meta, "zk_system_type");
            if (zkSystemType != nullptr) {
                if (!cJSON_IsArray(zkSystemType)) {
                    return std::nullopt;
                }
                cJSON* specElem;
                cJSON_ArrayForEach(specElem, zkSystemType) {
                    if (!cJSON_IsObject(specElem)) {
                        return std::nullopt;
                    }
                    cJSON* specId = cJSON_GetObjectItemCaseSensitive(specElem, "id");
                    const char* specIdRaw = cJSON_IsString(specId) ? cJSON_GetStringValue(specId) : nullptr;
                    if (specIdRaw == nullptr || specIdRaw[0] == '\0') {
                        return std::nullopt;
                    }
                }
            }
        } else if (format == "dc+sd-jwt") {
            cJSON* vctValuesObj = cJSON_GetObjectItemCaseSensitive(meta, "vct_values");
            if (!cJSON_IsArray(vctValuesObj) || cJSON_GetArraySize(vctValuesObj) == 0) {
                return std::nullopt;
            }
            cJSON* vctValueObj;
            cJSON_ArrayForEach(vctValueObj, vctValuesObj) {
                const char* vctRaw = cJSON_IsString(vctValueObj) ? cJSON_GetStringValue(vctValueObj) : nullptr;
                if (vctRaw == nullptr || vctRaw[0] == '\0') {
                    return std::nullopt;
                }
                vctValues.push_back(std::string(vctRaw));
            }
        } else {
            return std::nullopt;
        }

        std::set<std::string> seenClaimIds;
        bool allClaimsHaveIds = true;

        cJSON* claimsObj = cJSON_GetObjectItemCaseSensitive(credential, "claims");
        if (claimsObj != nullptr && !cJSON_IsArray(claimsObj)) {
            return std::nullopt;
        }
        cJSON* claim;
        cJSON_ArrayForEach(claim, claimsObj) {
            if (!cJSON_IsObject(claim)) {
                return std::nullopt;
            }
            std::string claimId = "";
            cJSON* claimIdObj = cJSON_GetObjectItemCaseSensitive(claim, "id");
            if (claimIdObj != nullptr) {
                const char* claimIdRaw = cJSON_IsString(claimIdObj) ? cJSON_GetStringValue(claimIdObj) : nullptr;
                if (claimIdRaw == nullptr) {
                    return std::nullopt;
                }
                claimId = std::string(claimIdRaw);
                if (!isValidDcqlId(claimId) || !seenClaimIds.insert(claimId).second) {
                    return std::nullopt;
                }
            } else {
                allClaimsHaveIds = false;
            }

            cJSON* pathArr = cJSON_GetObjectItemCaseSensitive(claim, "path");
            if (!cJSON_IsArray(pathArr)) {
                return std::nullopt;
            }
            int pathSize = cJSON_GetArraySize(pathArr);
            if (pathSize <= 0 || pathSize > kMaxPathSegments) {
                return std::nullopt;
            }
            if ((format == "mso_mdoc" || format == "mso_mdoc_zk") && pathSize != 2) {
                return std::nullopt;
            }

            std::vector<std::string> path;
            std::vector<bool> pathIsWildcard;
            int pathIdx = 0;
            cJSON* pathElem;
            cJSON_ArrayForEach(pathElem, pathArr) {
                if (format == "mso_mdoc" || format == "mso_mdoc_zk") {
                    const char* segRaw = cJSON_IsString(pathElem) ? cJSON_GetStringValue(pathElem) : nullptr;
                    if (segRaw == nullptr) {
                        return std::nullopt;
                    }
                    path.push_back(std::string(segRaw));
                    pathIsWildcard.push_back(false);
                } else if (cJSON_IsString(pathElem)) {
                    const char* segRaw = cJSON_GetStringValue(pathElem);
                    if (segRaw == nullptr) {
                        return std::nullopt;
                    }
                    path.push_back(std::string(segRaw));
                    pathIsWildcard.push_back(false);
                } else if (pathIdx > 0 && cJSON_IsNull(pathElem)) {
                    path.push_back("null");
                    pathIsWildcard.push_back(true);
                } else if (pathIdx > 0 && cJSON_IsNumber(pathElem)) {
                    double d = pathElem->valuedouble;
                    if (!std::isfinite(d) || std::floor(d) != d || d < 0.0 || d > 2147483647.0) {
                        return std::nullopt;
                    }
                    path.push_back(std::to_string(static_cast<long long>(d)));
                    pathIsWildcard.push_back(false);
                } else {
                    LOG("Error: invalid JSON type in DCQL claim path");
                    return std::nullopt;
                }
                pathIdx++;
            }

            std::vector<std::string> values;
            bool hasValuesConstraint = false;
            cJSON* valuesObj = cJSON_GetObjectItemCaseSensitive(claim, "values");
            if (valuesObj != nullptr) {
                if (!cJSON_IsArray(valuesObj) || cJSON_GetArraySize(valuesObj) == 0) {
                    return std::nullopt;
                }
                hasValuesConstraint = true;
                // For value matching, the values in the database are already strings
                // so convert primitives cleanly and reject non-primitive JSON values.
                cJSON* value;
                cJSON_ArrayForEach(value, valuesObj) {
                    if (cJSON_IsBool(value)) {
                        values.push_back(cJSON_IsTrue(value) ? "true" : "false");
                    } else if (cJSON_IsNumber(value)) {
                        double d = value->valuedouble;
                        if (!std::isfinite(d)) {
                            return std::nullopt;
                        }
                        if (std::floor(d) == d && d >= -9007199254740992.0 && d <= 9007199254740992.0) {
                            values.push_back(std::to_string(static_cast<long long>(d)));
                        } else {
                            char buf[64];
                            snprintf(buf, sizeof(buf), "%.17g", d);
                            values.push_back(std::string(buf));
                        }
                    } else if (cJSON_IsString(value)) {
                        const char* valRaw = cJSON_GetStringValue(value);
                        if (valRaw == nullptr) {
                            return std::nullopt;
                        }
                        values.push_back(std::string(valRaw));
                    } else {
                        LOG("Error: invalid JSON type in DCQL claim values");
                        return std::nullopt;
                    }
                }
            }

            cJSON* intentObj = cJSON_GetObjectItemCaseSensitive(claim, "intent_to_retain");
            if (intentObj != nullptr && !cJSON_IsBool(intentObj)) {
                return std::nullopt;
            }
            bool intentToRetain = cJSON_IsTrue(intentObj);

            auto requestedClaim = DcqlRequestedClaim(
                    claimId,
                    values,
                    path,
                    intentToRetain,
                    false,
                    hasValuesConstraint,
                    pathIsWildcard
            );
            requestedClaims.push_back(requestedClaim);
        }

        cJSON* claimSetsObj = cJSON_GetObjectItemCaseSensitive(credential, "claim_sets");
        if (claimSetsObj != nullptr) {
            if (requestedClaims.empty() || !cJSON_IsArray(claimSetsObj) ||
                cJSON_GetArraySize(claimSetsObj) == 0 || !allClaimsHaveIds) {
                return std::nullopt;
            }
            cJSON* claimSet;
            cJSON_ArrayForEach(claimSet, claimSetsObj) {
                if (!cJSON_IsArray(claimSet) || cJSON_GetArraySize(claimSet) == 0) {
                    return std::nullopt;
                }
                std::vector<std::string> claimIdentifiers;
                cJSON* claimIdentifier;
                cJSON_ArrayForEach(claimIdentifier, claimSet) {
                    const char* ciRaw = cJSON_IsString(claimIdentifier)
                        ? cJSON_GetStringValue(claimIdentifier)
                        : nullptr;
                    if (ciRaw == nullptr || ciRaw[0] == '\0') {
                        return std::nullopt;
                    }
                    std::string ci(ciRaw);
                    if (seenClaimIds.find(ci) == seenClaimIds.end()) {
                        return std::nullopt;
                    }
                    claimIdentifiers.push_back(ci);
                }
                claimSets.push_back(DcqlClaimSet(claimIdentifiers));
            }
        }

        std::vector<std::vector<uint8_t>> issuerIdentifiers;
        bool hasTrustedAuthorities = false;
        cJSON* trustedAuthorities = cJSON_GetObjectItemCaseSensitive(credential, "trusted_authorities");
        if (trustedAuthorities != nullptr) {
            if (!cJSON_IsArray(trustedAuthorities) || cJSON_GetArraySize(trustedAuthorities) == 0) {
                return std::nullopt;
            }
            hasTrustedAuthorities = true;
            cJSON* ta;
            cJSON_ArrayForEach(ta, trustedAuthorities) {
                if (!cJSON_IsObject(ta)) {
                    return std::nullopt;
                }
                cJSON* type = cJSON_GetObjectItemCaseSensitive(ta, "type");
                const char* typeRaw = cJSON_IsString(type) ? cJSON_GetStringValue(type) : nullptr;
                if (typeRaw == nullptr || typeRaw[0] == '\0') {
                    return std::nullopt;
                }
                cJSON* taValues = cJSON_GetObjectItemCaseSensitive(ta, "values");
                if (!cJSON_IsArray(taValues) || cJSON_GetArraySize(taValues) == 0) {
                    return std::nullopt;
                }
                std::string typeStr(typeRaw);
                cJSON* val;
                cJSON_ArrayForEach(val, taValues) {
                    const char* valRaw = cJSON_IsString(val) ? cJSON_GetStringValue(val) : nullptr;
                    if (valRaw == nullptr || valRaw[0] == '\0') {
                        return std::nullopt;
                    }
                    if (typeStr == "aki") {
                        std::string valStr(valRaw);
                        if (!isValidBase64UrlNoPad(valStr)) {
                            return std::nullopt;
                        }
                        std::string decoded = base64UrlDecode(valStr);
                        if (decoded.empty()) {
                            return std::nullopt;
                        }
                        issuerIdentifiers.push_back(
                                std::vector<uint8_t>(decoded.begin(), decoded.end()));
                    }
                }
            }
        }

        cJSON* multipleObj = cJSON_GetObjectItemCaseSensitive(credential, "multiple");
        if (multipleObj != nullptr && !cJSON_IsBool(multipleObj)) {
            return std::nullopt;
        }
        bool multiple = cJSON_IsTrue(multipleObj);

        bool keyBindingRequired = true;
        cJSON* rchbItem = cJSON_GetObjectItemCaseSensitive(credential, "require_cryptographic_holder_binding");
        if (rchbItem != nullptr) {
            if (!cJSON_IsBool(rchbItem)) {
                return std::nullopt;
            }
            if (cJSON_IsFalse(rchbItem)) {
                keyBindingRequired = false;
            }
        }
        if (format == "mso_mdoc_zk") {
            keyBindingRequired = true;
        }
        bool hasTransactionData = false;
        for (const auto& rc : requestedClaims) {
            if (!rc.path.empty() && rc.path[0] == "org.iso.transactiondata") {
                hasTransactionData = true;
                break;
            }
        }
        std::vector<std::vector<uint8_t>> readerAuthAkis;
        dcqlCredentialQueries.push_back(DcqlCredentialQuery(
                id,
                format,
                mdocDocType,
                vctValues,
                issuerIdentifiers,
                readerAuthAkis,
                requestedClaims,
                claimSets,
                false,
                multiple,
                keyBindingRequired,
                hasTransactionData,
                hasTrustedAuthorities
        ));
    }

    cJSON* credentialSet;
    cJSON_ArrayForEach(credentialSet, credentialSets) {
        if (!cJSON_IsObject(credentialSet)) {
            return std::nullopt;
        }
        cJSON* requiredObj = cJSON_GetObjectItemCaseSensitive(credentialSet, "required");
        if (requiredObj != nullptr && !cJSON_IsBool(requiredObj)) {
            return std::nullopt;
        }
        auto required = !cJSON_IsFalse(requiredObj);
        auto options = std::vector<DcqlCredentialSetOption>();

        cJSON* optionsArr = cJSON_GetObjectItemCaseSensitive(credentialSet, "options");
        if (!cJSON_IsArray(optionsArr) || cJSON_GetArraySize(optionsArr) == 0) {
            return std::nullopt;
        }
        cJSON* option;
        cJSON_ArrayForEach(option, optionsArr) {
            if (!cJSON_IsArray(option) || cJSON_GetArraySize(option) == 0) {
                return std::nullopt;
            }
            auto credentialIds = std::vector<std::string>();
            cJSON* credIdElem;
            cJSON_ArrayForEach(credIdElem, option) {
                const char* cidRaw = cJSON_IsString(credIdElem)
                    ? cJSON_GetStringValue(credIdElem)
                    : nullptr;
                if (cidRaw == nullptr) {
                    return std::nullopt;
                }
                std::string cidStr(cidRaw);
                if (!isValidDcqlId(cidStr) || seenCredentialIds.find(cidStr) == seenCredentialIds.end()) {
                    return std::nullopt;
                }
                credentialIds.push_back(cidStr);
            }
            options.push_back(DcqlCredentialSetOption(credentialIds));
        }

        dcqlCredentialSetQueries.push_back(DcqlCredentialSetQuery(required, options));
    }

    return DcqlQuery(
            dcqlCredentialQueries,
            dcqlCredentialSetQueries
    );
}

DcqlRequestedClaim* DcqlCredentialQuery::findRequestedClaim(const std::string& claimId) {
    for (auto& requestedClaim : requestedClaims) {
        if (requestedClaim.id == claimId) {
            return &requestedClaim;
        }
    }
    return nullptr;
}

void DcqlQuery::log() {
#ifdef MATCHER_TEST_BUILD
    LOG("credentials = [");
    for (auto& q: dcqlCredentialQueries) {
        LOG("  {");
        LOG("    id %s", q.id.c_str());
        LOG("    format %s", q.format.c_str());
        LOG("    multiple %d", q.multiple);
        LOG("    mdocDocType %s", q.mdocDocType.c_str());
        LOG("    vctValues %s", joinStrings(q.vctValues).c_str());
        LOG("    claims = [");
        for (auto &c : q.requestedClaims) {
            LOG("      {");
            LOG("        id %s", c.id.c_str());
            LOG("        values %s", joinStrings(c.values).c_str());
            LOG("        path %s", joinStrings(c.path).c_str());
            LOG("        intentToRetain %d", c.intentToRetain);
            LOG("      },");
        }
        LOG("    ],");
        LOG("    claimSets = [");
        for (auto &cs : q.claimSets) {
            LOG("      {");
            LOG("        claimIdentifiers %s", joinStrings(cs.claimIdentifiers).c_str());
            LOG("      },");
        }
        LOG("    ],");
        LOG("  },");
    }
    LOG("]");
    LOG("");
    LOG("credential_sets = [");
    for (auto& csq: dcqlCredentialSetQueries) {
        LOG("  {");
        LOG("    required %d", csq.required);
        LOG("    options = [");
        for (auto &o : csq.options) {
            LOG("      {");
            LOG("        credentialIds %s", joinStrings(o.credentialIds).c_str());
            LOG("      },");
        }
        LOG("    ],");
        LOG("  },");
    }
    LOG("]");
#endif // MATCHER_TEST_BUILD
}

struct QueryResponse {
    ~QueryResponse() {}
    DcqlCredentialQuery* query;
    std::vector<DcqlResponseCredentialSetOptionMemberMatch> matches;
};

bool CredentialSetOptionIsSatisfied(
        const DcqlCredentialSetOption& option,
        const std::map<std::string, QueryResponse>& credentialQueryIdToResponse
) {
    for (const auto& credentialId : option.credentialIds) {
        auto responseIt = credentialQueryIdToResponse.find(credentialId);
        if (responseIt == credentialQueryIdToResponse.end() || responseIt->second.matches.empty()) {
            return false;
        }
    }
    return true;
}

std::optional<DcqlResponse> DcqlQuery::execute(CredentialDatabase* credentialDatabase, const std::string& protocol) {
    std::vector<DcqlResponseCredentialSet> credentialSets;

    std::map<std::string, QueryResponse> credentialQueryIdToResponse;
    for (auto& query: dcqlCredentialQueries) {
        if (vpFormatsSupported.present) {
            bool fmtSupported = false;
            if (query.format == "mso_mdoc") {
                fmtSupported = vpFormatsSupported.msoMdoc.present;
            } else if (query.format == "mso_mdoc_zk") {
                fmtSupported = vpFormatsSupported.msoMdocZk.present;
            } else if (query.format == "dc+sd-jwt") {
                fmtSupported = vpFormatsSupported.dcSdJwt.present;
            }
            if (!fmtSupported) {
                credentialQueryIdToResponse[query.id] = QueryResponse(&query, {});
                continue;
            }
        }
        bool allowKeyless = !query.keyBindingRequired &&
            query.format != "mso_mdoc_zk" &&
            !query.hasTransactionData;
        bool isMdocFormat = query.format == "mso_mdoc" || query.format == "mso_mdoc_zk";
        bool isMdlDocType = isMdocFormat && query.mdocDocType == "org.iso.18013.5.1.mDL";
        std::vector<Credential*> credsSatifyingMeta;
        for (auto& cred: credentialDatabase->credentials) {
            if (!cred.supportsProtocol(protocol)) {
                continue;
            }
            if (isMdocFormat) {
                if (cred.mdocDocType != query.mdocDocType) {
                    continue;
                }
            } else if (query.format == "dc+sd-jwt") {
                bool matchesVct = std::find(query.vctValues.begin(), query.vctValues.end(), cred.vcVct) != query.vctValues.end();
                if (!matchesVct) {
                    for (const auto& otherVct : cred.vcOtherVcts) {
                        if (std::find(query.vctValues.begin(), query.vctValues.end(), otherVct) != query.vctValues.end()) {
                            matchesVct = true;
                            break;
                        }
                    }
                }
                if (!matchesVct) {
                    continue;
                }
            }
            if (!cred.readerIdentifiers.empty()) {
                if (query.readerAuthAkis.empty()) {
                    continue;
                }
                bool matchesReader = false;
                for (const auto& requiredAki : cred.readerIdentifiers) {
                    for (const auto& reqAki : query.readerAuthAkis) {
                        if (requiredAki == reqAki) {
                            matchesReader = true;
                            break;
                        }
                    }
                    if (matchesReader) break;
                }
                if (!matchesReader) {
                    continue;
                }
            }
            auto issuerIdsMatch = [&](const std::vector<std::vector<uint8_t>>& profileIssuerIds) -> bool {
                if (!query.hasTrustedAuthorities) {
                    return true;
                }
                if (query.issuerIdentifiers.empty()) {
                    return false;
                }
                for (const auto& requestedId : query.issuerIdentifiers) {
                    for (const auto& credId : profileIssuerIds) {
                        if (credId == requestedId) {
                            return true;
                        }
                    }
                }
                return false;
            };
            bool satisfiesProfile = false;
            if (cred.hasCredentialProfiles) {
                for (const auto& profile : cred.credentialProfiles) {
                    if (!profile.keyBound && (!allowKeyless || isMdlDocType)) {
                        continue;
                    }
                    if (!issuerIdsMatch(profile.issuerIdentifiers)) {
                        continue;
                    }
                    if (vpFormatsSupported.present) {
                        if (isMdocFormat) {
                            const MdocVpFormat& fmt = (query.format == "mso_mdoc")
                                ? vpFormatsSupported.msoMdoc
                                : vpFormatsSupported.msoMdocZk;
                            if (fmt.hasIssuerAuthAlgValues) {
                                bool algMatch = false;
                                for (int64_t a : profile.mdocIssuerAlgs) {
                                    if (std::find(fmt.issuerAuthAlgValues.begin(),
                                                  fmt.issuerAuthAlgValues.end(),
                                                  a) != fmt.issuerAuthAlgValues.end()) {
                                        algMatch = true;
                                        break;
                                    }
                                }
                                if (!algMatch) {
                                    continue;
                                }
                            }
                            if (profile.keyBound && fmt.hasDeviceAuthAlgValues) {
                                bool algMatch = false;
                                for (int64_t a : profile.mdocDeviceAlgs) {
                                    if (std::find(fmt.deviceAuthAlgValues.begin(),
                                                  fmt.deviceAuthAlgValues.end(),
                                                  a) != fmt.deviceAuthAlgValues.end()) {
                                        algMatch = true;
                                        break;
                                    }
                                }
                                if (!algMatch) {
                                    continue;
                                }
                            }
                        } else if (query.format == "dc+sd-jwt") {
                            const SdJwtVpFormat& fmt = vpFormatsSupported.dcSdJwt;
                            if (fmt.hasSdJwtAlgValues) {
                                bool algMatch = false;
                                for (const auto& a : profile.sdJwtIssuerAlgs) {
                                    if (std::find(fmt.sdJwtAlgValues.begin(),
                                                  fmt.sdJwtAlgValues.end(),
                                                  a) != fmt.sdJwtAlgValues.end()) {
                                        algMatch = true;
                                        break;
                                    }
                                }
                                if (!algMatch) {
                                    continue;
                                }
                            }
                            if (profile.keyBound && fmt.hasKbJwtAlgValues) {
                                bool algMatch = false;
                                for (const auto& a : profile.sdJwtKbAlgs) {
                                    if (std::find(fmt.kbJwtAlgValues.begin(),
                                                  fmt.kbJwtAlgValues.end(),
                                                  a) != fmt.kbJwtAlgValues.end()) {
                                        algMatch = true;
                                        break;
                                    }
                                }
                                if (!algMatch) {
                                    continue;
                                }
                            }
                        }
                    }
                    satisfiesProfile = true;
                    break;
                }
            } else {
                satisfiesProfile = true;
                if (!cred.keyBound && (!allowKeyless || isMdlDocType)) {
                    satisfiesProfile = false;
                }
                if (satisfiesProfile && !issuerIdsMatch(cred.issuerIdentifiers)) {
                    satisfiesProfile = false;
                }
                if (satisfiesProfile && vpFormatsSupported.present) {
                    if (isMdocFormat) {
                        const MdocVpFormat& fmt = (query.format == "mso_mdoc")
                            ? vpFormatsSupported.msoMdoc
                            : vpFormatsSupported.msoMdocZk;
                        if (fmt.hasIssuerAuthAlgValues || (cred.keyBound && fmt.hasDeviceAuthAlgValues)) {
                            satisfiesProfile = false;
                        }
                    } else if (query.format == "dc+sd-jwt") {
                        const SdJwtVpFormat& fmt = vpFormatsSupported.dcSdJwt;
                        if (fmt.hasSdJwtAlgValues || (cred.keyBound && fmt.hasKbJwtAlgValues)) {
                            satisfiesProfile = false;
                        }
                    }
                }
            }
            if (!satisfiesProfile) {
                continue;
            }
            credsSatifyingMeta.push_back(&cred);
        }

        std::vector<DcqlResponseCredentialSetOptionMemberMatch> matches;
        for (auto& cred : credsSatifyingMeta) {
            if (query.claimSets.size() == 0) {
                if (query.lenientClaimMatching) {
                    bool failedRequiredClaim = false;
                    auto matchingClaimValues = std::vector<Claim*>();
                    for (auto& claim : query.requestedClaims) {
                        Claim* matchingCredentialClaim = cred->findMatchingClaim(claim);
                        if (matchingCredentialClaim != nullptr) {
                            if (std::find(matchingClaimValues.begin(), matchingClaimValues.end(), matchingCredentialClaim) == matchingClaimValues.end()) {
                                matchingClaimValues.push_back(matchingCredentialClaim);
                            }
                        } else if (claim.path.size() >= 1 && claim.path[0] == "org.iso.transactiondata") {
                            // Transaction data claims cannot be omitted even under lenient matching
                            failedRequiredClaim = true;
                            break;
                        }
                    }
                    if (!failedRequiredClaim && (!matchingClaimValues.empty() || query.requestedClaims.empty())) {
                        // At least one claim matched, or no claims requested, we have a candidate
                        matches.push_back(DcqlResponseCredentialSetOptionMemberMatch(
                            cred,
                            matchingClaimValues
                        ));
                    }
                } else {
                    bool didNotMatch = false;
                    auto matchingClaimValues = std::vector<Claim*>();
                    for (auto& claim : query.requestedClaims) {
                        Claim* matchingCredentialClaim = cred->findMatchingClaim(claim);
                        if (matchingCredentialClaim != nullptr) {
                            if (std::find(matchingClaimValues.begin(), matchingClaimValues.end(), matchingCredentialClaim) == matchingClaimValues.end()) {
                                matchingClaimValues.push_back(matchingCredentialClaim);
                            }
                        } else {
                            LOG("Error resolving requested claim with path %s", claim.joinPath().c_str());
                            didNotMatch = true;
                            break;
                        }
                    }
                    if (!didNotMatch) {
                        // All claims matched, we have a candidate
                        matches.push_back(DcqlResponseCredentialSetOptionMemberMatch(
                            cred,
                            matchingClaimValues
                        ));
                    }
                }
            } else {
                // Go through all the claim sets, one at a time, pick the first to match
                for (auto& claimSet : query.claimSets) {
                    bool didNotMatch = false;
                    auto matchingClaimValues = std::vector<Claim*>();
                    int mdlAgeOverInClaimSet = 0;
                    for (auto& claimId : claimSet.claimIdentifiers) {
                        DcqlRequestedClaim* requestedClaim = query.findRequestedClaim(claimId);
                        if (requestedClaim == nullptr) {
                            didNotMatch = true;
                            break;
                        }
                        if (requestedClaim->iso18013MdlAgeOverSubstitution) {
                            if (mdlAgeOverInClaimSet >= 2) {
                                continue;
                            }
                            mdlAgeOverInClaimSet++;
                        }
                        Claim* matchingCredentialClaim = cred->findMatchingClaim(*requestedClaim);
                        if (matchingCredentialClaim != nullptr) {
                            if (std::find(matchingClaimValues.begin(), matchingClaimValues.end(), matchingCredentialClaim) == matchingClaimValues.end()) {
                                matchingClaimValues.push_back(matchingCredentialClaim);
                            }
                        } else {
                            didNotMatch = true;
                            break;
                        }
                    }
                    if (!didNotMatch) {
                        // All claims matched, we have a candidate
                        matches.push_back(DcqlResponseCredentialSetOptionMemberMatch(
                                cred,
                                matchingClaimValues
                        ));
                        break;
                    }
                }
            }
        }
        credentialQueryIdToResponse[query.id] = QueryResponse(&query, matches);
    }

    if (dcqlCredentialSetQueries.empty()) {
        // From 6.4.2. Selecting Credentials:
        //
        //   If credential_sets is not provided, the Verifier requests presentations for
        //   all Credentials in credentials to be returned.
        //
        for (const auto& pair: credentialQueryIdToResponse) {
            if (pair.second.matches.empty()) {
                LOG("No matches for credential query with id %s", pair.second.query->id.c_str());
                return std::nullopt;
            }
            std::vector<DcqlResponseCredentialSetOptionMember> members;
            if (pair.second.query->multiple) {
                for (const auto& match : pair.second.matches) {
                    members.push_back(DcqlResponseCredentialSetOptionMember({
                            DcqlResponseCredentialSetOptionMemberMatch(match.credential, match.claims)
                    }));
                }
            } else {
                std::vector<DcqlResponseCredentialSetOptionMemberMatch> matches;
                for (const auto& match : pair.second.matches) {
                    matches.push_back(DcqlResponseCredentialSetOptionMemberMatch(match.credential, match.claims));
                }
                members.push_back(DcqlResponseCredentialSetOptionMember(matches));
            }
            std::vector<DcqlResponseCredentialSetOption> options;
            options.push_back(DcqlResponseCredentialSetOption(members));
            credentialSets.push_back(DcqlResponseCredentialSet(
                    false,
                    options
            ));
        }
        return DcqlResponse(credentialSets);
    }

    // From 6.4.2. Selecting Credentials:
    //
    //   Otherwise, the Verifier requests presentations of Credentials to be returned satisfying
    //
    //     - all of the Credential Set Queries in the credential_sets array where the
    //       required attribute is true or omitted, and
    //     - optionally, any of the other Credential Set Queries.
    //
    for (auto& csq : dcqlCredentialSetQueries) {
        // In this case, simply go through all the matches produced above and pick the
        // credentials from the highest preferred option. If none of them work, bail only
        // if the credential set was required.
        //
        bool satisfiedCsq = false;
        std::vector<DcqlResponseCredentialSetOption> options;
        for (auto& option : csq.options) {
            if (CredentialSetOptionIsSatisfied(option, credentialQueryIdToResponse)) {
                std::vector<DcqlResponseCredentialSetOptionMember> members;
                for (const auto& credentialId: option.credentialIds) {
                    const auto& response = credentialQueryIdToResponse[credentialId];
                    if (response.query->multiple) {
                        for (const auto& match : response.matches) {
                            members.push_back(DcqlResponseCredentialSetOptionMember({match}));
                        }
                    } else {
                        members.push_back(DcqlResponseCredentialSetOptionMember(response.matches));
                    }
                }
                options.push_back(DcqlResponseCredentialSetOption(members));
                satisfiedCsq = true;
            }
        }
        if (!satisfiedCsq && csq.required) {
            LOG("No credentials match required credential_set query");
            return std::nullopt;
        }
        credentialSets.push_back(DcqlResponseCredentialSet(
                !csq.required,
                options
        ));
    }
    return DcqlResponse(credentialSets);
}

DcqlResponseCredentialSet DcqlResponseCredentialSet::consolidateSingleMemberOptions() const {
    std::vector<DcqlResponseCredentialSetOption> nonSingleMemberOptions;
    std::vector<DcqlResponseCredentialSetOptionMemberMatch> singleMemberMatches;
    int numSingleMemberOptions = 0;
    for (const auto& option: options) {
        if (option.members.size() == 1) {
            for (const auto &match: option.members[0].matches) {
                singleMemberMatches.push_back(match);
            }
            numSingleMemberOptions++;
        } else {
            nonSingleMemberOptions.push_back(option);
        }
    }

    if (numSingleMemberOptions <= 1) {
        return *this;
    }
    std::vector<DcqlResponseCredentialSetOption> newOptions;
    std::vector<DcqlResponseCredentialSetOptionMember> members;
    members.push_back((DcqlResponseCredentialSetOptionMember(singleMemberMatches)));
    newOptions.push_back(DcqlResponseCredentialSetOption(members));
    for (const auto& o : nonSingleMemberOptions) {
        newOptions.push_back(o);
    }
    return DcqlResponseCredentialSet(optional,newOptions);
}


std::vector<DcqlResponseCredentialSet> DcqlResponse::consolidateCredentialSets() const {
    std::vector<DcqlResponseCredentialSet> consolidatedSets;
    for (const auto& credentialSet : credentialSets) {
        consolidatedSets.push_back(credentialSet.consolidateSingleMemberOptions());
    }
    return consolidatedSets;
}

std::vector<Combination> DcqlResponse::getCredentialCombinations() {
    std::vector<Combination> combinations;

    // First consolidate all single-member options into one...
    std::vector<DcqlResponseCredentialSet> consolidatedCredentialSets = consolidateCredentialSets();

    // ...then explode all combinations
    std::vector<int> maxPaths;
    for (const auto& credentialSet : consolidatedCredentialSets) {
        // If a documentSet is optional, it's an extra combination we tag at the end
        maxPaths.push_back(credentialSet.options.size() + (credentialSet.optional ? 1 : 0));
    }
    std::vector<std::vector<int>> pathCombinations = generateAllPaths(maxPaths);

    int number = 0;
    for (const auto& pathCombination : pathCombinations) {
        std::vector<CombinationElement> elements;
        int credentialSetNum = 0;
        for (const auto& credentialSet : consolidatedCredentialSets) {
            bool omitDocumentSet = (pathCombination[credentialSetNum] == credentialSet.options.size());
            if (!omitDocumentSet) {
                const auto& option = credentialSet.options[pathCombination[credentialSetNum]];

                for (const auto& member : option.members) {
                    std::vector<CredentialPresentment> cmatches;
                    for (const auto& match : member.matches) {
                        cmatches.push_back(CredentialPresentment(match.credential, match.claims));
                    }
                    elements.push_back(CombinationElement(cmatches));
                }
            }
            credentialSetNum++;
        }
        combinations.push_back(Combination(number++, elements));
    }
    return combinations;
}
