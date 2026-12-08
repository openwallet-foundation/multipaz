
#include "CredentialDatabase.h"
#include "Request.h"

extern "C" {
#include "credentialmanager.h"
}

#include "cppbor.h"
#include "cppbor_parse.h"
#include "logger.h"

CredentialDatabase::CredentialDatabase(const uint8_t* encodedDatabase, size_t encodedDatabaseLength) {
    auto [item, pos, message] =
            cppbor::parse(encodedDatabase, encodedDatabaseLength);
    if (item == nullptr) {
        printf("Error parsing CBOR: %s\n", message.c_str());
        return;
    }
    auto topMap = item->asMap();
    if (topMap == nullptr) {
        return;
    }

    std::vector<std::string> topProtocols;
    const auto& protocolsPtr = topMap->get("protocols");
    auto protocolsArray = protocolsPtr != nullptr ? protocolsPtr->asArray() : nullptr;
    if (protocolsArray != nullptr) {
        for (auto p = protocolsArray->begin(); p != protocolsArray->end(); ++p) {
            if ((*p)->asTstr() != nullptr) {
                topProtocols.push_back((*p)->asTstr()->value());
            }
        }
    }

    const auto& credentialsPtr = topMap->get("credentials");
    auto credentialsArray = credentialsPtr != nullptr ? credentialsPtr->asArray() : nullptr;
    if (credentialsArray == nullptr) {
        return;
    }
    for (auto i = credentialsArray->begin(); i != credentialsArray->end(); ++i) {
        auto cred = (*i)->asMap();
        if (cred == nullptr) {
            continue;
        }
        const auto& titlePtr = cred->get("title");
        const auto& subtitlePtr = cred->get("subtitle");
        const auto& bitmapPtr = cred->get("bitmap");
        if (titlePtr == nullptr || titlePtr->asTstr() == nullptr ||
            subtitlePtr == nullptr || subtitlePtr->asTstr() == nullptr ||
            bitmapPtr == nullptr || bitmapPtr->asBstr() == nullptr) {
            continue;
        }
        auto title = titlePtr->asTstr()->value();
        auto subtitle = subtitlePtr->asTstr()->value();
        auto bitmap = bitmapPtr->asBstr()->value();
        std::string noClaimsRequestedText = "";
        auto& noClaimsRequestedTextPtr = cred->get("noClaimsRequestedText");
        if (noClaimsRequestedTextPtr != nullptr && noClaimsRequestedTextPtr->asTstr() != nullptr) {
            noClaimsRequestedText = noClaimsRequestedTextPtr->asTstr()->value();
        }

        std::string documentId = "";
        std::string mdocDoctype = "";
        std::string vcVct = "";
        std::vector<std::string> vcOtherVcts;
        std::vector<std::string> docProtocols = topProtocols;
        std::vector<std::vector<uint8_t>> issuerIdentifiers;
        std::vector<std::vector<uint8_t>> readerIdentifiers;
        std::vector<std::string> keyAuthorizedNamespaces;
        std::map<std::string, std::vector<std::string>> keyAuthorizedDataElements;
        bool supportsPortraitImageEquivalence = false;
        bool omitClaims = false;
        bool keyBound = true;
        std::map<std::string, std::string> claimDisplayNames;
        std::set<std::string> wildcardPaths;
        bool hasWildcardPathsMetadata = false;
        std::vector<CredentialProfile> credentialProfiles;
        bool hasCredentialProfiles = false;
        std::map resultingClaims = std::map<std::string, Claim>();

        auto& docProtocolsPtr = cred->get("protocols");
        if (docProtocolsPtr != nullptr) {
            auto docProtocolsArray = docProtocolsPtr->asArray();
            if (docProtocolsArray != nullptr) {
                docProtocols.clear();
                for (auto p = docProtocolsArray->begin(); p != docProtocolsArray->end(); ++p) {
                    if ((*p)->asTstr() != nullptr) {
                        docProtocols.push_back((*p)->asTstr()->value());
                    }
                }
            }
        }

        auto& mdocPtr = cred->get("mdoc");
        if (mdocPtr != nullptr && mdocPtr->asMap() != nullptr) {
            auto mdoc = mdocPtr->asMap();
            const auto& docIdPtr = mdoc->get("documentId");
            const auto& docTypePtr = mdoc->get("docType");
            if (docIdPtr == nullptr || docIdPtr->asTstr() == nullptr ||
                docTypePtr == nullptr || docTypePtr->asTstr() == nullptr) {
                continue;
            }
            documentId = docIdPtr->asTstr()->value();
            mdocDoctype = docTypePtr->asTstr()->value();

            const auto& keyBoundPtr = mdoc->get("keyBound");
            if (keyBoundPtr != nullptr && keyBoundPtr->asBool() != nullptr) {
                keyBound = keyBoundPtr->asBool()->value();
            }

            const auto& piePtr = mdoc->get("supportsPortraitImageEquivalence");
            if (piePtr != nullptr && piePtr->asBool() != nullptr) {
                supportsPortraitImageEquivalence = piePtr->asBool()->value();
            }

            const auto& omitClaimsPtr = mdoc->get("omitClaims");
            if (omitClaimsPtr != nullptr && omitClaimsPtr->asBool() != nullptr) {
                omitClaims = omitClaimsPtr->asBool()->value();
            }

            const auto& claimDisplayNamesPtr = mdoc->get("claimDisplayNames");
            if (claimDisplayNamesPtr != nullptr && claimDisplayNamesPtr->asMap() != nullptr) {
                auto cdnMap = claimDisplayNamesPtr->asMap();
                for (auto it = cdnMap->begin(); it != cdnMap->end(); ++it) {
                    if (it->first->asTstr() != nullptr && it->second->asTstr() != nullptr) {
                        claimDisplayNames[it->first->asTstr()->value()] = it->second->asTstr()->value();
                    }
                }
            }

            const auto& issuerIdentifiersPtr = mdoc->get("issuerIdentifiers");
            if (issuerIdentifiersPtr != nullptr && issuerIdentifiersPtr->asArray() != nullptr) {
                auto arr = issuerIdentifiersPtr->asArray();
                for (auto it = arr->begin(); it != arr->end(); ++it) {
                    if ((*it)->asBstr() != nullptr) {
                        issuerIdentifiers.push_back((*it)->asBstr()->value());
                    }
                }
            }

            const auto& readerIdentifiersPtr = mdoc->get("readerIdentifiers");
            if (readerIdentifiersPtr != nullptr && readerIdentifiersPtr->asArray() != nullptr) {
                auto arr = readerIdentifiersPtr->asArray();
                for (auto it = arr->begin(); it != arr->end(); ++it) {
                    if ((*it)->asBstr() != nullptr) {
                        readerIdentifiers.push_back((*it)->asBstr()->value());
                    }
                }
            }

            const auto& profilesPtr = mdoc->get("credentialProfiles");
            if (profilesPtr != nullptr && profilesPtr->asArray() != nullptr) {
                hasCredentialProfiles = true;
                auto arr = profilesPtr->asArray();
                for (auto it = arr->begin(); it != arr->end(); ++it) {
                    auto pMap = (*it)->asMap();
                    if (pMap == nullptr) {
                        continue;
                    }
                    CredentialProfile profile;
                    const auto& pKeyBound = pMap->get("keyBound");
                    if (pKeyBound != nullptr && pKeyBound->asBool() != nullptr) {
                        profile.keyBound = pKeyBound->asBool()->value();
                    }
                    const auto& pIssuerIds = pMap->get("issuerIdentifiers");
                    if (pIssuerIds != nullptr && pIssuerIds->asArray() != nullptr) {
                        auto idArr = pIssuerIds->asArray();
                        for (auto idIt = idArr->begin(); idIt != idArr->end(); ++idIt) {
                            if ((*idIt)->asBstr() != nullptr) {
                                profile.issuerIdentifiers.push_back((*idIt)->asBstr()->value());
                            }
                        }
                    }
                    const auto& pIssuerAlgs = pMap->get("issuerAlgs");
                    if (pIssuerAlgs != nullptr && pIssuerAlgs->asArray() != nullptr) {
                        auto algArr = pIssuerAlgs->asArray();
                        for (auto algIt = algArr->begin(); algIt != algArr->end(); ++algIt) {
                            if ((*algIt)->asInt() != nullptr) {
                                profile.mdocIssuerAlgs.push_back((*algIt)->asInt()->value());
                            }
                        }
                    }
                    const auto& pDeviceAlgs = pMap->get("deviceAlgs");
                    if (pDeviceAlgs != nullptr && pDeviceAlgs->asArray() != nullptr) {
                        auto algArr = pDeviceAlgs->asArray();
                        for (auto algIt = algArr->begin(); algIt != algArr->end(); ++algIt) {
                            if ((*algIt)->asInt() != nullptr) {
                                profile.mdocDeviceAlgs.push_back((*algIt)->asInt()->value());
                            }
                        }
                    }
                    credentialProfiles.push_back(std::move(profile));
                }
            }

            const auto& keyAuthPtr = mdoc->get("keyAuthorizations");
            if (keyAuthPtr != nullptr && keyAuthPtr->asMap() != nullptr) {
                auto keyAuthMap = keyAuthPtr->asMap();
                const auto& nsArrPtr = keyAuthMap->get("nameSpaces");
                if (nsArrPtr != nullptr && nsArrPtr->asArray() != nullptr) {
                    auto arr = nsArrPtr->asArray();
                    for (auto it = arr->begin(); it != arr->end(); ++it) {
                        if ((*it)->asTstr() != nullptr) {
                            keyAuthorizedNamespaces.push_back((*it)->asTstr()->value());
                        }
                    }
                }
                const auto& deMapPtr = keyAuthMap->get("dataElements");
                if (deMapPtr != nullptr && deMapPtr->asMap() != nullptr) {
                    auto deMap = deMapPtr->asMap();
                    for (auto it = deMap->begin(); it != deMap->end(); ++it) {
                        if (it->first == nullptr || it->first->asTstr() == nullptr ||
                            it->second == nullptr || it->second->asArray() == nullptr) {
                            continue;
                        }
                        std::string nsName = it->first->asTstr()->value();
                        auto deList = it->second->asArray();
                        for (auto deIt = deList->begin(); deIt != deList->end(); ++deIt) {
                            if ((*deIt) != nullptr && (*deIt)->asTstr() != nullptr) {
                                keyAuthorizedDataElements[nsName].push_back((*deIt)->asTstr()->value());
                            }
                        }
                    }
                }
            }

            const auto& namespacesPtr = mdoc->get("namespaces");
            if (namespacesPtr != nullptr && namespacesPtr->asMap() != nullptr) {
                auto namespaces = namespacesPtr->asMap();
                for (auto j = namespaces->begin(); j != namespaces->end(); ++j) {
                    if (j->first == nullptr || j->first->asTstr() == nullptr ||
                        j->second == nullptr || j->second->asMap() == nullptr) {
                        continue;
                    }
                    auto namespaceName = j->first->asTstr()->value();
                    auto dataElementsMap = j->second->asMap();

                    for (auto k = dataElementsMap->begin(); k != dataElementsMap->end(); ++k) {
                        if (k->first == nullptr || k->first->asTstr() == nullptr ||
                            k->second == nullptr || k->second->asArray() == nullptr) {
                            continue;
                        }
                        auto dataElementName = k->first->asTstr()->value();
                        auto dataElementDetailsArray = k->second->asArray();
                        if (dataElementDetailsArray->size() < 3 ||
                            dataElementDetailsArray->get(0) == nullptr ||
                            dataElementDetailsArray->get(0)->asTstr() == nullptr ||
                            dataElementDetailsArray->get(1) == nullptr ||
                            dataElementDetailsArray->get(1)->asTstr() == nullptr ||
                            dataElementDetailsArray->get(2) == nullptr ||
                            dataElementDetailsArray->get(2)->asTstr() == nullptr) {
                            continue;
                        }
                        auto displayName = dataElementDetailsArray->get(0)->asTstr()->value();
                        auto value = dataElementDetailsArray->get(1)->asTstr()->value();
                        auto matchValue = dataElementDetailsArray->get(2)->asTstr()->value();

                        auto combinedName = namespaceName + "." + dataElementName;
                        resultingClaims[combinedName] = Claim(combinedName, displayName, value, matchValue);
                    }
                }
            }
        }

        auto& sdjwtPtr = cred->get("sdjwt");
        if (sdjwtPtr != nullptr && sdjwtPtr->asMap() != nullptr) {
            auto sdjwt = sdjwtPtr->asMap();
            const auto& docIdPtr = sdjwt->get("documentId");
            const auto& vctPtr = sdjwt->get("vct");
            if (docIdPtr == nullptr || docIdPtr->asTstr() == nullptr ||
                vctPtr == nullptr || vctPtr->asTstr() == nullptr) {
                continue;
            }
            documentId = docIdPtr->asTstr()->value();
            vcVct = vctPtr->asTstr()->value();

            const auto& keyBoundPtr = sdjwt->get("keyBound");
            if (keyBoundPtr != nullptr && keyBoundPtr->asBool() != nullptr) {
                keyBound = keyBoundPtr->asBool()->value();
            }

            const auto& otherVctsPtr = sdjwt->get("otherVcts");
            if (otherVctsPtr != nullptr && otherVctsPtr->asArray() != nullptr) {
                auto arr = otherVctsPtr->asArray();
                for (auto it = arr->begin(); it != arr->end(); ++it) {
                    if ((*it)->asTstr() != nullptr) {
                        vcOtherVcts.push_back((*it)->asTstr()->value());
                    }
                }
            }

            const auto& omitClaimsPtr = sdjwt->get("omitClaims");
            if (omitClaimsPtr != nullptr && omitClaimsPtr->asBool() != nullptr) {
                omitClaims = omitClaimsPtr->asBool()->value();
            }

            const auto& claimDisplayNamesPtr = sdjwt->get("claimDisplayNames");
            if (claimDisplayNamesPtr != nullptr && claimDisplayNamesPtr->asMap() != nullptr) {
                auto cdnMap = claimDisplayNamesPtr->asMap();
                for (auto it = cdnMap->begin(); it != cdnMap->end(); ++it) {
                    if (it->first->asTstr() != nullptr && it->second->asTstr() != nullptr) {
                        claimDisplayNames[it->first->asTstr()->value()] = it->second->asTstr()->value();
                    }
                }
            }

            const auto& issuerIdentifiersPtr = sdjwt->get("issuerIdentifiers");
            if (issuerIdentifiersPtr != nullptr && issuerIdentifiersPtr->asArray() != nullptr) {
                auto arr = issuerIdentifiersPtr->asArray();
                for (auto it = arr->begin(); it != arr->end(); ++it) {
                    if ((*it)->asBstr() != nullptr) {
                        issuerIdentifiers.push_back((*it)->asBstr()->value());
                    }
                }
            }

            const auto& readerIdentifiersPtr = sdjwt->get("readerIdentifiers");
            if (readerIdentifiersPtr != nullptr && readerIdentifiersPtr->asArray() != nullptr) {
                auto arr = readerIdentifiersPtr->asArray();
                for (auto it = arr->begin(); it != arr->end(); ++it) {
                    if ((*it)->asBstr() != nullptr) {
                        readerIdentifiers.push_back((*it)->asBstr()->value());
                    }
                }
            }

            const auto& profilesPtr = sdjwt->get("credentialProfiles");
            if (profilesPtr != nullptr && profilesPtr->asArray() != nullptr) {
                hasCredentialProfiles = true;
                auto arr = profilesPtr->asArray();
                for (auto it = arr->begin(); it != arr->end(); ++it) {
                    auto pMap = (*it)->asMap();
                    if (pMap == nullptr) {
                        continue;
                    }
                    CredentialProfile profile;
                    const auto& pKeyBound = pMap->get("keyBound");
                    if (pKeyBound != nullptr && pKeyBound->asBool() != nullptr) {
                        profile.keyBound = pKeyBound->asBool()->value();
                    }
                    const auto& pIssuerIds = pMap->get("issuerIdentifiers");
                    if (pIssuerIds != nullptr && pIssuerIds->asArray() != nullptr) {
                        auto idArr = pIssuerIds->asArray();
                        for (auto idIt = idArr->begin(); idIt != idArr->end(); ++idIt) {
                            if ((*idIt)->asBstr() != nullptr) {
                                profile.issuerIdentifiers.push_back((*idIt)->asBstr()->value());
                            }
                        }
                    }
                    const auto& pIssuerAlgs = pMap->get("issuerAlgs");
                    if (pIssuerAlgs != nullptr && pIssuerAlgs->asArray() != nullptr) {
                        auto algArr = pIssuerAlgs->asArray();
                        for (auto algIt = algArr->begin(); algIt != algArr->end(); ++algIt) {
                            if ((*algIt)->asTstr() != nullptr) {
                                profile.sdJwtIssuerAlgs.push_back((*algIt)->asTstr()->value());
                            }
                        }
                    }
                    const auto& pKbAlgs = pMap->get("kbAlgs");
                    if (pKbAlgs != nullptr && pKbAlgs->asArray() != nullptr) {
                        auto algArr = pKbAlgs->asArray();
                        for (auto algIt = algArr->begin(); algIt != algArr->end(); ++algIt) {
                            if ((*algIt)->asTstr() != nullptr) {
                                profile.sdJwtKbAlgs.push_back((*algIt)->asTstr()->value());
                            }
                        }
                    }
                    credentialProfiles.push_back(std::move(profile));
                }
            }

            const auto& wildcardPathsPtr = sdjwt->get("wildcardPaths");
            if (wildcardPathsPtr != nullptr && wildcardPathsPtr->asArray() != nullptr) {
                hasWildcardPathsMetadata = true;
                auto arr = wildcardPathsPtr->asArray();
                for (auto it = arr->begin(); it != arr->end(); ++it) {
                    if ((*it)->asTstr() != nullptr) {
                        wildcardPaths.insert((*it)->asTstr()->value());
                    }
                }
            }

            const auto& claimsPtr = sdjwt->get("claims");
            if (claimsPtr != nullptr && claimsPtr->asMap() != nullptr) {
                auto claims = claimsPtr->asMap();
                for (auto j = claims->begin(); j != claims->end(); ++j) {
                    if (j->first->asTstr() == nullptr || j->second->asArray() == nullptr) {
                        continue;
                    }
                    auto claimName = j->first->asTstr()->value();
                    auto claimDetailsArray = j->second->asArray();
                    if (claimDetailsArray->size() < 3 ||
                        claimDetailsArray->get(0)->asTstr() == nullptr ||
                        claimDetailsArray->get(1)->asTstr() == nullptr ||
                        claimDetailsArray->get(2)->asTstr() == nullptr) {
                        continue;
                    }
                    auto displayName = claimDetailsArray->get(0)->asTstr()->value();
                    auto value = claimDetailsArray->get(1)->asTstr()->value();
                    auto matchValue = claimDetailsArray->get(2)->asTstr()->value();

                    resultingClaims[claimName] = Claim(claimName, displayName, value, matchValue);
                }
            }
        }

        credentials.push_back(
            Credential(
                title, subtitle, bitmap,
                documentId,
                mdocDoctype,
                vcVct,
                vcOtherVcts,
                docProtocols,
                issuerIdentifiers,
                readerIdentifiers,
                keyAuthorizedNamespaces,
                keyAuthorizedDataElements,
                resultingClaims,
                supportsPortraitImageEquivalence,
                omitClaims,
                claimDisplayNames,
                noClaimsRequestedText,
                keyBound,
                wildcardPaths,
                hasWildcardPathsMetadata,
                credentialProfiles,
                hasCredentialProfiles
            )
        );
    }
}

bool Credential::supportsProtocol(const std::string& protocol) {
    for (const auto& p: protocols) {
        if (p == protocol) {
            return true;
        }
    }
    return false;
}

static bool isNumericSegment(const std::string& seg) {
    if (seg.empty()) {
        return false;
    }
    for (char c : seg) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    return true;
}

std::string Credential::lookupClaimDisplayName(
        const std::vector<std::string>& path,
        const std::vector<bool>& pathIsWildcard
) const {
    if (path.empty()) {
        return "";
    }
    std::string joinedPath;
    for (size_t i = 0; i < path.size(); ++i) {
        if (i > 0) {
            joinedPath += ".";
        }
        joinedPath += path[i];
    }
    auto it = claimDisplayNames.find(joinedPath);
    if (it != claimDisplayNames.end()) {
        return it->second;
    }
    if (!vcVct.empty()) {
        std::string strippedPath;
        std::string lastStringSegment;
        for (size_t i = 0; i < path.size(); ++i) {
            const auto& seg = path[i];
            bool isWildcard = i < pathIsWildcard.size()
                    ? pathIsWildcard[i]
                    : (seg == "null");
            if (isWildcard || isNumericSegment(seg)) {
                continue;
            }
            if (!strippedPath.empty()) {
                strippedPath += ".";
            }
            strippedPath += seg;
            lastStringSegment = seg;
        }
        if (!strippedPath.empty()) {
            auto strippedIt = claimDisplayNames.find(strippedPath);
            if (strippedIt != claimDisplayNames.end()) {
                return strippedIt->second;
            }
        }
        if (!lastStringSegment.empty()) {
            return lastStringSegment;
        }
    }
    return path.back();
}

Claim* Credential::findMatchingClaim(const DcqlRequestedClaim& requestedClaim) {
    auto joinedPath = requestedClaim.joinPath();
    if (omitClaims) {
        bool isDeviceSigned = false;
        if (requestedClaim.path.size() == 2) {
            const std::string& ns = requestedClaim.path[0];
            const std::string& elem = requestedClaim.path[1];
            if (ns == "org.iso.transactiondata") {
                isDeviceSigned = true;
            } else if (ns == "org.iso.23220.5.1" && elem == "CHV_1") {
                isDeviceSigned = true;
            }
        }
        if (isDeviceSigned && !keyBound) {
            return nullptr;
        }
        auto dynIt = dynamicDeviceClaims.find(joinedPath);
        if (dynIt == dynamicDeviceClaims.end()) {
            std::string displayName = isDeviceSigned
                    ? ""
                    : lookupClaimDisplayName(requestedClaim.path, requestedClaim.pathIsWildcard);
            auto [newIt, _] = dynamicDeviceClaims.emplace(
                joinedPath,
                Claim(joinedPath, displayName, "", "", isDeviceSigned, /* omitValue = */ true)
            );
            return &(newIt->second);
        }
        return &(dynIt->second);
    }

    if (requestedClaim.iso18013MdlAgeOverSubstitution &&
        requestedClaim.values.empty() &&
        mdocDocType == "org.iso.18013.5.1.mDL" &&
        requestedClaim.path.size() == 2 &&
        requestedClaim.path[0] == "org.iso.18013.5.1") {
        int requestedAge = parseMdlAgeOverThreshold(requestedClaim.path[1]);
        if (requestedAge >= 0) {
            const std::string mdlPrefix = "org.iso.18013.5.1.";
            Claim* bestTrueClaim = nullptr;
            int bestTrueDiff = 1000;
            Claim* bestFalseClaim = nullptr;
            int bestFalseDiff = 1000;
            for (auto& kv : claims) {
                if (kv.second.isDeviceSigned) {
                    continue;
                }
                if (kv.first.compare(0, mdlPrefix.size(), mdlPrefix) != 0) {
                    continue;
                }
                int candidateAge = parseMdlAgeOverThreshold(kv.first.substr(mdlPrefix.size()));
                if (candidateAge < 0) {
                    continue;
                }
                if (kv.second.matchValue == "true") {
                    if (candidateAge >= requestedAge) {
                        int diff = candidateAge - requestedAge;
                        if (diff < bestTrueDiff) {
                            bestTrueDiff = diff;
                            bestTrueClaim = &(kv.second);
                        }
                    }
                } else if (kv.second.matchValue == "false") {
                    if (candidateAge <= requestedAge) {
                        int diff = requestedAge - candidateAge;
                        if (diff < bestFalseDiff) {
                            bestFalseDiff = diff;
                            bestFalseClaim = &(kv.second);
                        }
                    }
                }
            }
            return bestTrueClaim != nullptr ? bestTrueClaim : bestFalseClaim;
        }
    }

    auto ret = claims.find(joinedPath);
    if (ret != claims.end()) {
        if (hasWildcardPathsMetadata) {
            if (requestedClaim.hasAnyWildcardSegment()) {
                if (wildcardPaths.find(joinedPath) == wildcardPaths.end()) {
                    return nullptr;
                }
            } else if (requestedClaim.hasLiteralNullStringSegment()) {
                if (wildcardPaths.find(joinedPath) != wildcardPaths.end()) {
                    return nullptr;
                }
            }
        }
        // Perform value matching, if requested
        if (requestedClaim.hasValuesConstraint) {
            const std::vector<std::string>& values = requestedClaim.values;
            if (std::find(values.begin(), values.end(), ret->second.matchValue) == values.end()) {
                return nullptr;
            }
        }
        return &(ret->second);
    }

    if (requestedClaim.hasValuesConstraint) {
        return nullptr;
    }

    // Check KeyAuthorizations for device-signed data elements
    if (keyBound && requestedClaim.path.size() == 2) {
        const std::string& ns = requestedClaim.path[0];
        const std::string& elem = requestedClaim.path[1];
        bool authorized = false;
        if (!vcVct.empty() && ns == "org.iso.transactiondata") {
            authorized = true;
        } else if (ns == "org.iso.23220.5.1") {
            if (elem == "CHV_1" && supportsPortraitImageEquivalence) {
                if (std::find(keyAuthorizedNamespaces.begin(), keyAuthorizedNamespaces.end(), ns) != keyAuthorizedNamespaces.end()) {
                    authorized = true;
                } else {
                    auto it = keyAuthorizedDataElements.find(ns);
                    if (it != keyAuthorizedDataElements.end()) {
                        if (std::find(it->second.begin(), it->second.end(), elem) != it->second.end()) {
                            authorized = true;
                        }
                    }
                }
            }
        } else if (std::find(keyAuthorizedNamespaces.begin(), keyAuthorizedNamespaces.end(), ns) != keyAuthorizedNamespaces.end()) {
            authorized = true;
        } else {
            auto it = keyAuthorizedDataElements.find(ns);
            if (it != keyAuthorizedDataElements.end()) {
                if (std::find(it->second.begin(), it->second.end(), elem) != it->second.end()) {
                    authorized = true;
                }
            }
        }
        if (authorized) {
            auto dynIt = dynamicDeviceClaims.find(joinedPath);
            if (dynIt == dynamicDeviceClaims.end()) {
                auto [newIt, _] = dynamicDeviceClaims.emplace(
                    joinedPath,
                    Claim(joinedPath, "", "", "", /* isDeviceSigned = */ true)
                );
                return &(newIt->second);
            }
            return &(dynIt->second);
        }
    }

    return nullptr;
}

// The text of the field shown when a request names no claim to show, if the app set none.
static const char* DEFAULT_NO_CLAIMS_REQUESTED_TEXT = "No data requested";

void Combination::addToCredmanPicker(const Request& request) const {
    uint32_t credmanRuntimeVersion = 0;
    GetWasmVersion(&credmanRuntimeVersion);

    std::string prefix = std::to_string(combinationNumber);
    if (request.requestIndex > 0) {
        prefix += "@" + std::to_string(request.requestIndex);
    }
    std::string setIdStr = prefix + " " + request.protocol;
    char* setId = strdup(setIdStr.c_str());
    int setLength = elements.size();

    if (credmanRuntimeVersion >= 2) {
        AddEntrySet(setId, setLength);
    }

    int setIndex = 0;
    for (const auto& element : elements) {
        for (const auto& match: element.matches) {
            Credential *credential = match.credential;
            std::string entryIdStr =
                    prefix + " " + request.protocol + " " +
                    credential->documentId;
            char *entryId = (char *) strdup(entryIdStr.c_str());

            void *icon = nullptr;
            if (credential->bitmap.size() > 0) {
                icon = malloc(credential->bitmap.size());
                memcpy(icon, credential->bitmap.data(), credential->bitmap.size());
            }
            if (credmanRuntimeVersion >= 2) {
                ::AddEntryToSet(
                        entryId,
                        (char *) icon,
                        credential->bitmap.size(),
                        (char *) strdup(credential->title.c_str()),
                        (char *) strdup(credential->subtitle.c_str()),
                        nullptr,
                        nullptr,
                        nullptr,
                        setId,
                        setIndex
                );
            } else {
                ::AddStringIdEntry(
                        entryId,
                        (char *) icon,
                        credential->bitmap.size(),
                        (char *) strdup(credential->title.c_str()),
                        (char *) strdup(credential->subtitle.c_str()),
                        nullptr,
                        nullptr
                );
            }

            int fieldsAdded = 0;
            for (const auto &claim: match.claims) {
                if (claim->isDeviceSigned) {
                    continue;
                }
                fieldsAdded++;
                char *fieldValue = claim->omitValue ? nullptr : strdup(claim->value.c_str());
                if (credmanRuntimeVersion >= 2) {
                    ::AddFieldToEntrySet(entryId,
                                         strdup(claim->displayName.c_str()),
                                         fieldValue,
                                         setId,
                                         setIndex
                    );
                } else {
                    ::AddFieldForStringIdEntry(entryId,
                                               strdup(claim->displayName.c_str()),
                                               fieldValue
                    );
                }
            }

            // Credential Manager does not show an entry without a field, and then tells the user
            // their info wasn't found. That is the case for a request naming no claims at all, or
            // only device-signed ones, so the entry gets one field saying no data is requested.
            if (fieldsAdded == 0) {
                const char* text = credential->noClaimsRequestedText.empty()
                        ? DEFAULT_NO_CLAIMS_REQUESTED_TEXT
                        : credential->noClaimsRequestedText.c_str();
                if (credmanRuntimeVersion >= 2) {
                    ::AddFieldToEntrySet(entryId, strdup(text), nullptr, setId, setIndex);
                } else {
                    ::AddFieldForStringIdEntry(entryId, strdup(text), nullptr);
                }
            }

            if (credmanRuntimeVersion < 2) {
                break;
            }
        }

        setIndex++;
        if (credmanRuntimeVersion < 2) {
            break;
        }
    }
}


