
#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <optional>

#include "CredentialDatabase.h"

extern "C" {
#include "cJSON.h"
}

inline int parseMdlAgeOverThreshold(const std::string& elem) {
    if (elem.size() != 11 || elem.compare(0, 9, "age_over_") != 0) {
        return -1;
    }
    char tens = elem[9];
    char ones = elem[10];
    if (tens < '0' || tens > '9' || ones < '0' || ones > '9') {
        return -1;
    }
    return (tens - '0') * 10 + (ones - '0');
}

inline bool isMdlAgeOverDataElement(
        const std::string& docType,
        const std::string& ns,
        const std::string& elem
) {
    return docType == "org.iso.18013.5.1.mDL" &&
           ns == "org.iso.18013.5.1" &&
           parseMdlAgeOverThreshold(elem) >= 0;
}

struct DcqlRequestedClaim {
    std::string id;
    std::vector<std::string> values;
    bool hasValuesConstraint = false;
    std::vector<std::string> path;
    std::vector<bool> pathIsWildcard;

    // Only relevant for ISO mdoc
    bool intentToRetain = false;
    bool iso18013MdlAgeOverSubstitution = false;

    DcqlRequestedClaim(
            std::string id_,
            std::vector<std::string> values_,
            std::vector<std::string> path_,
            bool intentToRetain_,
            bool iso18013MdlAgeOverSubstitution_ = false,
            bool hasValuesConstraint_ = false,
            std::vector<bool> pathIsWildcard_ = {}
    ) : id(std::move(id_)),
        values(std::move(values_)),
        hasValuesConstraint(hasValuesConstraint_ || !values.empty()),
        path(std::move(path_)),
        pathIsWildcard(pathIsWildcard_.empty()
                ? std::vector<bool>(path.size(), false)
                : std::move(pathIsWildcard_)),
        intentToRetain(intentToRetain_),
        iso18013MdlAgeOverSubstitution(iso18013MdlAgeOverSubstitution_) {}

    bool hasAnyWildcardSegment() const {
        for (bool isWildcard : pathIsWildcard) {
            if (isWildcard) {
                return true;
            }
        }
        return false;
    }

    bool hasLiteralNullStringSegment() const {
        for (size_t i = 0; i < path.size(); ++i) {
            bool isWildcard = i < pathIsWildcard.size() ? pathIsWildcard[i] : false;
            if (!isWildcard && path[i] == "null") {
                return true;
            }
        }
        return false;
    }

    std::string joinPath() const {
        std::string ret;
        for (const auto& pathElem : path) {
            if (!ret.empty()) {
                ret += "." + pathElem;
            } else {
                ret = pathElem;
            }
        }
        return ret;
    }
};

struct DcqlClaimSet {
    std::vector<std::string> claimIdentifiers;
};

struct MdocVpFormat {
    bool present = false;
    bool hasIssuerAuthAlgValues = false;
    std::vector<int64_t> issuerAuthAlgValues;
    bool hasDeviceAuthAlgValues = false;
    std::vector<int64_t> deviceAuthAlgValues;
};

struct SdJwtVpFormat {
    bool present = false;
    bool hasSdJwtAlgValues = false;
    std::vector<std::string> sdJwtAlgValues;
    bool hasKbJwtAlgValues = false;
    std::vector<std::string> kbJwtAlgValues;
};

struct VpFormatsSupported {
    bool present = false;
    MdocVpFormat msoMdoc;
    MdocVpFormat msoMdocZk;
    SdJwtVpFormat dcSdJwt;
};

struct DcqlCredentialQuery {
    std::string id;
    std::string format;

    std::string mdocDocType;
    std::vector<std::string> vctValues;

    std::vector<std::vector<uint8_t>> issuerIdentifiers;
    std::vector<std::vector<uint8_t>> readerAuthAkis;

    std::vector<DcqlRequestedClaim> requestedClaims;
    std::vector<DcqlClaimSet> claimSets;

    bool lenientClaimMatching = false;
    bool multiple = false;
    bool keyBindingRequired = true;
    bool hasTransactionData = false;
    bool hasTrustedAuthorities = false;

    DcqlCredentialQuery(
            std::string id_,
            std::string format_,
            std::string mdocDocType_,
            std::vector<std::string> vctValues_,
            std::vector<std::vector<uint8_t>> issuerIdentifiers_,
            std::vector<std::vector<uint8_t>> readerAuthAkis_,
            std::vector<DcqlRequestedClaim> requestedClaims_,
            std::vector<DcqlClaimSet> claimSets_,
            bool lenientClaimMatching_ = false,
            bool multiple_ = false,
            bool keyBindingRequired_ = true,
            bool hasTransactionData_ = false,
            bool hasTrustedAuthorities_ = false
    ) : id(id_), format(format_), mdocDocType(mdocDocType_), vctValues(vctValues_),
        issuerIdentifiers(issuerIdentifiers_), readerAuthAkis(readerAuthAkis_),
        requestedClaims(requestedClaims_), claimSets(claimSets_),
        lenientClaimMatching(lenientClaimMatching_), multiple(multiple_),
        keyBindingRequired(keyBindingRequired_),
        hasTransactionData(hasTransactionData_),
        hasTrustedAuthorities(hasTrustedAuthorities_ || !issuerIdentifiers.empty()) {}

    DcqlRequestedClaim* findRequestedClaim(const std::string& claimId);
};

struct DcqlResponse;

struct DcqlCredentialSetOption {
    std::vector<std::string> credentialIds;
};

struct DcqlCredentialSetQuery {
    bool required;
    std::vector<DcqlCredentialSetOption> options;
};

struct DcqlQuery {
    std::vector<DcqlCredentialQuery> dcqlCredentialQueries;
    std::vector<DcqlCredentialSetQuery> dcqlCredentialSetQueries;
    VpFormatsSupported vpFormatsSupported;

    DcqlQuery(
            std::vector<DcqlCredentialQuery> dcqlCredentialQueries_,
            std::vector<DcqlCredentialSetQuery> dcqlCredentialSetQueries_,
            VpFormatsSupported vpFormatsSupported_ = {}
    ) : dcqlCredentialQueries(std::move(dcqlCredentialQueries_)),
        dcqlCredentialSetQueries(std::move(dcqlCredentialSetQueries_)),
        vpFormatsSupported(std::move(vpFormatsSupported_)) {}

    void log();

    std::optional<DcqlResponse> execute(CredentialDatabase* credentialDatabase, const std::string& protocol);

    static std::optional<DcqlQuery> parse(cJSON* dcqlQuery);
};

struct DcqlResponseCredentialSetOptionMemberMatch {
    Credential* credential;
    std::vector<Claim*> claims;
};

struct DcqlResponseCredentialSetOptionMember {
    std::vector<DcqlResponseCredentialSetOptionMemberMatch> matches;
};

struct DcqlResponseCredentialSetOption {
    std::vector<DcqlResponseCredentialSetOptionMember> members;
};

struct DcqlResponseCredentialSet {
    bool optional;
    std::vector<DcqlResponseCredentialSetOption> options;

    DcqlResponseCredentialSet consolidateSingleMemberOptions() const;
};

struct DcqlResponse {
    std::vector<DcqlResponseCredentialSet> credentialSets;

    std::vector<DcqlResponseCredentialSet> consolidateCredentialSets() const;
    std::vector<Combination> getCredentialCombinations();
};
