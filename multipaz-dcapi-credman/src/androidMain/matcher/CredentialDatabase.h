
#pragma once

#include <stdint.h>
#include <string>
#include <vector>
#include <map>
#include <set>

//#include "Request.h"
struct Request;

struct DcqlRequestedClaim;

struct Claim {
    Claim() = default;
    Claim(std::string claimName_, std::string displayName_, std::string value_, std::string matchValue_, bool isDeviceSigned_ = false, bool omitValue_ = false)
        : claimName(std::move(claimName_)),
          displayName(std::move(displayName_)),
          value(std::move(value_)),
          matchValue(std::move(matchValue_)),
          isDeviceSigned(isDeviceSigned_),
          omitValue(omitValue_) {}
    ~Claim() {}
    // For Json-based credentials the claimName is the concatenation of all paths, using "." and for
    // Mdoc-based credentials it's namespaceName.dataElementName
    std::string claimName;
    std::string displayName;
    std::string value;
    std::string matchValue;
    bool isDeviceSigned = false;
    bool omitValue = false;
};

struct CredentialProfile {
    bool keyBound = true;
    std::vector<std::vector<uint8_t>> issuerIdentifiers;
    std::vector<int64_t> mdocIssuerAlgs;
    std::vector<int64_t> mdocDeviceAlgs;
    std::vector<std::string> sdJwtIssuerAlgs;
    std::vector<std::string> sdJwtKbAlgs;
};

struct Credential {
    std::string title;
    std::string subtitle;
    std::vector<uint8_t> bitmap;

    std::string documentId;

    // This is the empty string if not available as an ISO mdoc.
    std::string mdocDocType;

    // This is the empty string if not available as a VC.
    std::string vcVct;

    // Additional VCTs that can be used for matching in addition to vcVct.
    std::vector<std::string> vcOtherVcts;

    // This is the set of protocols the credential can be exported on.
    std::vector<std::string> protocols;

    // Issuer identifiers (AuthorityKeyIdentifiers)
    std::vector<std::vector<uint8_t>> issuerIdentifiers;

    // Reader identifiers (AuthorityKeyIdentifiers)
    std::vector<std::vector<uint8_t>> readerIdentifiers;

    // Key authorizations (for mdoc device-signed data elements)
    std::vector<std::string> keyAuthorizedNamespaces;
    std::map<std::string, std::vector<std::string>> keyAuthorizedDataElements;

    bool supportsPortraitImageEquivalence = false;

    bool omitClaims = false;

    bool keyBound = true;

    // Maps from claimName to displayName when omitClaims is true.
    std::map<std::string, std::string> claimDisplayNames;

    // Array wildcard paths (e.g. "nationalities.null") exported for JSON credentials.
    std::set<std::string> wildcardPaths;
    bool hasWildcardPathsMetadata = false;

    // The text of the one field shown when a request names no claim to show, or the empty
    // string to use the default text.
    std::string noClaimsRequestedText;

    std::vector<CredentialProfile> credentialProfiles;
    bool hasCredentialProfiles = false;

    // Maps from claimName to Claim.
    std::map<std::string, Claim> claims;

    // Claims dynamically created for authorized device-signed data elements or omitted claims
    mutable std::map<std::string, Claim> dynamicDeviceClaims;

    Credential(
        std::string title_,
        std::string subtitle_,
        std::vector<uint8_t> bitmap_,
        std::string documentId_,
        std::string mdocDocType_,
        std::string vcVct_,
        std::vector<std::string> vcOtherVcts_,
        std::vector<std::string> protocols_,
        std::vector<std::vector<uint8_t>> issuerIdentifiers_,
        std::vector<std::vector<uint8_t>> readerIdentifiers_,
        std::vector<std::string> keyAuthorizedNamespaces_,
        std::map<std::string, std::vector<std::string>> keyAuthorizedDataElements_,
        std::map<std::string, Claim> claims_,
        bool supportsPortraitImageEquivalence_ = false,
        bool omitClaims_ = false,
        std::map<std::string, std::string> claimDisplayNames_ = {},
        std::string noClaimsRequestedText_ = "",
        bool keyBound_ = true,
        std::set<std::string> wildcardPaths_ = {},
        bool hasWildcardPathsMetadata_ = false,
        std::vector<CredentialProfile> credentialProfiles_ = {},
        bool hasCredentialProfiles_ = false
    ) : title(std::move(title_)),
        subtitle(std::move(subtitle_)),
        bitmap(std::move(bitmap_)),
        documentId(std::move(documentId_)),
        mdocDocType(std::move(mdocDocType_)),
        vcVct(std::move(vcVct_)),
        vcOtherVcts(std::move(vcOtherVcts_)),
        protocols(std::move(protocols_)),
        issuerIdentifiers(std::move(issuerIdentifiers_)),
        readerIdentifiers(std::move(readerIdentifiers_)),
        keyAuthorizedNamespaces(std::move(keyAuthorizedNamespaces_)),
        keyAuthorizedDataElements(std::move(keyAuthorizedDataElements_)),
        claims(std::move(claims_)),
        supportsPortraitImageEquivalence(supportsPortraitImageEquivalence_),
        omitClaims(omitClaims_),
        keyBound(keyBound_),
        claimDisplayNames(std::move(claimDisplayNames_)),
        wildcardPaths(std::move(wildcardPaths_)),
        hasWildcardPathsMetadata(hasWildcardPathsMetadata_),
        noClaimsRequestedText(std::move(noClaimsRequestedText_)),
        credentialProfiles(std::move(credentialProfiles_)),
        hasCredentialProfiles(hasCredentialProfiles_) {}

    std::string lookupClaimDisplayName(
        const std::vector<std::string>& path,
        const std::vector<bool>& pathIsWildcard = {}
    ) const;

    Claim* findMatchingClaim(const DcqlRequestedClaim& claim);

    bool supportsProtocol(const std::string& protocol);

    bool matchesRequest(const Request& request);

    void addCredentialToPicker(const Request& request);
};

struct CredentialDatabase {
    CredentialDatabase(const uint8_t* encodedDatabase, size_t encodedDatabaseLength);
    //std::vector<std::string> protocols;
    std::vector<Credential> credentials;
};

struct CredentialPresentment {
    Credential* credential;
    std::vector<Claim*> claims;
};

struct CombinationElement {
    std::vector<CredentialPresentment> matches;
};

struct Combination {
    int combinationNumber;
    std::vector<CombinationElement> elements;

    void addToCredmanPicker(const Request& request) const;
};
