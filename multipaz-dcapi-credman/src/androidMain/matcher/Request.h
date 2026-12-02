#pragma once

#include <string>
#include <vector>
#include <memory>

extern "C" {
#include "cJSON.h"
}

#include "dcql.h"

// Structs for legacy/simple request parsing if needed, 
// though MdocRequest now delegates to DcqlQuery.
struct MdocRequestDataElement {
    std::string namespaceName;
    std::string dataElementName;
    bool intentToRetain;
};

struct VcRequestedClaim {
    std::string claimName;
};

struct Request {
    std::string protocol;
    int requestIndex = 0;
    Request(std::string protocol_, int requestIndex_ = 0)
        : protocol(std::move(protocol_)), requestIndex(requestIndex_) {}
    virtual ~Request() = default;
};

struct MdocRequest : public Request {
    MdocRequest(
            std::string protocol_,
            DcqlQuery dcqlQuery_,
            int requestIndex_ = 0
    ) : Request(std::move(protocol_), requestIndex_), dcqlQuery(std::move(dcqlQuery_)) {}

    // The logic is now encapsulated in this query object
    DcqlQuery dcqlQuery;

    std::vector<Combination> getCredentialCombinations(const CredentialDatabase* db, const std::string& protocol);

    static std::unique_ptr<MdocRequest> parseMdocApi(
            const std::string& protocolName,
            cJSON *requestJson,
            int requestIndex = 0);
};

struct OpenID4VPRequest : public Request {
    OpenID4VPRequest(
            std::string protocol_,
            DcqlQuery dcqlQuery_,
            int requestIndex_ = 0
    ): Request(std::move(protocol_), requestIndex_), dclqQuery(std::move(dcqlQuery_)) {}

    DcqlQuery dclqQuery;

    static std::unique_ptr<OpenID4VPRequest> parseOpenID4VP(
            cJSON *requestJson,
            std::string protocolValue,
            int requestIndex = 0);
};