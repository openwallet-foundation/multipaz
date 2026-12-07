
extern "C" {
#include "credentialmanager.h"
#include "cJSON.h"
}

#include <set>
#include <algorithm>
#include <cstdlib>
#include <memory>

#include "CredentialDatabase.h"
#include "Request.h"
#include "logger.h"

extern "C" void matcher(void) {
    CallingAppInfo appInfo{};
    ::GetCallingAppInfo(&appInfo);

    uint32_t credsBlobSize = 0;
    ::GetCredentialsSize(&credsBlobSize);
    auto credsBlob = std::make_unique<uint8_t[]>(credsBlobSize);
    if (credsBlobSize > 0) {
        ::ReadCredentialsBuffer(credsBlob.get(), 0, credsBlobSize);
    }

    auto db = std::make_unique<CredentialDatabase>(credsBlob.get(), credsBlobSize);
    credsBlob.reset();

    uint32_t dcRequestSize = 0;
    ::GetRequestSize(&dcRequestSize);
    if (dcRequestSize == UINT32_MAX) {
        return;
    }
    char* dcRequestBlob = (char*) malloc(static_cast<size_t>(dcRequestSize) + 1);
    if (dcRequestBlob == nullptr) {
        return;
    }
    if (dcRequestSize > 0) {
        ::GetRequestBuffer(dcRequestBlob);
    }
    dcRequestBlob[dcRequestSize] = '\0';
    cJSON* dcRequestJson = cJSON_ParseWithLength(dcRequestBlob, dcRequestSize);
    free(dcRequestBlob);
    if (dcRequestJson == nullptr) {
        return;
    }

    cJSON *dcRequests = cJSON_GetObjectItemCaseSensitive(dcRequestJson, "requests");
    if (cJSON_IsArray(dcRequests)) {
        int numRequests = cJSON_GetArraySize(dcRequests);
        for (int n = 0; n < numRequests; n++) {
            cJSON *dcRequest = cJSON_GetArrayItem(dcRequests, n);
            if (!cJSON_IsObject(dcRequest)) {
                continue;
            }
            cJSON *protocol = cJSON_GetObjectItemCaseSensitive(dcRequest, "protocol");
            if (!cJSON_IsString(protocol)) {
                continue;
            }
            const char* protocolRaw = cJSON_GetStringValue(protocol);
            if (protocolRaw == nullptr) {
                continue;
            }
            std::string protocolValue(protocolRaw);
            cJSON *protocolData = cJSON_GetObjectItemCaseSensitive(dcRequest, "data");
            if (!cJSON_IsObject(protocolData)) {
                continue;
            }

            if (protocolValue == "openid4vp-v1-unsigned" ||
                    protocolValue == "openid4vp-v1-signed" ||
                    protocolValue == "openid4vp-v1-multisigned") {

                auto request = OpenID4VPRequest::parseOpenID4VP(protocolData, protocolValue, n);
                if (request == nullptr) {
                    continue;
                }
                auto dcqlResponse = request->dclqQuery.execute(db.get(), protocolValue);
                if (dcqlResponse.has_value()) {
                    auto combinations = dcqlResponse.value().getCredentialCombinations();
                    if (!combinations.empty()) {
                        for (auto const &combination: combinations) {
                            combination.addToCredmanPicker(*request);
                        }
                        break;
                    }
                }

            } else if (protocolValue == "org.iso.mdoc" || protocolValue == "org-iso-mdoc") {
                auto request = MdocRequest::parseMdocApi(protocolValue, protocolData, n);
                if (request == nullptr) {
                    continue;
                }
                auto combinations = request->getCredentialCombinations(db.get(), protocolValue);
                if (!combinations.empty()) {
                    for (auto const &combination: combinations) {
                        combination.addToCredmanPicker(*request);
                    }
                    break;
                }
            }
        }
    }
    cJSON_Delete(dcRequestJson);
}
