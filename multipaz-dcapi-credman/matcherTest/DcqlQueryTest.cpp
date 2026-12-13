
#include "jni.h"

#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <format>

#include "../src/androidMain/matcher/CredentialDatabase.h"
#include "../src/androidMain/matcher/Request.h"

extern "C"
JNIEXPORT jstring JNICALL
Java_org_multipaz_presentment_MatcherDcqlQueryExecuteTest_executeDcqlQuery(
        JNIEnv *env,
        jobject thiz,
        jbyteArray requestBytes,
        jbyteArray credentialDatabase) {
    jboolean isCopy;
    jbyte* rawRequestBuf = env->GetByteArrayElements(requestBytes, &isCopy);
    const char* requestBuf = reinterpret_cast<const char*>(rawRequestBuf);
    size_t requestSize = env->GetArrayLength(requestBytes);
    jbyte* rawDbBuf = env->GetByteArrayElements(credentialDatabase, &isCopy);
    const uint8_t* credentialDatabaseBuf = reinterpret_cast<const uint8_t*>(rawDbBuf);
    size_t credentialDatabaseSize = env->GetArrayLength(credentialDatabase);

    auto db = std::make_unique<CredentialDatabase>(credentialDatabaseBuf, credentialDatabaseSize);
    env->ReleaseByteArrayElements(credentialDatabase, rawDbBuf, JNI_ABORT);

    cJSON* requestJson = cJSON_ParseWithLength(requestBuf, requestSize);
    env->ReleaseByteArrayElements(requestBytes, rawRequestBuf, JNI_ABORT);
    if (requestJson == nullptr) {
        return env->NewStringUTF("");
    }
    cJSON *requests = cJSON_GetObjectItemCaseSensitive(requestJson, "requests");
    cJSON *request = cJSON_GetArrayItem(requests, 0);
    cJSON *protocol = cJSON_GetObjectItemCaseSensitive(request, "protocol");
    const char *protocolRaw = cJSON_IsString(protocol) ? cJSON_GetStringValue(protocol) : nullptr;
    if (protocolRaw == nullptr) {
        cJSON_Delete(requestJson);
        return env->NewStringUTF("");
    }
    std::string protocolValue(protocolRaw);
    cJSON *protocolData = cJSON_GetObjectItemCaseSensitive(request, "data");
    auto openid4vpRequest = OpenID4VPRequest::parseOpenID4VP(protocolData, protocolValue);
    std::optional<DcqlResponse> dcqlResponse = openid4vpRequest != nullptr
        ? openid4vpRequest->dclqQuery.execute(db.get(), protocolValue)
        : std::nullopt;
    cJSON_Delete(requestJson);

    std::string output;
    if (dcqlResponse.has_value()) {
        output.append("DcqlResponse\n");
        for (auto const& credentialSet : dcqlResponse->credentialSets) {
            output.append("  CredentialSet\n");
            output.append("    optional " + std::string(credentialSet.optional ? "true" : "false") + "\n");
            output.append("    options\n");
            for (auto const& option : credentialSet.options) {
                output.append("      option\n");
                output.append("        members\n");
                for (auto const& member : option.members) {
                    output.append("          member\n");
                    output.append("            matches\n");
                    for (auto const& match : member.matches) {
                        output.append("              match\n");
                        output.append("                credential " + match.credential->title + "\n");
                        output.append("                claims\n");
                        for (auto const &claim: match.claims) {
                            output.append("                  claim\n");
                            output.append("                    claimName " + claim->claimName + "\n");
                            output.append("                    displayName " + claim->displayName + "\n");
                            output.append("                    value " + claim->value + "\n");
                        }
                    }
                }
            }
        }
    }

    return env->NewStringUTF(output.c_str());
}
