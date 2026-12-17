package org.multipaz.rpc.server

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.device.AndroidKeystoreSecurityLevel
import org.multipaz.device.DeviceAttestation
import org.multipaz.device.DeviceAttestationException
import org.multipaz.device.DeviceAttestationValidationData
import org.multipaz.device.toCbor
import org.multipaz.rpc.annotation.RpcState
import org.multipaz.rpc.auth.ClientRegistration
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.rpc.backend.Configuration
import org.multipaz.rpc.backend.getTable
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.rpc.handler.RpcAuthError
import org.multipaz.rpc.handler.RpcAuthException
import org.multipaz.rpc.handler.RpcAuthInspectorAssertion
import org.multipaz.crypto.Crypto
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded

/**
 * Server-side [ClientRegistration] implementation that issues registration challenges, validates
 * client [DeviceAttestation]s against configured requirements, and persists registered clients.
 */
@RpcState(
    endpoint = "client_registration",
    creatable = true
)
@CborSerializable
class ClientRegistrationImpl(
    /** Pending challenge issued by [challenge] and consumed by [register], or `null` if none. */
    var registrationChallenge: ByteString? = null,
): ClientRegistration {
    override suspend fun challenge(): ByteString {
        return ByteString(Crypto.secureRandom.nextBytes(16)).also {
            registrationChallenge = it
        }
    }

    override suspend fun register(deviceAttestation: DeviceAttestation): String {
        val registrationNonce = this.registrationChallenge
            ?: throw InvalidRequestException("registrationNonce was not called")
        val validationData = getClientRequirements().withChallenge(registrationNonce)
        this.registrationChallenge = null
        val clientTable = BackendEnvironment.getTable(RpcAuthInspectorAssertion.rpcClientTableSpec)
        try {
            deviceAttestation.validate(validationData)
        } catch (err: DeviceAttestationException) {
            throw RpcAuthException("device attestation: ${err.message}", RpcAuthError.FAILED)
        }
        val clientData = deviceAttestation.toCbor()
        return clientTable.insert(key = null, data = clientData)
    }

    companion object {
        private val lock = Mutex()
        private val clientValidationData: DeviceAttestationValidationData? = null

        /**
         * Loads client [DeviceAttestationValidationData] requirements from the `"client_requirements"`
         * JSON entry in the [BackendEnvironment]'s [Configuration].
         *
         * Hardware attestation, green Verified Boot, TEE KeyMint security level, iOS release builds,
         * and `softwareAccepted = false` default securely when omitted; however, app-identity
         * allowlists (`ios.app_identifiers`, `android.app_signature_certificate_digests`, and
         * `android.app_packages`) default to empty (accepting any app on an attested device) and
         * must be configured explicitly to restrict caller apps.
         *
         * @return the [DeviceAttestationValidationData] describing accepted client attestations.
         * @throws IllegalStateException if `"client_requirements"` contains invalid field types or an
         *   unrecognized keystore security level value.
         */
        suspend fun getClientRequirements() =
            lock.withLock {
                clientValidationData ?: run {
                    val configuration = BackendEnvironment.getInterface(Configuration::class)!!
                    val clientRequirements = configuration.getValue("client_requirements")
                    val requirements = clientRequirements?.let {
                        Json.parseToJsonElementBounded(it) as JsonObject
                    }
                    val software = requirements?.get("software") as JsonObject?
                    val ios = requirements?.get("ios") as JsonObject?
                    val android = requirements?.get("android") as JsonObject?
                    DeviceAttestationValidationData(
                        attestationChallenge = ByteString(),
                        softwareAccepted = software.bool("accepted", false),
                        softwareSecrets = software.stringSet("secrets"),
                        iosReleaseBuild = ios.bool("release_build", true),
                        iosAppIdentifiers = ios.stringSet("app_identifiers"),
                        androidGmsAttestation = android.bool("gms_attestation", true),
                        androidVerifiedBootGreen = android.bool("verified_boot_green", true),
                        androidAppSignatureCertificateDigests =
                            android.byteStringSet("app_signature_certificate_digests"),
                        androidAppPackageNames = android.stringSet("app_packages"),
                        androidRequiredKeyMintSecurityLevel = when (
                            android.string("keystore_security_level", null)
                                ?: android.string("key_mint_security_level", "tee")!!
                        ) {
                            "software" -> AndroidKeystoreSecurityLevel.SOFTWARE
                            "tee" -> AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT
                            "strong_box" -> AndroidKeystoreSecurityLevel.STRONG_BOX
                            else -> throw IllegalStateException("keystore_security_level invalid")
                        },
                    )
                }
            }

        private fun JsonObject?.bool(name: String, default: Boolean = false): Boolean {
            val value = this?.get(name) ?: return default
            if (value !is JsonPrimitive || value.isString) {
                throw IllegalStateException("$name is not a boolean")
            }
            return when (value.content) {
                "true" -> true
                "false" -> false
                else -> throw IllegalStateException("$name is not a boolean")
            }
        }

        private fun JsonObject?.string(name: String, default: String? = ""): String? {
            val value = this?.get(name) ?: return default
            if (value !is JsonPrimitive || !value.isString) {
                throw IllegalStateException("$name is not a string")
            }
            return value.content
        }

        private fun JsonObject?.byteStringSet(name: String): Set<ByteString> {
            val value = this?.get(name) ?: return setOf()
            if (value !is JsonArray) {
                throw IllegalStateException("$name is not an array")
            }
            return buildSet {
                for (item in value) {
                    if (item !is JsonPrimitive || !item.isString) {
                        throw IllegalStateException("$name must contain list of strings")
                    }
                    // allow both base64url and hex encoding (common for certificate hashes)
                    val byteString = if (item.content.contains(':')) {
                        ByteString(
                            item.jsonPrimitive.content.split(':').map { byteCode ->
                                byteCode.toInt(16).toByte()
                            }.toByteArray()
                        )
                    } else {
                        item.content.fromBase64Url()
                    }
                    add(byteString)
                }
            }
        }

        private fun JsonObject?.stringSet(name: String): Set<String> {
            val value = this?.get(name) ?: return setOf()
            if (value !is JsonArray) {
                throw IllegalStateException("$name is not an array")
            }
            return buildSet {
                for (item in value) {
                    if (item !is JsonPrimitive || !item.isString) {
                        throw IllegalStateException("$name must contain list of strings")
                    }
                    add(item.content)
                }
            }
        }
    }
}