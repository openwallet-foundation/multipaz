@file:Suppress("EXPECT_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")

package org.multipaz.device

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isEmpty
import kotlinx.io.bytestring.toByteString
import org.multipaz.SwiftBridge
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.securearea.SecureArea
import org.multipaz.util.Logger
import org.multipaz.util.toNSData
import org.multipaz.util.withUnsafeByteArray
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

@OptIn(ExperimentalForeignApi::class)
actual object DeviceCheck {
    private const val TAG = "DeviceCheck"

    actual suspend fun generateAttestation(
        secureArea: SecureArea,
        challenge: ByteString,
        secret: String?
    ): DeviceAttestationResult {
        if (challenge.isEmpty()) {
            Logger.w(TAG, "Generating an attestation with an empty challenge is not secure")
        }
        val nonce = Crypto.digest(Algorithm.SHA256, challenge.toByteArray())
        val attestationResult = suspendCoroutine { continuation ->
            SwiftBridge.generateDeviceAttestation(nonce.toNSData()) { keyId, blob, err ->
                if (err != null) {
                    if (err.domain == "org.multipaz" && err.code == 1L) {
                        continuation.resume(null)
                    } else {
                        continuation.resumeWithException(Exception())
                    }
                } else {
                    val resolvedKeyId = keyId
                    val resolvedBlob = blob
                    if (resolvedKeyId == null || resolvedBlob == null) {
                        continuation.resumeWithException(
                            IllegalStateException("Missing device attestation data from native bridge")
                        )
                    } else {
                        continuation.resume(
                            DeviceAttestationResult(
                                resolvedKeyId,
                                DeviceAttestationIos(
                                    blob = resolvedBlob.toByteString()
                                )
                            )
                        )
                    }
                }
            }
        }
        return attestationResult
            ?: DeviceAttestationSoftware.generateAttestation(
                secureArea = secureArea,
                challenge = challenge,
                secret = secret
            )
    }

    actual suspend fun generateAssertion(
        secureArea: SecureArea,
        deviceAttestationId: String,
        assertion: Assertion,
    ): DeviceAssertion {
        val assertionData = assertion.toCbor()
        val digest = assertionData.withUnsafeByteArray { Crypto.digest(Algorithm.SHA256, it) }
        val deviceAssertion = suspendCoroutine { continuation ->
            SwiftBridge.generateDeviceAssertion(
                deviceAttestationId,
                digest.toNSData()
            ) { blob, err ->
                if (err != null) {
                    continuation.resume(null)
                } else {
                    val resolvedBlob = blob
                    if (resolvedBlob == null) {
                        continuation.resumeWithException(
                            IllegalStateException("Missing device assertion data from native bridge")
                        )
                    } else {
                        continuation.resume(
                            DeviceAssertion(
                                assertionData = assertionData,
                                platformAssertion = resolvedBlob.toByteString()
                            )
                        )
                    }
                }
            }
        }
        return deviceAssertion
            ?:  DeviceAttestationSoftware.generateAssertion(
                secureArea = secureArea,
                deviceAttestationId = deviceAttestationId,
                assertion = assertion
            )
    }
}
