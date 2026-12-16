package org.multipaz.testapp.ui

import kotlinx.coroutines.CancellationException
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.multipaz.compose.scrollbar.LazyColumnWithScrollbar
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.HybridSignature
import org.multipaz.crypto.MlDsaSignature
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.RsaSignature
import org.multipaz.prompt.PromptModel
import org.multipaz.securearea.KeyLockedException
import org.multipaz.securearea.PassphraseConstraints
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.util.Logger
import org.multipaz.util.toHex
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlin.time.Clock
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.secureZero
import org.multipaz.prompt.Reason

import org.multipaz.securearea.software.SoftwareUserAuthType

private val TAG = "SoftwareSecureAreaScreen"

@Composable
fun SoftwareSecureAreaScreen(
    softwareSecureArea: SoftwareSecureArea,
    promptModel: PromptModel,
    showToast: (message: String) -> Unit
) {
    val coroutineScope = rememberCoroutineScope { promptModel }

    LazyColumnWithScrollbar(
        modifier = Modifier.padding(8.dp)
    ) {
        item {
            Text(text = "Implementation: ${Crypto.provider}")
        }
        for (algorithm in softwareSecureArea.supportedAlgorithms) {
            for ((passphraseRequired, userAuthTypes, description) in arrayOf(
                Triple(false, emptySet<SoftwareUserAuthType>(), ""),
                Triple(true, emptySet<SoftwareUserAuthType>(), "- Passphrase"),
                Triple(
                    false,
                    setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC),
                    "- User Auth (Passcode or Biometric)"
                ),
                Triple(
                    false,
                    setOf(SoftwareUserAuthType.PASSCODE),
                    "- User Auth (Passcode only)"
                ),
                Triple(
                    false,
                    setOf(SoftwareUserAuthType.BIOMETRIC),
                    "- User Auth (Biometric only)"
                ),
                Triple(
                    true,
                    setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC),
                    "- Passphrase & User Auth"
                ),
            )) {
                // For brevity, only do passphrase / user auth for P-256 Signature, P-256 Key Agreement, RSA-2048, ML-DSA-44, and ML-KEM-768
                if (algorithm.curve != EcCurve.P256 &&
                    algorithm != Algorithm.RS256_2048 &&
                    algorithm != Algorithm.ML_DSA_44 &&
                    algorithm != Algorithm.ML_KEM_768
                ) {
                    if (passphraseRequired || userAuthTypes.isNotEmpty()) {
                        continue
                    }
                }

                item {
                    TextButton(onClick = {

                        coroutineScope.launch {
                            swTest(
                                softwareSecureArea = softwareSecureArea,
                                algorithm = algorithm,
                                passphrase = if (passphraseRequired) {
                                    "1111"
                                } else {
                                    null
                                },
                                passphraseConstraints = if (passphraseRequired) {
                                    PassphraseConstraints.PIN_FOUR_DIGITS
                                } else {
                                    null
                                },
                                userAuthTypes = userAuthTypes,
                                showToast = showToast
                            )
                        }
                    })
                    {
                        Text(
                            text = "$algorithm $description",
                            fontSize = 15.sp
                        )
                    }
                }
            }
        }
    }
}

private suspend fun swTest(
    softwareSecureArea: SoftwareSecureArea,
    algorithm: Algorithm,
    passphrase: String?,
    passphraseConstraints: PassphraseConstraints?,
    userAuthTypes: Set<SoftwareUserAuthType>,
    showToast: (message: String) -> Unit) {
    Logger.d(
        TAG,
        "swTest algorithm:$algorithm passphrase:$passphrase userAuthTypes:$userAuthTypes"
    )
    try {
        swTestUnguarded(softwareSecureArea, algorithm, passphrase, passphraseConstraints, userAuthTypes, showToast)
    } catch (e: Exception) {
        if (e is CancellationException) throw e
        e.printStackTrace();
        showToast("${e.message}")
    }
}

private suspend fun swTestUnguarded(
    softwareSecureArea: SoftwareSecureArea,
    algorithm: Algorithm,
    passphrase: String?,
    passphraseConstraints: PassphraseConstraints?,
    userAuthTypes: Set<SoftwareUserAuthType>,
    showToast: (message: String) -> Unit) {

    val builder = SoftwareCreateKeySettings.Builder()
        .setAlgorithm(algorithm)
    if (passphrase != null) {
        builder.setPassphraseRequired(true, passphrase, passphraseConstraints)
    }
    if (userAuthTypes.isNotEmpty()) {
        builder.setUserAuthenticationRequired(
            true,
            userAuthTypes
        )
    }

    softwareSecureArea.createKey("testKey", builder.build())

    val unlockReason = Reason.HumanReadable(
        title = "Authentication Required",
        subtitle = "Authentication is required to use this software-backed key",
        requireConfirmation = false
    )

    if (algorithm.isSigning) {
        try {
            val t0 = Clock.System.now()
            val signature = softwareSecureArea.sign(
                "testKey",
                "data".encodeToByteString(),
                unlockReason,
            )
            val t1 = Clock.System.now()
            val sigInfo = when (signature) {
                is EcSignature -> "r=${signature.r.toHex()} s=${signature.s.toHex()}"
                is RsaSignature -> "sig=${signature.signature.toHex()}"
                is MlDsaSignature -> "sig=${signature.signature.toHex()}"
                is HybridSignature -> "sig=${signature.signature.toHex()}"
            }
            Logger.d(
                TAG,
                "Made signature: $sigInfo"
            )
            showToast("Signed in (${t1 - t0})")
        } catch (e: KeyLockedException) {
            e.printStackTrace()
            showToast("${e.message}")
        }
    } else if (algorithm.isKeyEncapsulation) {
        val keyInfo = softwareSecureArea.getKeyInfo("testKey")
        val kemResult = Crypto.kemEncapsulate(keyInfo.publicKey as MlKemPublicKey)
        try {
            val t0 = Clock.System.now()
            val sharedSecret = softwareSecureArea.kemDecapsulate(
                "testKey",
                kemResult.ciphertext,
                unlockReason,
            )
            val t1 = Clock.System.now()
            sharedSecret.use {
                if (Logger.isDebugEnabled) {
                    val encoded = it.encoded
                    try {
                        Logger.dHex(
                            TAG,
                            "Decapsulated shared secret",
                            ByteString(encoded)
                        )
                    } finally {
                        encoded.secureZero()
                    }
                }
                if (kemResult.sharedSecret == it) {
                    showToast("KEM in (${t1 - t0})")
                } else {
                    showToast("KEM failed: secret mismatch")
                }
            }
        } catch (e: KeyLockedException) {
            e.printStackTrace()
            showToast("${e.message}")
        } finally {
            kemResult.close()
        }
    } else {
        Crypto.createEcPrivateKey(algorithm.curve!!).use { otherKeyPairForEcdh ->
            try {
                val t0 = Clock.System.now()
                val Zab = softwareSecureArea.keyAgreement(
                    "testKey",
                    otherKeyPairForEcdh.publicKey,
                    unlockReason,
                )
                val t1 = Clock.System.now()
                Zab.use {
                    if (Logger.isDebugEnabled) {
                        val encoded = it.encoded
                        try {
                            Logger.dHex(
                                TAG,
                                "Calculated ECDH",
                                ByteString(encoded)
                            )
                        } finally {
                            encoded.secureZero()
                        }
                    }
                }
                showToast("ECDH in (${t1 - t0})")
            } catch (e: KeyLockedException) {
                e.printStackTrace()
                showToast("${e.message}")
            }
        }
    }
}

