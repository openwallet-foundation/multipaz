/*
 * Copyright 2023 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.multipaz.securearea

import kotlinx.coroutines.CancellationException
import org.multipaz.util.wrapAsByteStringUnsafe
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.FeatureInfo
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import androidx.annotation.RequiresApi
import org.multipaz.context.applicationContext
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.MlDsaSignature
import org.multipaz.crypto.RsaSignature
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.SecureByteString
import org.multipaz.crypto.Signature
import org.multipaz.crypto.secureZero
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.checkSignature
import org.multipaz.crypto.javaPublicKey
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.Logger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.crypto.Crypto
import org.multipaz.device.AndroidKeystoreSecurityLevel
import org.multipaz.prompt.Reason
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.validateAndroidKeyAttestation
import org.multipaz.util.withUnsafeByteArray
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.NoSuchAlgorithmException
import java.security.NoSuchProviderException
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature as JavaSignature
import java.security.SignatureException
import java.security.UnrecoverableEntryException
import java.security.UnrecoverableKeyException
import java.security.cert.CertificateException
import java.security.spec.ECGenParameterSpec
import java.security.spec.InvalidKeySpecException
import java.sql.Date
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyAgreement
import kotlin.coroutines.coroutineContext
import kotlin.random.Random
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * An implementation of [SecureArea] using Android Keystore.
 *
 * Keys created using this implementation are hardware-backed, that is the private key
 * material is designed to never leave Secure Hardware. In this context Secure Hardware
 * can mean either the TEE (Trusted Execution Environment) or an SE (Secure Element),
 * specifically anything meeting the definition of an *Isolated Execution Environment
 * as per
 * [section 9.11 of the Android CDD](https://source.android.com/docs/compatibility/13/android-13-cdd#911_keys_and_credentials).
 *
 * Any key created will be attested to by the Secure Hardware, using
 * [Android Keystore Key Attestation](https://developer.android.com/training/articles/security-key-attestation).
 * This gives remote parties (such as real-world identity document issuers) a high level of
 * assurance that the private part of the key exists only in Secure Hardware and also gives a
 * strong signal about the general state of the device (including whether
 * [verified boot](https://source.android.com/docs/security/features/verifiedboot)
 * is enabled, latest patch level, etc.) and which particular Android application (identified by
 * [Application Id](https://developer.android.com/build/configure-app-module#set_the_application_id))
 * created the key.
 *
 * NIST curves [EcCurve.P256] ([Algorithm.ESP256]), [EcCurve.P384] ([Algorithm.ESP384]), and
 * [EcCurve.P521] ([Algorithm.ESP512]) for ECDSA signing are guaranteed to be implemented in TEE
 * Secure Hardware on Android devices shipping with Android 8.1 or later. When KeyMint 1.0+ key
 * agreement is available ([Capabilities.keyAgreementSupported]), [Algorithm.ECDH_P256],
 * [Algorithm.ECDH_P384], and [Algorithm.ECDH_P521] are also supported on TEE Secure Hardware.
 *
 * If the device has a
 * [StrongBox Android Keystore](https://source.android.com/docs/compatibility/13/android-13-cdd#9112_strongbox),
 * keys can be stored there using [AndroidKeystoreCreateKeySettings.Builder.setUseStrongBox]. Note
 * that StrongBox only mandates [EcCurve.P256] and prohibits EC keys larger than 512 bits, so
 * P-384 and P-521 keys generally require TEE (`useStrongBox = false`) and may fail if StrongBox
 * is requested.
 *
 * Other optional features may be available depending on the version of the underlying
 * software (called [Keymint](https://source.android.com/docs/security/features/keystore))
 * running in the Secure Area. The [Capabilities] helper class can be used to determine
 * what the device supports.
 *
 * This implementation works only on Android and requires API level 24 or later.
 *
 * Use [AndroidKeystoreSecureArea.create] to create an instance of this class.
 */
class AndroidKeystoreSecureArea private constructor(
    private val storageTable: StorageTable,
    private val partitionId: String
) : SecureArea {

    override val identifier: String
        get() = IDENTIFIER

    override val displayName: String
        get() = "Android Keystore Secure Area"

    private val supportedAlgorithms_: List<Algorithm> by lazy {
        val capabilities = Capabilities()
        supportedAlgorithmsForCapabilities(
            curve25519Supported = capabilities.curve25519Supported,
            keyAgreementSupported = capabilities.keyAgreementSupported,
            mlDsaSupported = capabilities.mlDsaSupported,
        )
    }

    override val supportedAlgorithms: List<Algorithm>
        get() = supportedAlgorithms_

    private val keymintTeeFeatureLevel: Int
    private val keymintSbFeatureLevel: Int

    init {
        keymintTeeFeatureLevel = getFeatureVersionKeystore(
            applicationContext, false
        )
        keymintSbFeatureLevel = getFeatureVersionKeystore(
            applicationContext, true
        )
    }

    override suspend fun createKey(
        alias: String?,
        createKeySettings: CreateKeySettings
    ): AndroidKeystoreKeyInfo {
        if (alias != null) {
            // If the key with the given alias exists, it is silently overwritten.
            keyCache.remove(alias)
            storageTable.delete(alias, partitionId)
        }

        // This will throw an exception if an already-used alias is given.
        val newKeyAlias = storageTable.insert(alias, ByteString(), partitionId)

        try {
            val aSettings = if (createKeySettings is AndroidKeystoreCreateKeySettings) {
                createKeySettings
            } else {
                // If user passed in a generic SecureArea.CreateKeySettings, honor them.
                val builder = AndroidKeystoreCreateKeySettings.Builder(createKeySettings.nonce)
                    .setAlgorithm(createKeySettings.algorithm)
                    .setUserAuthenticationRequired(
                        required = createKeySettings.userAuthenticationRequired,
                        timeout = createKeySettings.userAuthenticationTimeout,
                        userAuthenticationTypes = setOf(
                            UserAuthenticationType.LSKF,
                            UserAuthenticationType.BIOMETRIC
                        )
                    )
                if (createKeySettings.validFrom != null && createKeySettings.validUntil != null) {
                    builder.setValidityPeriod(
                        validFrom = createKeySettings.validFrom,
                        validUntil = createKeySettings.validUntil
                    )
                }
                builder.build()
            }

            try {
                val isRsa = aSettings.algorithm.keySizeBits != null
                val isMlDsa = aSettings.algorithm.isMlDsa
                val kpgAlgorithm = when {
                    isMlDsa -> when (aSettings.algorithm) {
                        Algorithm.ML_DSA_44 -> "ML-DSA-44"
                        Algorithm.ML_DSA_65 -> "ML-DSA-65"
                        Algorithm.ML_DSA_87 -> "ML-DSA-87"
                        else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm ${aSettings.algorithm}")
                    }
                    isRsa -> KeyProperties.KEY_ALGORITHM_RSA
                    else -> KeyProperties.KEY_ALGORITHM_EC
                }
                val kpg = KeyPairGenerator.getInstance(
                    kpgAlgorithm,
                    "AndroidKeyStore"
                )
                var purposes = 0
                if (aSettings.algorithm == Algorithm.ANDROID_KEYSTORE_ATTEST_KEY) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        purposes = KeyProperties.PURPOSE_ATTEST_KEY
                    } else {
                        throw IllegalArgumentException(
                            "PURPOSE_AGREE_KEY not supported on this device"
                        )
                    }
                } else {
                    if (aSettings.algorithm.isSigning) {
                        purposes = purposes or KeyProperties.PURPOSE_SIGN
                    }
                    if (aSettings.algorithm.isKeyAgreement) {
                        purposes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                            purposes or KeyProperties.PURPOSE_AGREE_KEY
                        } else {
                            throw IllegalArgumentException(
                                "PURPOSE_AGREE_KEY not supported on this device"
                            )
                        }

                        // Android KeyStore tries to be "helpful" by creating keys in Software if
                        // the Secure World (Keymint) lacks support for the requested feature, for
                        // example ECDH. This will never work (for RWI, the document issuer will
                        // detect it when examining the attestation) so just bail early if this
                        // is the case.
                        if (aSettings.useStrongBox) {
                            require(keymintSbFeatureLevel >= 100) {
                                "PURPOSE_AGREE_KEY not supported on " +
                                        "this StrongBox KeyMint version"
                            }
                        } else {
                            require(keymintTeeFeatureLevel >= 100) {
                                "PURPOSE_AGREE_KEY not supported on " +
                                        "this KeyMint version"
                            }
                        }
                    }
                    if (isMlDsa) {
                        if (aSettings.useStrongBox) {
                            require(keymintSbFeatureLevel >= 500) {
                                "ML-DSA not supported on this StrongBox KeyMint version"
                            }
                        } else {
                            require(keymintTeeFeatureLevel >= 500) {
                                "ML-DSA not supported on this KeyMint version"
                            }
                        }
                    }
                }
                val builder = KeyGenParameterSpec.Builder(newKeyAlias, purposes)
                if (aSettings.algorithm != Algorithm.ANDROID_KEYSTORE_ATTEST_KEY) {
                    if (isRsa) {
                        builder.setKeySize(aSettings.algorithm.keySizeBits!!)
                        val digest = when (aSettings.algorithm.hashAlgorithm) {
                            Algorithm.SHA256 -> KeyProperties.DIGEST_SHA256
                            Algorithm.SHA384 -> KeyProperties.DIGEST_SHA384
                            Algorithm.SHA512 -> KeyProperties.DIGEST_SHA512
                            else -> throw IllegalArgumentException("Unsupported hash algorithm ${aSettings.algorithm.hashAlgorithm}")
                        }
                        builder.setDigests(digest)
                        val padding = when (aSettings.algorithm) {
                            Algorithm.RS256_2048, Algorithm.RS256_3072, Algorithm.RS256_4096,
                            Algorithm.RS384_3072, Algorithm.RS384_4096,
                            Algorithm.RS512_4096 -> KeyProperties.SIGNATURE_PADDING_RSA_PKCS1
                            Algorithm.PS256_2048, Algorithm.PS256_3072, Algorithm.PS256_4096,
                            Algorithm.PS384_3072, Algorithm.PS384_4096,
                            Algorithm.PS512_4096 -> KeyProperties.SIGNATURE_PADDING_RSA_PSS
                            else -> throw IllegalArgumentException("Unsupported RSA algorithm ${aSettings.algorithm}")
                        }
                        builder.setSignaturePaddings(padding)
                    } else if (isMlDsa) {
                        builder.setDigests(KeyProperties.DIGEST_NONE)
                    } else {
                        val ecParams = ecKeyGenParamsFor(aSettings.algorithm)
                        if (ecParams.curveName != null) {
                            builder.setAlgorithmParameterSpec(ECGenParameterSpec(ecParams.curveName))
                        }
                        if (ecParams.digest != null) {
                            builder.setDigests(ecParams.digest)
                        }
                    }
                }
                if (aSettings.userAuthenticationRequired) {
                    val keyguardManager =
                        applicationContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
                    if (!keyguardManager.isDeviceSecure) {
                        throw ScreenLockRequiredException(
                            "Screen lock must be set up to create keys with user authentication"
                        )
                    }
                    builder.setUserAuthenticationRequired(true)
                    val timeoutMillis = aSettings.userAuthenticationTimeout.inWholeMilliseconds
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        val userAuthenticationTypes = aSettings.userAuthenticationTypes
                        var type = 0
                        if (userAuthenticationTypes.contains(UserAuthenticationType.LSKF)) {
                            type = type or KeyProperties.AUTH_DEVICE_CREDENTIAL
                        }
                        if (userAuthenticationTypes.contains(UserAuthenticationType.BIOMETRIC)) {
                            type = type or KeyProperties.AUTH_BIOMETRIC_STRONG
                        }
                        if (timeoutMillis == 0L) {
                            builder.setUserAuthenticationParameters(0, type)
                        } else {
                            val timeoutSeconds = (timeoutMillis / 1000).coerceAtLeast(1).toInt()
                            builder.setUserAuthenticationParameters(timeoutSeconds, type)
                        }
                    } else {
                        if (timeoutMillis == 0L) {
                            @Suppress("DEPRECATION")
                            builder.setUserAuthenticationValidityDurationSeconds(-1)
                        } else {
                            val timeoutSeconds = (timeoutMillis / 1000).coerceAtLeast(1).toInt()
                            @Suppress("DEPRECATION")
                            builder.setUserAuthenticationValidityDurationSeconds(timeoutSeconds)
                        }
                    }
                    builder.setInvalidatedByBiometricEnrollment(aSettings.invalidatedByBiometricEnrollment)
                }
                if (aSettings.useStrongBox) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        builder.setIsStrongBoxBacked(true)
                    }
                }
                if (aSettings.attestKeyAlias != null) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        builder.setAttestKeyAlias(aSettings.attestKeyAlias)
                    }
                }
                builder.setAttestationChallenge(aSettings.attestationChallenge.toByteArray())
                if (aSettings.validFrom != null) {
                    val notBefore = Date(aSettings.validFrom.toEpochMilliseconds())
                    val notAfter = Date(aSettings.validUntil!!.toEpochMilliseconds())
                    builder.setKeyValidityStart(notBefore)
                    builder.setCertificateNotBefore(notBefore)
                    builder.setKeyValidityEnd(notAfter)
                    builder.setCertificateNotAfter(notAfter)
                }
                kpg.initialize(builder.build())
                kpg.generateKeyPair()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException("Error creating key", e)
            }

            val attestationCerts = mutableListOf<X509Cert>()
            try {
                val ks = KeyStore.getInstance("AndroidKeyStore")
                withContext(Dispatchers.IO) {
                    ks.load(null)
                }
                ks.getCertificateChain(newKeyAlias).forEach { certificate ->
                    attestationCerts.add(X509Cert(ByteString(certificate.encoded)))
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException(e)
            }
            //Logger.d(TAG, "EC key with alias '$alias' created")
            saveKeyMetadata(newKeyAlias, aSettings, X509CertChain(attestationCerts))
            return getKeyInfo(newKeyAlias)
        } catch (t: Throwable) {
            withContext(NonCancellable) {
                try {
                    deleteKey(newKeyAlias)
                } catch (cleanupError: Throwable) {
                    t.addSuppressed(cleanupError)
                }
            }
            throw t
        }
    }

    /**
     * Creates a key for an existing Android KeyStore key.
     *
     *
     * This doesn't actually create a key but creates the out-of-band data
     * structures so an existing Android KeyStore key can be used with e.g.
     * [.getKeyInfo],
     * [.sign],
     * [.keyAgreement]
     * and other methods.
     *
     * @param existingAlias the alias of the existing key.
     */
    suspend fun createKeyForExistingAlias(existingAlias: String) {
        // If the key with the given alias exists, it is silently overwritten.
        keyCache.remove(existingAlias)
        storageTable.delete(existingAlias, partitionId)
        storageTable.insert(existingAlias, ByteString(), partitionId)

        try {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            withContext(Dispatchers.IO) {
                ks.load(null)
            }
            // getKey() rather than getEntry(): getEntry() builds a PrivateKeyEntry that rejects
            // Curve25519 keys on some devices (b/282063229); see loadKeyIgnoreKeyInvalidated.
            val privateKey = (ks.getKey(existingAlias, null) as? PrivateKey)
                ?: throw IllegalArgumentException("A key with this alias doesn't exist")

            val keyInfo = try {
                // "EdDSA" has no dedicated AndroidKeyStore factory; fall back to "EC" for Curve25519.
                val factory = try {
                    KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
                } catch (e: NoSuchAlgorithmException) {
                    KeyFactory.getInstance("EC", "AndroidKeyStore")
                }
                factory.getKeySpec(privateKey, KeyInfo::class.java)
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException("Given key is not an Android Keystore key", e)
            }

            // Need to generate the data which getKeyInfo() reads from disk.
            val settingsBuilder =
                AndroidKeystoreCreateKeySettings.Builder(buildByteString {})

            // attestation
            val attestationCerts = mutableListOf<X509Cert>()
            try {
                val keyStore = KeyStore.getInstance("AndroidKeyStore")
                withContext(Dispatchers.IO) {
                    keyStore.load(null)
                }
                keyStore.getCertificateChain(existingAlias).forEach { certificate ->
                    attestationCerts.add(X509Cert(ByteString(certificate.encoded)))
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException(e)
            }

            // algorithm
            if (privateKey.algorithm == "RSA") {
                val keySize = keyInfo.keySize
                val isPss = keyInfo.signaturePaddings.contains(KeyProperties.SIGNATURE_PADDING_RSA_PSS)
                val alg = when (keySize) {
                    3072 -> if (isPss) Algorithm.PS256_3072 else Algorithm.RS256_3072
                    4096 -> if (isPss) Algorithm.PS256_4096 else Algorithm.RS256_4096
                    else -> if (isPss) Algorithm.PS256_2048 else Algorithm.RS256_2048
                }
                settingsBuilder.setAlgorithm(alg)
            } else if (privateKey.algorithm == "ML-DSA-65") {
                settingsBuilder.setAlgorithm(Algorithm.ML_DSA_65)
            } else if (privateKey.algorithm == "ML-DSA-87") {
                settingsBuilder.setAlgorithm(Algorithm.ML_DSA_87)
            } else if (privateKey.algorithm == "ML-DSA-44") {
                settingsBuilder.setAlgorithm(Algorithm.ML_DSA_44)
            } else {
                val ksPurposes = keyInfo.purposes
                val isSign = (ksPurposes and KeyProperties.PURPOSE_SIGN) != 0
                val isAgreeKey = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                    (ksPurposes and KeyProperties.PURPOSE_AGREE_KEY) != 0
                val ecCurve = (attestationCerts.firstOrNull()?.publicKey as? EcPublicKey)?.curve
                resolveExistingEcAlgorithm(
                    curve = ecCurve,
                    keySize = keyInfo.keySize,
                    isSign = isSign,
                    isAgreeKey = isAgreeKey,
                )?.let { settingsBuilder.setAlgorithm(it) }
            }

            // useStrongBox
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                settingsBuilder.setUseStrongBox(keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX)
            }

            // attestKeyAlias - not available in KeyInfo

            // userAuthentication*
            val userAuthenticationTypes = mutableSetOf<UserAuthenticationType>()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val ksAuthType = keyInfo.userAuthenticationType
                if (ksAuthType and KeyProperties.AUTH_DEVICE_CREDENTIAL != 0) {
                    userAuthenticationTypes.add(UserAuthenticationType.LSKF)
                }
                if (ksAuthType and KeyProperties.AUTH_BIOMETRIC_STRONG != 0) {
                    userAuthenticationTypes.add(UserAuthenticationType.BIOMETRIC)
                }
            } else {
                userAuthenticationTypes.add(UserAuthenticationType.LSKF)
                userAuthenticationTypes.add(UserAuthenticationType.BIOMETRIC)
            }
            settingsBuilder.setUserAuthenticationRequired(
                keyInfo.isUserAuthenticationRequired,
                keyInfo.userAuthenticationValidityDurationSeconds.seconds,
                userAuthenticationTypes
            )
            settingsBuilder.setInvalidatedByBiometricEnrollment(
                keyInfo.isUserAuthenticationRequired && keyInfo.isInvalidatedByBiometricEnrollment
            )
            saveKeyMetadata(existingAlias, settingsBuilder.build(), X509CertChain(attestationCerts))
            Logger.d(TAG, "Existing key with alias '$existingAlias' created")
        } catch (t: Throwable) {
            withContext(NonCancellable) {
                keyCache.remove(existingAlias)
                try {
                    storageTable.delete(existingAlias, partitionId)
                } catch (cleanupError: Throwable) {
                    t.addSuppressed(cleanupError)
                }
            }
            throw t
        }
    }

    private data class CachedKeyEntry(
        val metadata: AndroidSecureAreaKeyMetadata,
        val keyInfo: AndroidKeystoreKeyInfo,
        val privateKey: PrivateKey?,
    )

    private val keyCache = ConcurrentHashMap<String, CachedKeyEntry>()

    override suspend fun deleteKey(alias: String) {
        keyCache.remove(alias)
        val ks: KeyStore
        try {
            ks = KeyStore.getInstance("AndroidKeyStore")
            withContext(Dispatchers.IO) {
                ks.load(null)
            }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            } else {
                Logger.w(TAG, "Key with alias '$alias' doesn't exist")
            }
            storageTable.delete(alias, partitionId)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw IllegalStateException(e)
        }
        Logger.d(TAG, "EC key with alias '$alias' deleted")
    }

    override suspend fun sign(
        alias: String,
        dataToSign: ByteString,
        unlockReason: Reason
    ): Signature =
        try {
            signNonInteractive(alias, dataToSign, null)
        } catch (_: KeyLockedException) {
            val unlockDataProvider = coroutineContext[KeyUnlockDataProvider.Key]
                ?: AndroidKeystoreDefaultKeyUnlockDataProvider
            val unlockData = unlockDataProvider.getKeyUnlockData(
                secureArea = this,
                alias = alias,
                algorithm = getKeyInfo(alias).algorithm,
                unlockReason = unlockReason
            )
            signNonInteractive(alias, dataToSign, unlockData)
        }

    private suspend fun signNonInteractive(
        alias: String,
        dataToSign: ByteString,
        keyUnlockData: KeyUnlockData?,
    ): Signature {
        val (privateKey, decodedData) = loadKey(alias)
        val algorithm = decodedData.algorithm
        if (keyUnlockData != null) {
            val unlockData = keyUnlockData as AndroidKeystoreKeyUnlockData
            require(unlockData.alias == alias) {
                "keyUnlockData has alias ${unlockData.alias} which differs from passed-in alias $alias"
            }
            if (unlockData.signature != null) {
                return try {
                    dataToSign.withUnsafeByteArray { unlockData.signature!!.update(it) }
                    val signatureBytes = unlockData.signature!!.sign()
                    if (algorithm.curve != null) {
                        signatureFromDer(algorithm.curve!!, signatureBytes)
                    } else if (algorithm.isMlDsa) {
                        MlDsaSignature(signatureBytes.wrapAsByteStringUnsafe())
                    } else {
                        RsaSignature(signatureBytes.wrapAsByteStringUnsafe())
                    }
                } catch (e: SignatureException) {
                    throw IllegalStateException(e.message, e)
                }
            }
        }

        return try {
            val s = JavaSignature.getInstance(getSignatureAlgorithmName(algorithm))
            s.initSign(privateKey)
            dataToSign.withUnsafeByteArray { s.update(it) }
            val signatureBytes = s.sign()
            if (algorithm.curve != null) {
                signatureFromDer(algorithm.curve!!, signatureBytes)
            } else if (algorithm.isMlDsa) {
                MlDsaSignature(signatureBytes.wrapAsByteStringUnsafe())
            } else {
                RsaSignature(signatureBytes.wrapAsByteStringUnsafe())
            }
        } catch (e: UserNotAuthenticatedException) {
            throw KeyLockedException("User not authenticated", e)
        } catch (e: KeyPermanentlyInvalidatedException) {
            keyCache.remove(alias)
            throw KeyInvalidatedException("This key is no longer available", e)
        } catch (e: InvalidKeyException) {
            keyCache.remove(alias)
            if (getKeyInvalidated(alias)) {
                throw KeyInvalidatedException("This key is no longer available", e)
            }
            throw IllegalArgumentException(e)
        } catch (e: SignatureException) {
            // This is a work-around for Android Keystore throwing a SignatureException
            // when it should be throwing UserNotAuthenticatedException instead. b/282174161
            //
            if (e.message!!.startsWith("android.security.KeyStoreException: Key user not authenticated")
            ) {
                throw KeyLockedException("User not authenticated", e)
            }
            throw IllegalStateException(e.message, e)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw IllegalArgumentException(e)
        }
    }

    override suspend fun keyAgreement(
        alias: String,
        otherKey: EcPublicKey,
        unlockReason: Reason
    ): SecureByteString {
        do {
            try {
                return keyAgreementNonInteractive(alias, otherKey)
            } catch (_: KeyLockedException) {
                val unlockDataProvider = coroutineContext[KeyUnlockDataProvider.Key]
                    ?: AndroidKeystoreDefaultKeyUnlockDataProvider
                unlockDataProvider.getKeyUnlockData(
                    secureArea = this,
                    alias = alias,
                    algorithm = getKeyInfo(alias).algorithm,
                    unlockReason = unlockReason)
            }
        } while (true)
    }

    private suspend fun keyAgreementNonInteractive(
        alias: String,
        otherKey: EcPublicKey,
    ): SecureByteString {
        val (privateKey, _) = loadKey(alias)
        return try {
            val ka = KeyAgreement.getInstance("ECDH", "AndroidKeyStore")
            ka.init(privateKey)
            ka.doPhase(otherKey.javaPublicKey, true)
            val rawSecret = ka.generateSecret()
            try {
                SecureByteString(rawSecret)
            } finally {
                rawSecret.secureZero()
            }
        } catch (e: UserNotAuthenticatedException) {
            throw KeyLockedException("User not authenticated", e)
        } catch (e: KeyPermanentlyInvalidatedException) {
            keyCache.remove(alias)
            throw KeyInvalidatedException("This key is no longer available", e)
        } catch (e: InvalidKeyException) {
            keyCache.remove(alias)
            if (getKeyInvalidated(alias)) {
                throw KeyInvalidatedException("This key is no longer available", e)
            }
            throw IllegalArgumentException(e)
        } catch (e: ProviderException) {
            // This is a work-around for Android Keystore throwing a ProviderException
            // when it should be throwing UserNotAuthenticatedException instead. b/282174161
            //
            if (e.cause != null
                && e.cause!!.message!!.startsWith("Key user not authenticated")
            ) {
                throw KeyLockedException("User not authenticated", e)
            }
            throw IllegalArgumentException(e)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw IllegalArgumentException(e)
        }
    }

    // @throws IllegalArgumentException if the key doesn't exist.
    // @throws KeyInvalidatedException if LSKF was removed and the key is no longer available.
    private suspend fun loadKey(alias: String): Pair<PrivateKey, AndroidSecureAreaKeyMetadata> {
        val entry = getOrLoadKeyEntry(alias)
        return Pair(
            entry.privateKey ?: throw KeyInvalidatedException("This key is no longer available"),
            entry.metadata
        )
    }

    // @throws IllegalArgumentException if the key doesn't exist.
    private suspend fun loadKeyIgnoreKeyInvalidated(alias: String): Pair<PrivateKey?, ByteString> {
        val data = storageTable.get(alias, partitionId)
            ?: throw IllegalArgumentException("No key with given alias")

        val ks = KeyStore.getInstance("AndroidKeyStore")
        withContext(Dispatchers.IO) {
            ks.load(null)
        }
        // Use getKey() rather than getEntry(): getEntry() builds a KeyStore.PrivateKeyEntry
        // whose constructor rejects Curve25519 keys on some devices because the private key's
        // algorithm name ("EdDSA") disagrees with the self-signed certificate's public-key
        // algorithm (b/282063229). getKey() returns the PrivateKey directly and sidesteps that
        // check. If the LSKF is removed, all auth-bound keys are removed and getKey() returns
        // null (or throws UnrecoverableKeyException) — both mean the key is no longer available.
        val privateKey = try {
            ks.getKey(alias, null) as? PrivateKey
        } catch (_: UnrecoverableKeyException) {
            null
        }
        return Pair(privateKey, data)
    }

    override suspend fun getKeyInvalidated(alias: String): Boolean {
        val entry = getOrLoadKeyEntry(alias)
        if (entry.privateKey == null) {
            return true
        }
        val ks = KeyStore.getInstance("AndroidKeyStore")
        withContext(Dispatchers.IO) {
            ks.load(null)
        }
        val livePrivateKey = try {
            ks.getKey(alias, null) as? PrivateKey
        } catch (_: UnrecoverableKeyException) {
            null
        }
        if (livePrivateKey == null) {
            keyCache.computeIfPresent(alias) { _, existing -> existing.copy(privateKey = null) }
            return true
        }
        if (entry.metadata.userAuthenticationRequired && entry.metadata.invalidatedByBiometricEnrollment) {
            try {
                if (entry.metadata.algorithm.isSigning) {
                    val s = JavaSignature.getInstance(getSignatureAlgorithmName(entry.metadata.algorithm))
                    s.initSign(livePrivateKey)
                } else if (entry.metadata.algorithm.isKeyAgreement) {
                    val ka = KeyAgreement.getInstance("ECDH", "AndroidKeyStore")
                    ka.init(livePrivateKey)
                }
            } catch (_: KeyPermanentlyInvalidatedException) {
                keyCache.computeIfPresent(alias) { _, existing -> existing.copy(privateKey = null) }
                return true
            } catch (_: UserNotAuthenticatedException) {
                return false
            } catch (e: InvalidKeyException) {
                if (e.cause is KeyPermanentlyInvalidatedException) {
                    keyCache.computeIfPresent(alias) { _, existing -> existing.copy(privateKey = null) }
                    return true
                }
                return false
            }
        }
        return false
    }

    override suspend fun unlockKey(
        alias: String,
        unlockReason: Reason
    ): List<KeyUnlockData> {
        val keyInfo = getKeyInfo(alias)
        if (keyInfo.userAuthenticationTypes.isEmpty()) {
            return emptyList()
        }
        val unlockDataProvider = coroutineContext[KeyUnlockDataProvider.Key]
            ?: AndroidKeystoreDefaultKeyUnlockDataProvider
        val unlockData = unlockDataProvider.getKeyUnlockData(
            secureArea = this,
            alias = alias,
            algorithm = keyInfo.algorithm,
            unlockReason = unlockReason
        )
        return listOf(unlockData)
    }

    override suspend fun getKeyInfo(alias: String): AndroidKeystoreKeyInfo {
        return getOrLoadKeyEntry(alias).keyInfo
    }

    private suspend fun getOrLoadKeyEntry(alias: String): CachedKeyEntry {
        keyCache[alias]?.let { return it }
        val (privateKey, data) = loadKeyIgnoreKeyInvalidated(alias)
        return try {
            val keyInfo = if (privateKey != null) {
                // AndroidKeyStore exposes its KeyInfo transform under the "EC" factory for both
                // EC and Curve25519 keys; a Curve25519 private key reports algorithm "EdDSA",
                // which has no dedicated AndroidKeyStore factory, so fall back to "EC".
                val factory = try {
                    KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
                } catch (_: NoSuchAlgorithmException) {
                    KeyFactory.getInstance("EC", "AndroidKeyStore")
                }
                factory.getKeySpec(privateKey, KeyInfo::class.java)
            } else {
                null
            }
            val keyMetadata = AndroidSecureAreaKeyMetadata.fromCbor(data)
            var validFrom: Instant? = null
            var validUntil: Instant? = null
            if (keyInfo?.keyValidityStart != null) {
                validFrom = Instant.fromEpochMilliseconds(
                    keyInfo.keyValidityStart!!.time
                )
            }
            if (keyInfo?.keyValidityForOriginationEnd != null) {
                validUntil = Instant.fromEpochMilliseconds(
                    keyInfo.keyValidityForOriginationEnd!!.time
                )
            }
            val attestationCertChain = if (keyMetadata.attestKeyAlias != null) {
                X509CertChain(
                    certificates = keyMetadata.attestation.certificates +
                            getKeyInfo(keyMetadata.attestKeyAlias).attestation.certChain!!.certificates
                )
            } else {
                keyMetadata.attestation
            }
            val publicKey = attestationCertChain.certificates.first().publicKey

            val userAuthenticationTypes = mutableSetOf<UserAuthenticationType>()
            if (keyInfo != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val type = keyInfo.userAuthenticationType
                if (type and KeyProperties.AUTH_DEVICE_CREDENTIAL != 0) {
                    userAuthenticationTypes.add(UserAuthenticationType.LSKF)
                }
                if (type and KeyProperties.AUTH_BIOMETRIC_STRONG != 0) {
                    userAuthenticationTypes.add(UserAuthenticationType.BIOMETRIC)
                }
            } else {
                userAuthenticationTypes.add(UserAuthenticationType.LSKF)
                userAuthenticationTypes.add(UserAuthenticationType.BIOMETRIC)
            }
            val resolvedKeyInfo = AndroidKeystoreKeyInfo(
                alias,
                keyMetadata.algorithm,
                publicKey,
                KeyAttestation(publicKey, attestationCertChain),
                keyMetadata.attestKeyAlias,
                keyMetadata.userAuthenticationRequired,
                keyMetadata.userAuthenticationTimeoutMillis.milliseconds,
                userAuthenticationTypes,
                keyMetadata.useStrongBox,
                keyMetadata.invalidatedByBiometricEnrollment,
                validFrom,
                validUntil
            )
            val entry = CachedKeyEntry(
                metadata = keyMetadata,
                keyInfo = resolvedKeyInfo,
                privateKey = privateKey,
            )
            keyCache[alias] = entry
            entry
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw IllegalStateException(e)
        }
    }

    private suspend fun saveKeyMetadata(
        alias: String,
        settings: AndroidKeystoreCreateKeySettings,
        attestation: X509CertChain
    ) {
        keyCache.remove(alias)
        val keyMetadata = AndroidSecureAreaKeyMetadata(
            algorithm = settings.algorithm,
            attestKeyAlias = settings.attestKeyAlias,
            userAuthenticationRequired = settings.userAuthenticationRequired,
            userAuthenticationTimeoutMillis = settings.userAuthenticationTimeout.inWholeMilliseconds,
            useStrongBox = settings.useStrongBox,
            attestation = attestation,
            invalidatedByBiometricEnrollment = settings.invalidatedByBiometricEnrollment,
        )
        storageTable.update(alias, keyMetadata.toCbor(), partitionId)
    }

    /**
     * Helper class to determine capabilities of the device.
     *
     * This class can be used by applications to determine the extent of
     * Android Keystore support on the device the application is running on.
     *
     * Once constructed, the application may query this object to determine
     * which Android Keystore features are available.
     *
     * In general this is implemented by examining
     * [FEATURE_HARDWARE_KEYSTORE](https://developer.android.com/reference/android/content/pm/PackageManager#FEATURE_HARDWARE_KEYSTORE) and
     * [FEATURE_STRONGBOX_KEYSTORE](https://developer.android.com/reference/android/content/pm/PackageManager#FEATURE_STRONGBOX_KEYSTORE) to determine the KeyMint version for both
     * the normal hardware-backed keystore and - if available - the StrongBox-backed keystore.
     */
    class Capabilities {
        private val keyguardManager = applicationContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        private val apiLevel = Build.VERSION.SDK_INT
        private val teeFeatureLevel = getFeatureVersionKeystore(applicationContext, false)
        private val sbFeatureLevel = getFeatureVersionKeystore(applicationContext, true)

        /**
         * Whether a Secure Lock Screen has been set up.
         *
         * This checks whether the device currently has a secure lock
         * screen (either PIN, pattern, or password).
         */
        val secureLockScreenSetup: Boolean
            get() = keyguardManager.isDeviceSecure

        /**
         * Whether it's possible to specify multiple authentication types.
         *
         * On Android versions before API 30 (Android 11), it's not possible to specify whether
         * LSKF or Biometric or both can be used to unlock a key (both are always possible).
         * Starting with Android 11, it's possible to specify all three combinations (LSKF only,
         * Biometric only, or both).
         */
        val multipleAuthenticationTypesSupported: Boolean
            get() = apiLevel >= Build.VERSION_CODES.R

        /**
         * Whether Attest Keys are supported.
         *
         * This is only supported in KeyMint 1.0 (version 100) and higher.
         */
        val attestKeySupported: Boolean
            get() = teeFeatureLevel >= 100

        /**
         * Whether Key Agreement is supported.
         *
         * This is only supported in KeyMint 1.0 (version 100) and higher.
         */
        val keyAgreementSupported: Boolean
            get() = teeFeatureLevel >= 100

        /**
         * Whether Curve25519 is supported.
         *
         * This is only supported in KeyMint 2.0 (version 200) and higher.
         */
        val curve25519Supported: Boolean
            get() = teeFeatureLevel >= 200

        /**
         * Whether StrongBox is supported.
         *
         * StrongBox requires dedicated hardware and is not available on all devices.
         */
        val strongBoxSupported: Boolean
            get() = sbFeatureLevel > 0

        /**
         * Whether StrongBox Attest Keys are supported.
         *
         * This is only supported in StrongBox KeyMint 1.0 (version 100) and higher.
         */
        val strongBoxAttestKeySupported: Boolean
            get() = sbFeatureLevel >= 100

        /**
         * Whether StrongBox Key Agreement is supported.
         *
         * This is only supported in StrongBox KeyMint 1.0 (version 100) and higher.
         */
        val strongBoxKeyAgreementSupported: Boolean
            get() = sbFeatureLevel >= 100

        /**
         * Whether StrongBox Curve25519 is supported.
         *
         * This is only supported in StrongBox KeyMint 2.0 (version 200) and higher.
         */
        val strongBoxCurve25519Supported: Boolean
            get() = sbFeatureLevel >= 200

        /**
         * Whether ML-DSA is supported.
         *
         * This is only supported in KeyMint 5.0 (version 500) and higher.
         */
        val mlDsaSupported: Boolean
            get() = teeFeatureLevel >= 500

        /**
         * Whether StrongBox ML-DSA is supported.
         *
         * This is only supported in StrongBox KeyMint 5.0 (version 500) and higher.
         */
        val strongBoxMlDsaSupported: Boolean
            get() = sbFeatureLevel >= 500

        /**
         * Tests if the implementation properly supports key attestations and ECDSA signatures with Curve P-256.
         *
         * Key attestations and ECDSA signatures with Curve P-256 are used for ISO mdoc credentials
         * and this function will check if this is implemented correctly on the device.
         *
         * Tests include check that
         * - key attestations are correct and chains up to the well-known Google root.
         * - the attestation is for the correct app.
         * - the attestation says the device is in the Verified Boot GREEN state.
         * - keys created can can properly sign messages by verifying the signature. Messages of
         *   varying sizes from 16 bytes to 128 KiB and with random content are tested.
         *
         * If the checks pass no exception is thrown. If one of the checks fail [IllegalStateException] is
         * thrown and the `message` and `cause` fields contains more details.
         *
         * This can be slow, observed times on 2025-era hardware is ~200 milliseconds for TEE and
         * ~2000 milliseconds for StrongBox.
         *
         * @param useStrongBox `false` to test normal TEE implementation, `true` to test StrongBox.
         * @throws IllegalArgumentException if [useStrongBox] is `true` but [strongBoxSupported] is `false`.
         * @throws IllegalStateException if one of the checks fail.
         */
        @RequiresApi(Build.VERSION_CODES.P)
        suspend fun testKeyAttestationsAndEcdsaSigning(
            useStrongBox: Boolean
        ) {
            if (useStrongBox) {
                require(strongBoxSupported) { "testStrongBox is true but device does not support StrongBox" }
            }
            val storage = EphemeralStorage()
            val secureArea = create(storage = storage)
            var keyAliasToCleanUp: String? = null
            try {
                val attestationChallenge = "Challenge".encodeToByteString()
                val keyInfo = try {
                    secureArea.createKey(
                        alias = null,
                        createKeySettings = buildAndroidKeystoreCreateKeySettings(attestationChallenge) {
                            setAlgorithm(Algorithm.ESP256)
                            setUseStrongBox(useStrongBox)
                        }
                    )
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Error creating key: ${e.message}", e)
                }
                keyAliasToCleanUp = keyInfo.alias

                val signatureCertificateDigests = mutableSetOf<ByteString>()
                val pkg = applicationContext.packageManager
                    .getPackageInfo(applicationContext.packageName, PackageManager.GET_SIGNING_CERTIFICATES)

                val si = pkg.signingInfo!!
                val signersToUse = if (si.hasMultipleSigners()) {
                    si.apkContentsSigners.toList()
                } else {
                    si.signingCertificateHistory.toList()
                }
                signersToUse.forEach { signatureInfo ->
                    signatureCertificateDigests.add(
                        Crypto.digest(Algorithm.SHA256, signatureInfo.toByteArray().wrapAsByteStringUnsafe())
                    )
                }

                try {
                    validateAndroidKeyAttestation(
                        chain = keyInfo.attestation.certChain!!,
                        challenge = attestationChallenge,
                        requireGmsAttestation = true,
                        requireVerifiedBootGreen = true,
                        requireKeyMintSecurityLevel = if (useStrongBox) {
                            AndroidKeystoreSecurityLevel.STRONG_BOX
                        } else {
                            AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT
                        },
                        requireAppSignatureCertificateDigests = signatureCertificateDigests,
                        requireAppPackages = setOf(pkg.packageName)
                    )
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Error validating attestation: ${e.message}", e)
                }

                for (messageLen in listOf(16, 64, 256, 1024, 4*1024, 64*1024, 128*1024)) {
                    val message = Random.Default.nextBytes(messageLen).wrapAsByteStringUnsafe()
                    val signature = try {
                        secureArea.sign(
                            alias = keyInfo.alias,
                            dataToSign = message,
                            unlockReason = Reason.Unspecified
                        )
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        throw IllegalStateException("Error signing message of $messageLen bytes", e)
                    }
                    try {
                        Crypto.checkSignature(
                            publicKey = keyInfo.publicKey,
                            message = message,
                            algorithm = Algorithm.ESP256,
                            signature = signature
                        )
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        throw IllegalStateException("Error verifying signature for message of $messageLen bytes", e)
                    }
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException("Test failed: ${e.message}", e)
            } finally {
                if (keyAliasToCleanUp != null) {
                    withContext(context = NonCancellable) {
                        secureArea.deleteKey(keyAliasToCleanUp)
                    }
                }
            }
        }
        /**
         * Tests if the implementation properly supports key attestations and ML-DSA signatures with ML-DSA-65.
         *
         * @param useStrongBox `false` to test normal TEE implementation, `true` to test StrongBox.
         * @throws IllegalArgumentException if [useStrongBox] is `true` but [strongBoxMlDsaSupported] is `false`,
         *   or if [useStrongBox] is `false` but [mlDsaSupported] is `false`.
         * @throws IllegalStateException if one of the checks fail.
         */
        @RequiresApi(Build.VERSION_CODES.P)
        suspend fun testKeyAttestationsAndMlDsaSigning(
            useStrongBox: Boolean
        ) {
            if (useStrongBox) {
                require(strongBoxMlDsaSupported) { "testStrongBox is true but device does not support StrongBox ML-DSA" }
            } else {
                require(mlDsaSupported) { "Device does not support ML-DSA" }
            }
            val storage = EphemeralStorage()
            val secureArea = create(storage = storage)
            var keyAliasToCleanUp: String? = null
            try {
                val attestationChallenge = "Challenge".encodeToByteString()
                val keyInfo = try {
                    secureArea.createKey(
                        alias = null,
                        createKeySettings = buildAndroidKeystoreCreateKeySettings(attestationChallenge) {
                            setAlgorithm(Algorithm.ML_DSA_65)
                            setUseStrongBox(useStrongBox)
                        }
                    )
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Error creating key: ${e.message}", e)
                }
                keyAliasToCleanUp = keyInfo.alias

                val signatureCertificateDigests = mutableSetOf<ByteString>()
                val pkg = applicationContext.packageManager
                    .getPackageInfo(applicationContext.packageName, PackageManager.GET_SIGNING_CERTIFICATES)

                val si = pkg.signingInfo!!
                val signersToUse = if (si.hasMultipleSigners()) {
                    si.apkContentsSigners.toList()
                } else {
                    si.signingCertificateHistory.toList()
                }
                signersToUse.forEach { signatureInfo ->
                    signatureCertificateDigests.add(
                        Crypto.digest(Algorithm.SHA256, signatureInfo.toByteArray().wrapAsByteStringUnsafe())
                    )
                }

                try {
                    validateAndroidKeyAttestation(
                        chain = keyInfo.attestation.certChain!!,
                        challenge = attestationChallenge,
                        requireGmsAttestation = true,
                        requireVerifiedBootGreen = true,
                        requireKeyMintSecurityLevel = if (useStrongBox) {
                            AndroidKeystoreSecurityLevel.STRONG_BOX
                        } else {
                            AndroidKeystoreSecurityLevel.TRUSTED_ENVIRONMENT
                        },
                        requireAppSignatureCertificateDigests = signatureCertificateDigests,
                        requireAppPackages = setOf(pkg.packageName)
                    )
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Error validating attestation: ${e.message}", e)
                }

                for (messageLen in listOf(16, 64, 256, 1024, 4 * 1024, 64 * 1024, 128 * 1024)) {
                    val message = Random.Default.nextBytes(messageLen).wrapAsByteStringUnsafe()
                    val signature = try {
                        secureArea.sign(
                            alias = keyInfo.alias,
                            dataToSign = message,
                            unlockReason = Reason.Unspecified
                        )
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        throw IllegalStateException("Error signing message of $messageLen bytes", e)
                    }
                    try {
                        Crypto.checkSignature(
                            publicKey = keyInfo.publicKey,
                            message = message,
                            algorithm = Algorithm.ML_DSA_65,
                            signature = signature
                        )
                    } catch (e: Exception) {
                        if (e is CancellationException) throw e
                        throw IllegalStateException("Error verifying signature for message of $messageLen bytes", e)
                    }
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                throw IllegalStateException("Test failed: ${e.message}", e)
            } finally {
                if (keyAliasToCleanUp != null) {
                    withContext(context = NonCancellable) {
                        secureArea.deleteKey(keyAliasToCleanUp)
                    }
                }
            }
        }
    }

    internal data class EcKeyGenParams(
        val curveName: String?,
        val digest: String?,
    )

    companion object {
        private const val TAG = "AndroidKeystoreSA" // limit to <= 23 chars

        /**
         * The Secure Area identifier for the Android Keystore Secure Area.
         */
        const val IDENTIFIER = "AndroidKeystoreSecureArea"

        /**
         * Creates an instance of AndroidKeystoreSecureArea.
         *
         * @param storage the storage engine to use for storing key metadata.
         * @param partitionId the partitionId to use for [storage].
         * @return the created [AndroidKeystoreSecureArea] instance.
         */
        suspend fun create(
            storage: Storage,
            partitionId: String = "default",
        ): AndroidKeystoreSecureArea {
            return AndroidKeystoreSecureArea(storage.getTable(tableSpec), partitionId)
        }

        private val tableSpec = StorageTableSpec(
            name = "AndroidKeystoreSecureArea",
            supportPartitions = true,
            supportExpiration = false
        )

        internal fun supportedAlgorithmsForCapabilities(
            curve25519Supported: Boolean,
            keyAgreementSupported: Boolean,
            mlDsaSupported: Boolean,
        ): List<Algorithm> {
            val algorithms = mutableListOf(
                Algorithm.ESP256,
                Algorithm.ESP384,
                Algorithm.ESP512,
                Algorithm.RS256_2048,
                Algorithm.RS256_3072,
                Algorithm.RS256_4096,
                Algorithm.RS384_3072,
                Algorithm.RS384_4096,
                Algorithm.RS512_4096,
                Algorithm.PS256_2048,
                Algorithm.PS256_3072,
                Algorithm.PS256_4096,
                Algorithm.PS384_3072,
                Algorithm.PS384_4096,
                Algorithm.PS512_4096,
            )
            if (curve25519Supported) {
                algorithms.add(Algorithm.ED25519)
            }
            if (keyAgreementSupported) {
                algorithms.add(Algorithm.ECDH_P256)
                algorithms.add(Algorithm.ECDH_P384)
                algorithms.add(Algorithm.ECDH_P521)
                if (curve25519Supported) {
                    algorithms.add(Algorithm.ECDH_X25519)
                }
            }
            if (mlDsaSupported) {
                algorithms.add(Algorithm.ML_DSA_65)
                algorithms.add(Algorithm.ML_DSA_87)
            }
            return algorithms
        }

        internal fun ecKeyGenParamsFor(algorithm: Algorithm): EcKeyGenParams =
            when (algorithm.curve) {
                EcCurve.P256 -> EcKeyGenParams(
                    curveName = null,
                    digest = KeyProperties.DIGEST_SHA256,
                )
                EcCurve.P384 -> EcKeyGenParams(
                    curveName = "secp384r1",
                    digest = if (algorithm.isSigning) KeyProperties.DIGEST_SHA384 else null,
                )
                EcCurve.P521 -> EcKeyGenParams(
                    curveName = "secp521r1",
                    digest = if (algorithm.isSigning) KeyProperties.DIGEST_SHA512 else null,
                )
                EcCurve.ED25519 -> EcKeyGenParams(
                    curveName = "ed25519",
                    // Ed25519 hashes internally; the keystore op must be authorized for
                    // DIGEST_NONE or signing fails with "Keystore operation failed".
                    digest = KeyProperties.DIGEST_NONE,
                )
                EcCurve.X25519 -> EcKeyGenParams(
                    curveName = "x25519",
                    digest = null,
                )
                else -> throw IllegalArgumentException("Curve is not supported")
            }

        internal fun resolveExistingEcAlgorithm(
            curve: EcCurve?,
            keySize: Int,
            isSign: Boolean,
            isAgreeKey: Boolean,
        ): Algorithm? {
            val resolvedCurve = curve ?: when (keySize) {
                384 -> EcCurve.P384
                521 -> EcCurve.P521
                else -> EcCurve.P256
            }
            return when (resolvedCurve) {
                EcCurve.ED25519 -> if (isSign) Algorithm.ED25519 else null
                EcCurve.X25519 -> if (isAgreeKey) Algorithm.ECDH_X25519 else null
                EcCurve.P256 -> when {
                    isAgreeKey -> Algorithm.ECDH_P256
                    isSign -> Algorithm.ESP256
                    else -> null
                }
                EcCurve.P384 -> when {
                    isAgreeKey -> Algorithm.ECDH_P384
                    isSign -> Algorithm.ESP384
                    else -> null
                }
                EcCurve.P521 -> when {
                    isAgreeKey -> Algorithm.ECDH_P521
                    isSign -> Algorithm.ESP512
                    else -> null
                }
                else -> null
            }
        }

        internal fun getSignatureAlgorithmName(signatureAlgorithm: Algorithm): String {
            return when (signatureAlgorithm) {
                Algorithm.ES256, Algorithm.ESP256, Algorithm.ESB256 -> "SHA256withECDSA"
                Algorithm.ES384, Algorithm.ESP384, Algorithm.ESB384, Algorithm.ESB320 -> "SHA384withECDSA"
                Algorithm.ES512, Algorithm.ESP512, Algorithm.ESB512 -> "SHA512withECDSA"
                Algorithm.ED25519 -> "Ed25519"
                Algorithm.EDDSA -> "Ed25519"
                Algorithm.RS256, Algorithm.RS256_2048, Algorithm.RS256_3072, Algorithm.RS256_4096 -> "SHA256withRSA"
                Algorithm.RS384, Algorithm.RS384_3072, Algorithm.RS384_4096 -> "SHA384withRSA"
                Algorithm.RS512, Algorithm.RS512_4096 -> "SHA512withRSA"
                Algorithm.PS256, Algorithm.PS256_2048, Algorithm.PS256_3072, Algorithm.PS256_4096 -> "SHA256withRSA/PSS"
                Algorithm.PS384, Algorithm.PS384_3072, Algorithm.PS384_4096 -> "SHA384withRSA/PSS"
                Algorithm.PS512, Algorithm.PS512_4096 -> "SHA512withRSA/PSS"
                Algorithm.ML_DSA_44 -> "ML-DSA-44"
                Algorithm.ML_DSA_65 -> "ML-DSA-65"
                Algorithm.ML_DSA_87 -> "ML-DSA-87"
                else -> throw IllegalArgumentException(
                    "Unsupported signing algorithm with id $signatureAlgorithm"
                )
            }
        }

        private fun stripLeadingZeroes(array: ByteArray): ByteArray {
            val idx = array.indexOfFirst { it != 0.toByte() }
            if (idx == -1)
                return array
            return array.copyOfRange(idx, array.size)
        }

        internal fun signatureFromDer(curve: EcCurve, derEncodedSignature: ByteArray): EcSignature {
            val keySize = (curve.bitSize + 7)/8

            // Curve25519 (EdDSA) signing returns a raw r||s pair from the platform, not a
            // DER SEQUENCE, so split it directly instead of ASN.1-decoding (b/282063229).
            if (curve == EcCurve.ED25519) {
                check(derEncodedSignature.size == keySize * 2) {
                    "Expected raw ${keySize * 2}-byte Ed25519 signature, got ${derEncodedSignature.size}"
                }
                return EcSignature(
                    r = ByteString(derEncodedSignature, 0, keySize),
                    s = ByteString(derEncodedSignature, keySize, keySize * 2)
                )
            }

            val seq = ASN1.decode(derEncodedSignature.wrapAsByteStringUnsafe()) as ASN1Sequence
            val r = stripLeadingZeroes((seq.elements[0] as ASN1Integer).value.toByteArray())
            val s = stripLeadingZeroes((seq.elements[1] as ASN1Integer).value.toByteArray())

            check(r.size <= keySize)
            check(s.size <= keySize)

            val rPadded = ByteArray(keySize)
            val sPadded = ByteArray(keySize)
            r.copyInto(rPadded, keySize - r.size)
            s.copyInto(sPadded, keySize - s.size)

            check(rPadded.size == keySize)
            check(sPadded.size == keySize)

            return EcSignature(rPadded.wrapAsByteStringUnsafe(), sPadded.wrapAsByteStringUnsafe())
        }

        private fun getFeatureVersionKeystore(appContext: Context, useStrongbox: Boolean): Int {
            var feature = "NOT_DEFINED"
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                feature = PackageManager.FEATURE_HARDWARE_KEYSTORE
            }
            if (useStrongbox) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    feature = PackageManager.FEATURE_STRONGBOX_KEYSTORE
                }
            }
            val pm = appContext.packageManager
            if (pm.hasSystemFeature(feature)) {
                var info: FeatureInfo? = null
                val infos = pm.systemAvailableFeatures
                for (n in infos.indices) {
                    val i = infos[n]
                    if (i.name == feature) {
                        info = i
                        break
                    }
                }
                var version = 0
                if (info != null) {
                    version = info.version
                }
                // It's entirely possible that the feature exists but the version number hasn't
                // been set. In that case, assume it's at least KeyMaster 4.1.
                if (version < 41) {
                    version = 41
                }
                return version
            }
            // It's only a requirement to set PackageManager.FEATURE_HARDWARE_KEYSTORE since
            // Android 12 so for old devices this isn't set. However all devices since Android
            // 8.1 has had HW-backed keystore so in this case we can report KeyMaster 4.1
            return if (!useStrongbox) {
                41
            } else 0
        }
    }
}
