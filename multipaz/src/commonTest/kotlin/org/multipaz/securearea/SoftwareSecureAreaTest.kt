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

import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.Hkdf
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.RsaSignature
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.SecureByteString
import org.multipaz.crypto.checkSignature
import org.multipaz.crypto.secureZero
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareKeyUnlockData
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.securearea.software.SoftwareUserAuthType
import org.multipaz.securearea.software.toCbor
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import org.multipaz.prompt.Reason
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

class SoftwareSecureAreaTest {
    @Test
    fun testEcKeyDeletion() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)

        // First create the key...
        ks.createKey(
            "testKey",
            CreateKeySettings()
        )
        val keyInfo = ks.getKeyInfo("testKey")

        // Now delete it...
        ks.deleteKey("testKey")

        // Now that we know the key doesn't exist, check that ecKeySign() throws
        try {
            ks.sign("testKey", ByteString(1, 2))
            fail()
        } catch (e: IllegalArgumentException) {
            // Expected path.
        } catch (e: KeyLockedException) {
            throw AssertionError(e)
        }

        // Now delete it again, this should not fail.
        ks.deleteKey("testKey")
    }

    @Test
    fun testEcKeySigning() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        ks.createKey(
            "testKey",
            CreateKeySettings()
        )
        val keyInfo = ks.getKeyInfo("testKey")
        assertNotNull(keyInfo)
        assertEquals(Algorithm.ESP256, keyInfo.algorithm)
        assertEquals(EcCurve.P256, keyInfo.publicKey.curve)
        assertFalse(keyInfo.isPassphraseProtected)
        assertNull(keyInfo.passphraseConstraints)
        val dataToSign = ByteString(4, 5, 6)
        val signature = try {
            ks.sign("testKey", dataToSign)
        } catch (e: KeyLockedException) {
            throw AssertionError(e)
        }
        Crypto.checkSignature(
            keyInfo.publicKey,
            dataToSign,
            Algorithm.ES256,
            signature
        )
    }

    @Test
    fun testEcKeyCreate() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        ks.createKey(
            "testKey",
            CreateKeySettings()
        )
        val keyInfo = ks.getKeyInfo("testKey")
        assertNotNull(keyInfo)
        assertEquals(Algorithm.ESP256, keyInfo.algorithm)
        assertEquals(EcCurve.P256, keyInfo.publicKey.curve)
        assertFalse(keyInfo.isPassphraseProtected)
        assertNull(keyInfo.passphraseConstraints)
    }
    
    @Test
    fun testEcKeyWithGenericCreateKeySettings() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        ks.createKey("testKey", CreateKeySettings())
        val keyInfo = ks.getKeyInfo("testKey")
        assertNotNull(keyInfo)
        assertEquals(Algorithm.ESP256, keyInfo.algorithm)
        assertEquals(EcCurve.P256, keyInfo.publicKey.curve)
        assertFalse(keyInfo.isPassphraseProtected)
        assertFalse(keyInfo.isUserAuthenticationRequired)
        assertNull(keyInfo.passphraseConstraints)

        ks.createKey("userAuthKey", CreateKeySettings(userAuthenticationRequired = true))
        val userAuthKeyInfo = ks.getKeyInfo("userAuthKey")
        assertNotNull(userAuthKeyInfo)
        assertTrue(userAuthKeyInfo.isUserAuthenticationRequired)
        assertEquals(
            setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC),
            userAuthKeyInfo.userAuthenticationTypes
        )
    }

    @Test
    fun testEcKeySigningWithKeyWithoutCorrectAlgorithm() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        ks.createKey(
            "testKey",
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ECDH_P256)
                .build()
        )
        val dataToSign = ByteString(4, 5, 6)
        try {
            ks.sign("testKey", dataToSign)
            fail("Signing shouldn't work with a key w/o purpose SIGN")
        } catch (e: IllegalArgumentException) {
            assertEquals("Key algorithm is not for Signing", e.message)
        } catch (e: KeyLockedException) {
            throw AssertionError(e)
        }
    }

    @Test
    fun testEcdh() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        val otherKey = Crypto.createEcPrivateKey(EcCurve.P256)
        ks.createKey(
            "testKey",
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ECDH_P256)
                .build()
        )
        val keyInfo = ks.getKeyInfo("testKey")
        assertNotNull(keyInfo)
        assertEquals(Algorithm.ECDH_P256, keyInfo.algorithm)
        assertEquals(EcCurve.P256, keyInfo.publicKey.curve)
        assertFalse(keyInfo.isPassphraseProtected)
        assertNull(keyInfo.passphraseConstraints)

        // First do the ECDH from the perspective of our side...
        val ourSharedSecret: SecureByteString
        ourSharedSecret = try {
            ks.keyAgreement(
                "testKey",
                otherKey.publicKey,
            )
        } catch (e: KeyLockedException) {
            throw AssertionError(e)
        }

        // ...now do it from the perspective of the other side...
        val theirSharedSecret = Crypto.keyAgreement(otherKey, keyInfo.ecPublicKey)

        // ... finally, check that both sides compute the same shared secret.
        assertContentEquals(theirSharedSecret.encoded, ourSharedSecret.encoded)
        ourSharedSecret.close()
        theirSharedSecret.close()
        otherKey.close()
    }

    @Test
    fun testEcdhWithoutCorrectAlgorithm() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        val otherKey = Crypto.createEcPrivateKey(EcCurve.P256)
        ks.createKey(
            "testKey",
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ESP256)
                .build()
        )
        try {
            ks.keyAgreement(
                "testKey",
                otherKey.publicKey,
            )
            fail("ECDH shouldn't work with a key w/o purpose AGREE_KEY")
        } catch (e: KeyLockedException) {
            throw AssertionError(e)
        } catch (e: IllegalArgumentException) {
            assertEquals("Key algorithm is not for Key Agreement", e.message)
        }
    }

    @Test
    fun testEcKeySigningWithLockedKey() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        val passphrase = "verySekrit"
        val passphraseConstraints = PassphraseConstraints.PIN_SIX_DIGITS
        ks.createKey(
            "testKey",
            SoftwareCreateKeySettings.Builder()
                .setPassphraseRequired(true, passphrase, passphraseConstraints)
                .build()
        )
        val keyInfo = ks.getKeyInfo("testKey")
        assertNotNull(keyInfo)
        assertEquals(Algorithm.ESP256, keyInfo.algorithm)
        assertEquals(EcCurve.P256, keyInfo.publicKey.curve)
        assertTrue(keyInfo.isPassphraseProtected)
        assertNotNull(keyInfo.passphraseConstraints)
        assertEquals(keyInfo.passphraseConstraints, passphraseConstraints)
        val dataToSign = ByteString(4, 5, 6)
        try {
            ks.sign("testKey", dataToSign)
            fail()
        } catch (e: KeyLockedException) {
            // This is the expected path.
        }

        // Try with the wrong passphrase. This should fail.
        try {
            withContext(MockKeyUnlockDataProvider("wrongPassphrase")) {
                ks.sign("testKey", dataToSign)
            }
            fail()
        } catch (e: KeyLockedException) {
            // This is the expected path.
        }

        // ... and with the right passphrase. This should work.
        val signature = try {
            withContext(MockKeyUnlockDataProvider(passphrase)) {
                ks.sign(
                    "testKey",
                    dataToSign,
                )
            }
        } catch (e: KeyLockedException) {
            throw AssertionError(e)
        }

        // Verify the signature is correct.
        Crypto.checkSignature(
            keyInfo.publicKey,
            dataToSign,
            Algorithm.ES256,
            signature
        )
    }

    @Test
    fun testEcKeyCreationOverridesExistingAlias() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        ks.createKey(
            "testKey",
            CreateKeySettings()
        )
        val keyInfoOld = ks.getKeyInfo("testKey")
        val certChainOld = keyInfoOld.attestation
        ks.createKey(
            "testKey",
            CreateKeySettings()
        )
        val keyInfo = ks.getKeyInfo("testKey")
        val certChain = keyInfo.attestation
        val dataToSign = ByteString(4, 5, 6)
        val signature = try {
            ks.sign("testKey", dataToSign)
        } catch (e: KeyLockedException) {
            throw AssertionError(e)
        }

        // Check new key is a different cert chain.
        assertNotEquals(certChainOld, certChain)

        // Check new key is used to sign.
        Crypto.checkSignature(
            keyInfo.publicKey,
            dataToSign,
            Algorithm.ES256,
            signature
        )
    }

    @Test
    fun testEcKeySigningAllAlgorithms() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)

        val algorithms = Algorithm.entries.filter {
            it.fullySpecified && it.isSigning && Crypto.supportedCurves.contains(it.curve)
        }
        for (algorithm in algorithms) {
            ks.createKey(
                "testKey",
                SoftwareCreateKeySettings.Builder()
                    .setAlgorithm(algorithm)
                    .build()
            )
            val keyInfo = ks.getKeyInfo("testKey")
            assertNotNull(keyInfo)
            assertEquals(algorithm, keyInfo.algorithm)
            assertEquals(algorithm.curve, keyInfo.publicKey.curve)
            assertFalse(keyInfo.isPassphraseProtected)
            assertNull(keyInfo.passphraseConstraints)
            assertEquals(algorithm, keyInfo.algorithm)
            val dataToSign = ByteString(4, 5, 6)
            val derSignature = try {
                ks.sign("testKey", dataToSign)
            } catch (e: KeyLockedException) {
                throw AssertionError(e)
            }
            Crypto.checkSignature(
                keyInfo.publicKey,
                dataToSign,
                algorithm,
                derSignature
            )
        }
    }

    @Test
    fun testRsaKeySigningAllAlgorithms() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)

        val algorithms = Algorithm.entries.filter {
            it.fullySpecified && it.isSigning && it.keySizeBits != null
        }
        for (algorithm in algorithms) {
            val keyAlias = "testKey_${algorithm.name}"
            ks.createKey(
                keyAlias,
                SoftwareCreateKeySettings.Builder()
                    .setAlgorithm(algorithm)
                    .build()
            )
            val keyInfo = ks.getKeyInfo(keyAlias)
            assertNotNull(keyInfo)
            assertEquals(algorithm, keyInfo.algorithm)
            assertNull(keyInfo.publicKey.curve)
            assertTrue(keyInfo.publicKey is RsaPublicKey)
            val rsaPublicKey = keyInfo.publicKey as RsaPublicKey
            assertEquals(algorithm.keySizeBits, rsaPublicKey.modulus.size * 8)
            assertFalse(keyInfo.isPassphraseProtected)
            assertNull(keyInfo.passphraseConstraints)
            val dataToSign = ByteString(4, 5, 6)
            val signature = try {
                ks.sign(keyAlias, dataToSign)
            } catch (e: KeyLockedException) {
                throw AssertionError(e)
            }
            assertTrue(signature is RsaSignature)
            Crypto.checkSignature(
                keyInfo.publicKey,
                dataToSign,
                algorithm,
                signature
            )
        }
    }

    @Test
    fun testRsaPassphraseProtectedKey() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        val passphrase = "SecretPassword123"
        ks.createKey(
            "testKey",
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.RS256_2048)
                .setPassphraseRequired(true, passphrase, null)
                .build()
        )
        val keyInfo = ks.getKeyInfo("testKey")
        assertNotNull(keyInfo)
        assertTrue(keyInfo.isPassphraseProtected)

        val dataToSign = ByteString(4, 5, 6)
        try {
            ks.sign("testKey", dataToSign)
            fail("Should have thrown KeyLockedException")
        } catch (e: KeyLockedException) {
            // Expected
        }

        try {
            withContext(MockKeyUnlockDataProvider(passphrase = "wrong")) {
                ks.sign("testKey", dataToSign)
            }
            fail("Should have thrown KeyLockedException")
        } catch (e: KeyLockedException) {
            // Expected
        }

        val signature = withContext(MockKeyUnlockDataProvider(passphrase = passphrase)) {
            ks.sign("testKey", dataToSign)
        }
        Crypto.checkSignature(
            keyInfo.publicKey,
            dataToSign,
            Algorithm.RS256_2048,
            signature
        )
    }

    @Test
    fun testRsaKeyPersistence() = runTest {
        val storage = EphemeralStorage()
        val ks1 = SoftwareSecureArea.create(storage)
        ks1.createKey(
            "testKey",
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.RS256_2048)
                .build()
        )
        val ks2 = SoftwareSecureArea.create(storage)
        val keyInfo = ks2.getKeyInfo("testKey")
        assertNotNull(keyInfo)
        assertEquals(Algorithm.RS256_2048, keyInfo.algorithm)
        assertTrue(keyInfo.publicKey is RsaPublicKey)
        val dataToSign = ByteString(1, 2, 3)
        val signature = ks2.sign("testKey", dataToSign)
        Crypto.checkSignature(
            keyInfo.publicKey,
            dataToSign,
            Algorithm.RS256_2048,
            signature
        )
    }

    @Test
    fun testEcKeyEcdhAllCurves() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)

        val algorithms = Algorithm.entries.filter {
            it.fullySpecified && it.isKeyAgreement && Crypto.supportedCurves.contains(it.curve)
        }
        for (algorithm in algorithms) {
            var otherKey = Crypto.createEcPrivateKey(algorithm.curve!!)

            ks.createKey(
                "testKey",
                SoftwareCreateKeySettings.Builder()
                    .setAlgorithm(algorithm)
                    .build()
            )
            val keyInfo = ks.getKeyInfo("testKey")
            assertNotNull(keyInfo)
            assertEquals(algorithm, keyInfo.algorithm)
            assertEquals(algorithm.curve, keyInfo.publicKey.curve)
            assertFalse(keyInfo.isPassphraseProtected)
            assertNull(keyInfo.passphraseConstraints)

            // First do the ECDH from the perspective of our side...
            val ourSharedSecret: SecureByteString
            ourSharedSecret = try {
                ks.keyAgreement(
                    "testKey",
                    otherKey.publicKey,
                )
            } catch (e: KeyLockedException) {
                throw AssertionError(e)
            }

            // ...now do it from the perspective of the other side...
            val theirSharedSecret = Crypto.keyAgreement(otherKey, keyInfo.ecPublicKey)

            // ... finally, check that both sides compute the same shared secret.
            assertContentEquals(theirSharedSecret.encoded, ourSharedSecret.encoded)
            ourSharedSecret.close()
            theirSharedSecret.close()
            otherKey.close()
        }
    }

    @Test
    fun testBatchCreateKey() = runTest {
        val storage = EphemeralStorage()
        val sa = SoftwareSecureArea.create(storage)
        val batchCreateKeyResult = sa.batchCreateKey(10, CreateKeySettings(algorithm = Algorithm.ESP256))
        assertEquals(batchCreateKeyResult.keyInfos.size, 10)
        assertNull(batchCreateKeyResult.openid4vciKeyAttestationJws)
        for (n in 0..9) {
            val keyInfo = batchCreateKeyResult.keyInfos[n]
            val dataToSign = ByteString(4, 5, 6)
            val signature = sa.sign(keyInfo.alias, dataToSign)
            Crypto.checkSignature(
                keyInfo.publicKey,
                dataToSign,
                keyInfo.algorithm,
                signature
            )
        }
    }

    @Test
    fun testBatchCreateKeyRollsBackOnFailure() = runTest {
        val backingStorage = EphemeralStorage()
        var keyTable: StorageTable? = null
        val storage = object : Storage by backingStorage {
            override suspend fun getTable(spec: StorageTableSpec): StorageTable =
                backingStorage.getTable(spec).also {
                    if (spec.name == "SoftwareSecureArea") {
                        keyTable = it
                    }
                }
        }
        val delegate = SoftwareSecureArea.create(storage)
        val createdAliases = mutableListOf<String>()
        var failOnCall = 3
        val sa = object : SecureArea by delegate {
            private var callCount = 0

            override suspend fun createKey(
                alias: String?,
                createKeySettings: CreateKeySettings
            ): KeyInfo {
                callCount += 1
                if (callCount == failOnCall) {
                    throw IllegalStateException("Simulated hardware key creation failure")
                }
                return delegate.createKey(alias, createKeySettings).also {
                    createdAliases.add(it.alias)
                }
            }

            override suspend fun batchCreateKey(
                numKeys: Int,
                createKeySettings: CreateKeySettings
            ): BatchCreateKeyResult = super.batchCreateKey(numKeys, createKeySettings)
        }

        // Positive control: succeeds when no error is injected.
        failOnCall = Int.MAX_VALUE
        val okResult = sa.batchCreateKey(3, CreateKeySettings(algorithm = Algorithm.ESP256))
        assertEquals(3, okResult.keyInfos.size)
        okResult.keyInfos.forEach { sa.deleteKey(it.alias) }
        createdAliases.clear()

        // Negative test: failure on 3rd key rolls back keys 1 and 2.
        val failingSa = object : SecureArea by delegate {
            private var callCount = 0

            override suspend fun createKey(
                alias: String?,
                createKeySettings: CreateKeySettings
            ): KeyInfo {
                callCount += 1
                if (callCount == 3) {
                    throw IllegalStateException("Simulated hardware key creation failure")
                }
                return delegate.createKey(alias, createKeySettings).also {
                    createdAliases.add(it.alias)
                }
            }

            override suspend fun batchCreateKey(
                numKeys: Int,
                createKeySettings: CreateKeySettings
            ): BatchCreateKeyResult = super.batchCreateKey(numKeys, createKeySettings)
        }
        assertFailsWith<IllegalStateException> {
            failingSa.batchCreateKey(5, CreateKeySettings(algorithm = Algorithm.ESP256))
        }
        assertEquals(2, createdAliases.size)
        for (alias in createdAliases) {
            assertFailsWith<IllegalArgumentException> {
                delegate.getKeyInfo(alias)
            }
        }
        assertTrue(keyTable!!.enumerate().isEmpty())
    }

    @Test
    fun testBatchCreateKeyRollsBackOnCancellation() = runTest {
        val storage = EphemeralStorage()
        val delegate = SoftwareSecureArea.create(storage)
        val createdAliases = mutableListOf<String>()
        val cancellingSa = object : SecureArea by delegate {
            private var callCount = 0

            override suspend fun createKey(
                alias: String?,
                createKeySettings: CreateKeySettings
            ): KeyInfo {
                callCount += 1
                if (callCount == 3) {
                    throw CancellationException("Simulated coroutine cancellation")
                }
                return delegate.createKey(alias, createKeySettings).also {
                    createdAliases.add(it.alias)
                }
            }

            override suspend fun batchCreateKey(
                numKeys: Int,
                createKeySettings: CreateKeySettings
            ): BatchCreateKeyResult = super.batchCreateKey(numKeys, createKeySettings)
        }

        assertFailsWith<CancellationException> {
            cancellingSa.batchCreateKey(5, CreateKeySettings(algorithm = Algorithm.ESP256))
        }
        assertEquals(2, createdAliases.size)
        for (alias in createdAliases) {
            assertFailsWith<IllegalArgumentException> {
                delegate.getKeyInfo(alias)
            }
        }
    }

    @Test
    fun testBatchCreateKeyRollbackSuppressesCleanupErrors() = runTest {
        val storage = EphemeralStorage()
        val delegate = SoftwareSecureArea.create(storage)
        val createdAliases = mutableListOf<String>()
        val deletedAliases = mutableListOf<String>()
        val sa = object : SecureArea by delegate {
            private var callCount = 0

            override suspend fun createKey(
                alias: String?,
                createKeySettings: CreateKeySettings
            ): KeyInfo {
                callCount += 1
                if (callCount == 3) {
                    throw IllegalStateException("Primary failure on key 3")
                }
                return delegate.createKey(alias, createKeySettings).also {
                    createdAliases.add(it.alias)
                }
            }

            override suspend fun deleteKey(alias: String) {
                if (alias == createdAliases.first()) {
                    throw IllegalStateException("Cleanup failure on key 1")
                }
                deletedAliases.add(alias)
                delegate.deleteKey(alias)
            }

            override suspend fun batchCreateKey(
                numKeys: Int,
                createKeySettings: CreateKeySettings
            ): BatchCreateKeyResult = super.batchCreateKey(numKeys, createKeySettings)
        }

        val thrown = assertFailsWith<IllegalStateException> {
            sa.batchCreateKey(4, CreateKeySettings(algorithm = Algorithm.ESP256))
        }
        assertEquals("Primary failure on key 3", thrown.message)
        assertEquals(1, thrown.suppressedExceptions.size)
        assertEquals("Cleanup failure on key 1", thrown.suppressedExceptions.single().message)
        assertEquals(listOf(createdAliases[1]), deletedAliases)
        assertFailsWith<IllegalArgumentException> {
            delegate.getKeyInfo(createdAliases[1])
        }
    }

    @Test
    fun testBatchCreateKeyRejectsNegativeCount() = runTest {
        val sa = SoftwareSecureArea.create(EphemeralStorage())
        assertFailsWith<IllegalArgumentException> {
            sa.batchCreateKey(-1, CreateKeySettings(algorithm = Algorithm.ESP256))
        }
    }

    @Test
    fun testUnlockKey() = runTest {
        val storage = EphemeralStorage()
        val sa = SoftwareSecureArea.create(storage)

        // Key without passphrase requirement -> unlockKey returns empty list
        sa.createKey("unlockedKey", CreateKeySettings())
        assertTrue(sa.unlockKey("unlockedKey").isEmpty())

        // Key with passphrase requirement -> unlockKey returns list containing SoftwareKeyUnlockData when provider is present
        sa.createKey(
            "lockedKey",
            SoftwareCreateKeySettings.Builder()
                .setPassphraseRequired(true, "correctPassword", PassphraseConstraints.NONE)
                .build()
        )

        withContext(MockKeyUnlockDataProvider(passphrase = "correctPassword")) {
            val resultList = sa.unlockKey("lockedKey")
            assertEquals(1, resultList.size)
            val result = resultList.first()
            assertTrue(result is SoftwareKeyUnlockData)
            assertEquals("correctPassword", (result as SoftwareKeyUnlockData).passphrase)
        }
    }

    @Test
    fun testEcKeySigningWithUserAuthenticationRequired() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        ks.createKey(
            "testKey",
            SoftwareCreateKeySettings.Builder()
                .setUserAuthenticationRequired(true, setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC))
                .build()
        )
        val keyInfo = ks.getKeyInfo("testKey")
        assertNotNull(keyInfo)
        assertEquals(Algorithm.ESP256, keyInfo.algorithm)
        assertTrue(keyInfo.isUserAuthenticationRequired)
        assertEquals(setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC), keyInfo.userAuthenticationTypes)
        val dataToSign = ByteString(4, 5, 6)

        // Try without unlocking. This should fail.
        try {
            ks.sign("testKey", dataToSign)
            fail("Should fail when user authentication is required and not provided")
        } catch (e: KeyLockedException) {
            // Expected path.
        }

        // Try with userAuthenticated = false. This should fail.
        try {
            withContext(MockKeyUnlockDataProvider(userAuthenticated = false)) {
                ks.sign("testKey", dataToSign)
            }
            fail("Should fail when userAuthenticated is false")
        } catch (e: KeyLockedException) {
            // Expected path.
        }

        // Try with userAuthenticated = true. This should succeed.
        val signature = try {
            withContext(MockKeyUnlockDataProvider(userAuthenticated = true)) {
                ks.sign("testKey", dataToSign)
            }
        } catch (e: KeyLockedException) {
            throw AssertionError(e)
        }

        Crypto.checkSignature(
            keyInfo.publicKey,
            dataToSign,
            Algorithm.ES256,
            signature
        )
    }

    @Test
    fun testEcKeySigningWithUserAuthenticationAndPassphrase() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        val passphrase = "pass"
        ks.createKey(
            "testKey",
            SoftwareCreateKeySettings.Builder()
                .setPassphraseRequired(true, passphrase, null)
                .setUserAuthenticationRequired(true, setOf(SoftwareUserAuthType.BIOMETRIC))
                .build()
        )
        val keyInfo = ks.getKeyInfo("testKey")
        assertTrue(keyInfo.isPassphraseProtected)
        assertTrue(keyInfo.isUserAuthenticationRequired)
        assertEquals(setOf(SoftwareUserAuthType.BIOMETRIC), keyInfo.userAuthenticationTypes)
        val dataToSign = ByteString(4, 5, 6)

        // Wrong passphrase, userAuthenticated = true -> fails
        try {
            withContext(MockKeyUnlockDataProvider(passphrase = "wrong", userAuthenticated = true)) {
                ks.sign("testKey", dataToSign)
            }
            fail("Should fail with wrong passphrase")
        } catch (e: KeyLockedException) {
            // Expected.
        }

        // Correct passphrase, userAuthenticated = false -> fails
        try {
            withContext(MockKeyUnlockDataProvider(passphrase = passphrase, userAuthenticated = false)) {
                ks.sign("testKey", dataToSign)
            }
            fail("Should fail when userAuthenticated is false")
        } catch (e: KeyLockedException) {
            // Expected.
        }

        // Correct passphrase, userAuthenticated = true -> succeeds
        val signature = withContext(MockKeyUnlockDataProvider(passphrase = passphrase, userAuthenticated = true)) {
            ks.sign("testKey", dataToSign)
        }
        Crypto.checkSignature(
            keyInfo.publicKey,
            dataToSign,
            Algorithm.ES256,
            signature
        )
    }

    @Test
    fun testPassphraseProtectedAllKeyTypesAndLegacyCompatibility() = runTest {
        val storage = EphemeralStorage()
        val ks = SoftwareSecureArea.create(storage)
        val passphrase = "passphrase-protected-test"
        val signingAlgorithms = listOf(
            Algorithm.ESP256,
            Algorithm.RS256_2048,
            Algorithm.ML_DSA_65,
            Algorithm.ML_DSA_44_ES256,
        )
        val kemAlgorithms = listOf(
            Algorithm.ML_KEM_768,
            Algorithm.MLKEM768_X25519,
        )

        val message = ByteString(1, 2, 3, 4)
        for (alg in signingAlgorithms) {
            if (alg !in ks.supportedAlgorithms) continue
            val alias = "pp_${alg.name}"
            ks.createKey(
                alias,
                SoftwareCreateKeySettings.Builder()
                    .setAlgorithm(alg)
                    .setPassphraseRequired(true, passphrase, null)
                    .build()
            )
            // Reload from a fresh SoftwareSecureArea instance over the same storage
            val ksReloaded = SoftwareSecureArea.create(storage)
            assertFailsWith<KeyLockedException> {
                withContext(MockKeyUnlockDataProvider(passphrase = "wrong")) {
                    ksReloaded.sign(alias, message)
                }
            }
            val sig = withContext(MockKeyUnlockDataProvider(passphrase = passphrase)) {
                ksReloaded.sign(alias, message)
            }
            val checkAlg = when (alg) {
                Algorithm.ESP256 -> Algorithm.ES256
                Algorithm.RS256_2048 -> Algorithm.RS256
                else -> alg
            }
            Crypto.checkSignature(ksReloaded.getKeyInfo(alias).publicKey, message, checkAlg, sig)
        }

        for (alg in kemAlgorithms) {
            if (alg !in ks.supportedAlgorithms) continue
            val alias = "pp_${alg.name}"
            ks.createKey(
                alias,
                SoftwareCreateKeySettings.Builder()
                    .setAlgorithm(alg)
                    .setPassphraseRequired(true, passphrase, null)
                    .build()
            )
            val ksReloaded = SoftwareSecureArea.create(storage)
            val encap = when (val pubKey = ksReloaded.getKeyInfo(alias).publicKey) {
                is MlKemPublicKey -> Crypto.kemEncapsulate(pubKey)
                is HybridKemPublicKey -> Crypto.kemEncapsulate(pubKey)
                else -> fail("Unexpected public key type $pubKey")
            }
            assertFailsWith<KeyLockedException> {
                withContext(MockKeyUnlockDataProvider(passphrase = "wrong")) {
                    ksReloaded.kemDecapsulate(alias, encap.ciphertext)
                }
            }
            withContext(MockKeyUnlockDataProvider(passphrase = passphrase)) {
                ksReloaded.kemDecapsulate(alias, encap.ciphertext).use { decap ->
                    assertEquals(encap.sharedSecret, decap)
                }
            }
            encap.close()
        }

        // Verify backward compatibility with indefinite-length Cbor.encode(CoseKey) ciphertext entries
        val table = storage.getTable(SoftwareSecureArea.tableSpec)
        val ecRawKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encodedPub = Cbor.encode(ecRawKey.publicKey.toCoseKey().toDataItem())
        val ikm = passphrase.encodeToByteArray()
        val encKey = try {
            SecretKey(ikm).use { ikmKey ->
                Hkdf.deriveKey(
                    Algorithm.HMAC_SHA256,
                    ikmKey,
                    encodedPub,
                    ByteString("ICPrivateKeyEncryption1".encodeToByteArray()),
                    32
                )
            }
        } finally {
            ikm.secureZero()
        }
        val iv = ByteArray(12) { (it + 1).toByte() }
        val legacyCleartext = Cbor.encode(
            CborMap(ecRawKey.toCoseKey().toDataItem().asMap.toMutableMap(), indefiniteLength = true)
        ).toByteArray()
        val encryptedLegacy = try {
            Crypto.encryptBytes(Algorithm.A256GCM, encKey, iv, legacyCleartext)
        } finally {
            encKey.close()
            legacyCleartext.secureZero()
        }
        val legacyMetadata = SoftwareSecureArea.KeyMetadata(
            algorithm = Algorithm.ESP256,
            passphraseRequired = true,
            privateKey = null,
            encryptedPrivateKey = encryptedLegacy.wrapAsByteStringUnsafe(),
            encryptedPrivateKeyIv = iv.wrapAsByteStringUnsafe(),
            encodedPublicKey = encodedPub,
            passphraseConstraints = null
        )
        table.insert(key = "legacyPassphraseKey", data = legacyMetadata.toCbor())
        val ksLegacy = SoftwareSecureArea.create(storage)
        val legacySig = withContext(MockKeyUnlockDataProvider(passphrase = passphrase)) {
            ksLegacy.sign("legacyPassphraseKey", message)
        }
        Crypto.checkSignature(ecRawKey.publicKey, message, Algorithm.ES256, legacySig)
        ecRawKey.close()
    }

    @Test
    fun testUnlockKeyWithUserAuthentication() = runTest {
        val storage = EphemeralStorage()
        val sa = SoftwareSecureArea.create(storage)
        sa.createKey(
            "userAuthKey",
            SoftwareCreateKeySettings.Builder()
                .setUserAuthenticationRequired(true, setOf(SoftwareUserAuthType.PASSCODE))
                .build()
        )

        withContext(MockKeyUnlockDataProvider(userAuthenticated = true)) {
            val resultList = sa.unlockKey("userAuthKey")
            assertEquals(1, resultList.size)
            val result = resultList.first()
            assertTrue(result is SoftwareKeyUnlockData)
            assertTrue((result as SoftwareKeyUnlockData).userAuthenticated)
        }
    }

    @Test
    fun testKeyInfoCachingAndInvalidation() = runTest {
        var getCalls = 0
        val baseStorage = EphemeralStorage()
        val countingStorage = object : Storage {
            override suspend fun getTable(spec: StorageTableSpec): StorageTable {
                val outerStorage: Storage = this
                val baseTable = baseStorage.getTable(spec)
                return object : StorageTable by baseTable {
                    override val storage: Storage get() = outerStorage
                    override suspend fun get(key: String, partitionId: String?): ByteString? {
                        getCalls += 1
                        return baseTable.get(key, partitionId)
                    }
                }
            }
            override suspend fun purgeExpired() = baseStorage.purgeExpired()
        }

        val sa = SoftwareSecureArea.create(countingStorage)
        val createdInfo = sa.createKey("cachedKey", CreateKeySettings())
        val callsAfterCreate = getCalls

        val info1 = sa.getKeyInfo("cachedKey")
        val info2 = sa.getKeyInfo("cachedKey")
        assertSame(createdInfo, info1)
        assertSame(info1, info2)
        assertEquals(callsAfterCreate, getCalls, "Cached getKeyInfo() must not read from storage")

        // Overwriting the alias updates the cached KeyInfo
        val overwrittenInfo = sa.createKey("cachedKey", CreateKeySettings())
        assertNotEquals(createdInfo.publicKey, overwrittenInfo.publicKey)
        assertSame(overwrittenInfo, sa.getKeyInfo("cachedKey"))

        // Deleting the key evicts the cache so subsequent getKeyInfo() throws
        sa.deleteKey("cachedKey")
        assertFailsWith<IllegalArgumentException> {
            sa.getKeyInfo("cachedKey")
        }

        // Reopening SoftwareSecureArea on existing storage populates cache on first getKeyInfo()
        sa.createKey("persistedKey", CreateKeySettings())
        val reopenedSa = SoftwareSecureArea.create(countingStorage)
        val beforeFirstLoad = getCalls
        val loaded1 = reopenedSa.getKeyInfo("persistedKey")
        assertEquals(beforeFirstLoad + 1, getCalls)
        val loaded2 = reopenedSa.getKeyInfo("persistedKey")
        assertSame(loaded1, loaded2)
        assertEquals(beforeFirstLoad + 1, getCalls)
    }

    private class MockKeyUnlockDataProvider(
        val passphrase: String? = null,
        val userAuthenticated: Boolean = false
    ): KeyUnlockDataProvider {
        override suspend fun getKeyUnlockData(
            secureArea: SecureArea,
            alias: String,
            algorithm: Algorithm,
            unlockReason: Reason
        ): KeyUnlockData = SoftwareKeyUnlockData(
            secureArea = secureArea as SoftwareSecureArea,
            alias = alias,
            passphrase = passphrase,
            userAuthenticated = userAuthenticated
        )
    }
}
