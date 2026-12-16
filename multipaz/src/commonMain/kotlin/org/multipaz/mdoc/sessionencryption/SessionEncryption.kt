/*
 * Copyright 2022 The Android Open Source Project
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
package org.multipaz.mdoc.sessionencryption

import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tagged
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.Hkdf
import org.multipaz.crypto.SecretKey
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.util.Logger
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe

private const val TAG = "SessionEncryption"

/**
 * The `DeviceEngagement` and `Handover` CBOR referenced in the
 * parameters below must conform to the CDDL in ISO 18013-5.
 *
 * All references to a "remote" device refer to a device with the opposite role. For example,
 * [SessionEncryption] objects with the [MdocRole.MDOC] role will encrypt messages
 * with the remote mdoc reader as the intended receiver, so the reader is the remote device.
 *
 * @param role the role that the object should act as.
 * @param eSelfKey The ephemeral private key e.g. in the [MdocRole.MDOC_READER] role,
 * it's the ephemeral private key for the mdoc reader, and in the [MdocRole.MDOC] role
 * it's the for the mdoc.
 * @param remotePublicKey The public ephemeral key of the other end.
 * @param encodedSessionTranscript The bytes of the `SessionTranscript` CBOR.
 * @param insertSequenceNumbers if `true`, inserts sequence numbers in generated messages.
 */
class SessionEncryption(
    val role: MdocRole,
    private val eSelfKey: EcPrivateKey,
    private val remotePublicKey: EcPublicKey,
    private val encodedSessionTranscript: ByteArray,
    private val insertSequenceNumbers: Boolean = false
) : AutoCloseable {
    private val eSelfPublicKey: EcPublicKey = eSelfKey.publicKey
    private var sessionEstablishmentSent = false
    private lateinit var skRemote: SecretKey
    private lateinit var skSelf: SecretKey
    private var nextSequenceNumber_ = 0
    private var decryptedCounter = 1
    private var encryptedCounter = 1
    private var sendSessionEstablishment = true

    private var initialized: Boolean = false

    override fun close() {
        if (::skSelf.isInitialized) {
            skSelf.close()
        }
        if (::skRemote.isInitialized) {
            skRemote.close()
        }
        eSelfKey.close()
    }

    /**
     * Returns the next sequence number that will be used.
     *
     * @throws IllegalStateException if the [org.multipaz.mdoc.sessionencryption.SessionEncryption] was constructed
     *   with [insertSequenceNumbers] set to `false`
     */
    val nextSequenceNumber: Int
        get() {
            check(insertSequenceNumbers) {
                "This object was constructed with insertSequenceNumber set to false"
            }
            return nextSequenceNumber_
        }

    private suspend fun ensureInitialized() {
        if (initialized) {
            return
        }
        val sharedSecret = Crypto.keyAgreement(eSelfKey, remotePublicKey)
        val sessionTranscriptBytes = Cbor.encode(Tagged(24, Bstr(encodedSessionTranscript.wrapAsByteStringUnsafe())))
        val salt = sessionTranscriptBytes.withUnsafeByteArray {
            Crypto.digest(Algorithm.SHA256, it)
        }
        val deviceSK: SecretKey
        val readerSK: SecretKey
        try {
            var info = "SKDevice".encodeToByteArray()
            deviceSK = Hkdf.deriveKey(Algorithm.HMAC_SHA256, sharedSecret, salt, info, 32)
            info = "SKReader".encodeToByteArray()
            readerSK = Hkdf.deriveKey(Algorithm.HMAC_SHA256, sharedSecret, salt, info, 32)
        } finally {
            sharedSecret.close()
        }
        if (role == MdocRole.MDOC) {
            skSelf = deviceSK
            skRemote = readerSK
        } else {
            skSelf = readerSK
            skRemote = deviceSK
        }
        initialized = true
    }

    /**
     * Configure whether to send `SessionEstablishment` as the first message. Only an
     * object with the role [MdocRole.MDOC_READER] will want to do this.
     *
     * If set to false the first message to the mdoc will *not* contain `eReaderKey`. This is
     * useful for situations where this key has already been conveyed out-of-band, for example
     * via reverse engagement.
     *
     * The default value for this is `true`.
     *
     * @param sendSessionEstablishment whether to send `SessionEstablishment` as the first message.
     * @throws IllegalStateException if role is [MdocRole.MDOC_READER]
     */
    fun setSendSessionEstablishment(sendSessionEstablishment: Boolean) {
        check(role != MdocRole.MDOC) {
            "Only mdoc readers should be sending sessionEstablishment messages " +
                    " but this object was constructed with role MDOC"
        }
        this.sendSessionEstablishment = sendSessionEstablishment
    }

    /**
     * Configure the encryption and decryption counters.
     *
     * This is useful if the verifier cannot persist the [SessionEncryption] object, for example
     * if used in a Servlet setup.
     *
     * The default value for these counters for a fresh [SessionEncryption] object are both 1.
     *
     * @param decryptedCounter the value to use for the decryption counter.
     * @param encryptedCounter the value to use for the encryption counter.
     * @param nextSequenceNumber the value to use for the next sequence number when [insertSequenceNumbers] is `true`.
     */
    fun setEncryptionCounters(
        decryptedCounter: Int,
        encryptedCounter: Int,
        nextSequenceNumber: Int = this.nextSequenceNumber_,
    ) {
        this.decryptedCounter = decryptedCounter
        this.encryptedCounter = encryptedCounter
        this.nextSequenceNumber_ = nextSequenceNumber
    }

    /**
     * Encrypt a message intended for the remote device.
     *
     * This method returns `SessionEstablishment` CBOR for the first call and
     * `SessionData` CBOR for subsequent calls. These CBOR data structures are
     * defined in ISO 18013-5 9.1.1 Session encryption.
     *
     * @param messagePlaintext if not `null`, the message to encrypt and include
     * in `SessionData`.
     * @param statusCode if set, the status code to include in `SessionData`.
     * @param disconnectNfc if `true`, includes `"disconnectNfc": true` in the message as per ISO/IEC 18013-5
     *   Second Edition clause 9.5.5 and 12.2.4.
     * @return the bytes of the `SessionEstablishment` or `SessionData`
     * CBOR as described above.
     */
    suspend fun encryptMessage(
        messagePlaintext: ByteArray?,
        statusCode: Long?,
        disconnectNfc: Boolean = false
    ): ByteArray {
        var messageCiphertext: ByteArray? = null
        if (messagePlaintext != null) {
            ensureInitialized()
            // The IV and these constants are specified in ISO/IEC 18013-5:2021 clause 9.1.1.5.
            val iv = ByteStringBuilder(12)
            iv.append(0x00000000U)
            val ivIdentifier = if (role == MdocRole.MDOC) 0x00000001U else 0x00000000U
            iv.append(ivIdentifier)
            iv.append(encryptedCounter.toUInt())
            messageCiphertext = Crypto.encrypt(
                Algorithm.A256GCM,
                skSelf,
                iv.toByteString().toByteArray(),
                messagePlaintext
            )
            encryptedCounter += 1
        }

        val messageData = Cbor.encode(buildCborMap {
            if (!sessionEstablishmentSent && sendSessionEstablishment && role == MdocRole.MDOC_READER) {
                val eReaderKey = eSelfPublicKey
                putTaggedEncodedCbor("eReaderKey", Cbor.encode(eReaderKey.toCoseKey().toDataItem()))
                checkNotNull(messageCiphertext) { "Data cannot be empty in initial message" }
            }
            if (messageCiphertext != null) {
                put("data", messageCiphertext.wrapAsByteStringUnsafe())
            }
            if (statusCode != null) {
                put("status", statusCode)
            }
            if (insertSequenceNumbers) {
                put("seq", nextSequenceNumber_)
            }
            if (disconnectNfc) {
                put("disconnectNfc", true)
            }
            nextSequenceNumber_++
        })
        sessionEstablishmentSent = true
        return messageData.toByteArray()
    }

    /**
     * Decrypts a message received from the remote device.
     *
     * This method expects the passed-in data to conform to the `SessionData`
     * CDDL as defined in ISO 18013-5 9.1.1 Session encryption.
     *
     * @param messageData the bytes of the `SessionData` CBOR as described above.
     * @return The decrypted message as data and status.
     * @exception IllegalArgumentException if the passed in data does not conform to the CDDL.
     * @exception IllegalStateException if decryption fails.
     */
    suspend fun decryptMessage(
        messageData: ByteArray
    ): Pair<ByteArray?, Long?> {
        ensureInitialized()
        val map = Cbor.decode(messageData.wrapAsByteStringUnsafe())
        require(!map.hasKey("deviceEngagementBytes")) {
            "Unexpected deviceEngagementBytes in encrypted SessionMessage"
        }
        if (insertSequenceNumbers) {
            val seqDataItem = map.getOrNull("seq")
                ?: throw IllegalArgumentException("Expected seq in SessionData when insertSequenceNumbers is true")
            val seq = seqDataItem.asNumber.toInt()
            require(seq == nextSequenceNumber_) {
                "Expected sequence number $nextSequenceNumber_, got $seq"
            }
            nextSequenceNumber_ += 1
        } else {
            require(!map.hasKey("seq")) {
                "Unexpected seq in SessionData when insertSequenceNumbers is false"
            }
        }
        val dataDataItem = map.getOrNull("data")
        var messageCiphertext: ByteArray? = null
        if (dataDataItem != null) {
            messageCiphertext = dataDataItem.asBstr.toByteArray()
        }
        val statusDataItem = map.getOrNull("status")
        val status = statusDataItem?.asNumber
        var plainText: ByteArray? = null
        if (messageCiphertext != null) {
            val iv = ByteStringBuilder(12)
            iv.append(0x00000000U)
            val ivIdentifier = if (role == MdocRole.MDOC) 0x00000000U else 0x00000001U
            iv.append(ivIdentifier)
            iv.append(decryptedCounter.toUInt())
            plainText = Crypto.decrypt(
                Algorithm.A256GCM,
                skRemote,
                iv.toByteString().toByteArray(),
                messageCiphertext
            )
            decryptedCounter += 1
        }
        return Pair(plainText, status)
    }

    /**
     * The number of messages encrypted with [.encryptMessage].
     */
    val numMessagesEncrypted: Int
        get() = encryptedCounter - 1

    /**
     * The number of messages decrypted with [.decryptMessage].
     */
    val numMessagesDecrypted: Int
        get() = decryptedCounter - 1

    companion object {
        /**
         * Gets the ephemeral reader key in a `SessionEstablishment` message.
         *
         * @param sessionEstablishmentMessage the bytes of a `SessionEstablishment` message.
         * @return the reader key, as an [EReaderKey], which contains both the decoded
         * public key and original encoded bytes.
         */
        fun getEReaderKey(sessionEstablishmentMessage: ByteArray): EReaderKey {
            val map = Cbor.decode(sessionEstablishmentMessage.wrapAsByteStringUnsafe())
            val item = map["eReaderKey"]
            require(item is Tagged && item.tagNumber == Tagged.ENCODED_CBOR) {
                "Expected CBOR tag ${Tagged.ENCODED_CBOR} on eReaderKey"
            }
            val encodedCoseKey = item.taggedItem.asBstr
            val publicKey = Cbor.decode(encodedCoseKey).asCoseKey.ecPublicKey
            return EReaderKey(publicKey, encodedCoseKey)
        }

        /**
         * Encodes the initial unencrypted `SessionMessage` sent by the mdoc to the mdoc reader in
         * Reader QR engagement (`{"deviceEngagementBytes": #6.24(bstr .cbor DeviceEngagement)}`)
         * according to ISO/IEC 18013-5 Second Edition clauses 8.7 and 11.2.4.
         *
         * @param encodedDeviceEngagement the CBOR-encoded `DeviceEngagement` bytes.
         * @return the CBOR-encoded `SessionMessage` bytes.
         */
        fun encodeDeviceEngagementMessage(encodedDeviceEngagement: ByteArray): ByteArray =
            Cbor.encode(
                buildCborMap {
                    putTaggedEncodedCbor("deviceEngagementBytes", encodedDeviceEngagement.wrapAsByteStringUnsafe())
                }
            ).toByteArray()

        /**
         * Extracts the raw CBOR-encoded `DeviceEngagement` bytes (`#6.24(bstr .cbor DeviceEngagement)`)
         * from the initial unencrypted `SessionMessage` sent by the mdoc in Reader QR engagement
         * according to ISO/IEC 18013-5 Second Edition clauses 8.7 and 11.2.4.
         *
         * @param sessionMessage the CBOR-encoded initial `SessionMessage` bytes.
         * @return the exact inner `DeviceEngagement` CBOR byte array.
         * @throws IllegalArgumentException if [sessionMessage] does not conform to an unencrypted
         *   `"deviceEngagementBytes"` `SessionMessage`.
         */
        fun getDeviceEngagementBytes(sessionMessage: ByteArray): ByteArray {
            val map = Cbor.decode(sessionMessage.wrapAsByteStringUnsafe())
            require(map.hasKey("deviceEngagementBytes")) {
                "Expected deviceEngagementBytes in initial Reader QR SessionMessage"
            }
            for (forbiddenKey in listOf("eReaderKey", "data", "status", "seq", "disconnectNfc")) {
                require(!map.hasKey(forbiddenKey)) {
                    "Unexpected $forbiddenKey alongside deviceEngagementBytes in SessionMessage"
                }
            }
            val item = map["deviceEngagementBytes"]
            require(item is Tagged && item.tagNumber == Tagged.ENCODED_CBOR) {
                "Expected CBOR tag ${Tagged.ENCODED_CBOR} on deviceEngagementBytes"
            }
            return item.taggedItem.asBstr.toByteArray()
        }
    }
}

private fun ByteStringBuilder.append(value: UInt) = apply {
    append((value shr 24).and(0xffU).toByte())
    append((value shr 16).and(0xffU).toByte())
    append((value shr 8).and(0xffU).toByte())
    append((value shr 0).and(0xffU).toByte())
}

