package org.multipaz.verification

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.toBase64Url
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.time.Instant

/**
 * [PresentmentRecord] for ISO 18013-5 mdoc presentment.
 *
 * @property response CBOR-encoded `DeviceResponse` as defined in ISO 18013-5.
 * @property sessionTranscript CBOR `SessionTranscript` used for presentment authentication.
 * @property request original ISO 18013 request
 * @property eDeviceKey session encryption key (only required for proximity presentations).
 * @property encryptionInfo encryption info from the Digital Credentials API, only needed for nonce
 *     verification.
 * @property origin the web origin that initiated the presentment request, only needed for nonce
 *     verification.
 */
class Iso18013PresentmentRecord(
    val response: DataItem,
    val sessionTranscript: DataItem,
    val request: DataItem,
    eDeviceKey: EcPrivateKey?,
    val encryptionInfo: ByteString?,
    val origin: String?,
): PresentmentRecord() {
    val eDeviceKey: EcPrivateKey? = eDeviceKey?.duplicate()

    override fun close() {
        eDeviceKey?.close()
    }

    /**
     * Destroys this presentment record by closing the ephemeral device key.
     */
    fun destroy() {
        close()
    }

    override suspend fun verifyNonce(nonce: ByteString) {
        if (encryptionInfo == null) {
            throw InvalidRequestException("encryptionInfo is required for verifyNonce")
        }
        if (origin == null) {
            throw InvalidRequestException("origin is required for verifyNonce")
        }
        val info = Cbor.decode(encryptionInfo)
        if (nonce != info.asArray[1]["nonce"].asBstr) {
            throw InvalidRequestException("Nonce mismatch")
        }
        val dcapiInfo = buildCborArray {
            add(encryptionInfo.withUnsafeByteArray { it.toBase64Url() })
            add(origin)
        }
        val digestedInfo = Cbor.encode(dcapiInfo)
        val infoDigest = digestedInfo.withUnsafeByteArray { Crypto.digest(Algorithm.SHA256, it) }
        if (infoDigest.wrapAsByteStringUnsafe() != sessionTranscript.asArray[2].asArray[1].asBstr) {
            throw InvalidRequestException("Nonce does not match session transcript")
        }
    }

    override suspend fun verify(
        atTime: Instant,
        documentTypeRepository: DocumentTypeRepository?,
        zkSystemRepository: ZkSystemRepository?,
        delegation: DelegationPolicy?
    ): List<VerifiedPresentation> {
        val deviceRequest = DeviceRequest.fromDataItem(request)
        return VerificationUtil.verifyMdocDeviceResponse(
            now = atTime,
            deviceResponse = response,
            sessionTranscript = sessionTranscript,
            eReaderKey = eDeviceKey?.let { AsymmetricKey.anonymous(it) },
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            request = deviceRequest,
            delegation = delegation,
        )
    }

    companion object
}