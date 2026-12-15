import CryptoKit
import UIKit
import Foundation
import Security
import LocalAuthentication
import DeviceCheck
import CoreImage
import CommonCrypto
import IdentityDocumentServices
import AuthenticationServices

@objc public class SwiftBridge : NSObject {
    @objc(sha1:) public class func sha1(data: Data) -> Data {
        let hashed = Insecure.SHA1.hash(data: data)
        return Data(hashed)
    }

    @objc(sha256:) public class func sha256(data: Data) -> Data {
        let hashed = SHA256.hash(data: data)
        return Data(hashed)
    }
    
    @objc(sha384:) public class func sha384(data: Data) -> Data {
        let hashed = SHA384.hash(data: data)
        return Data(hashed)
    }
    
    @objc(sha512:) public class func sha512(data: Data) -> Data {
        let hashed = SHA512.hash(data: data)
        return Data(hashed)
    }

    @objc(sha3_256:) public class func sha3_256(data: Data) -> Data? {
        if #available(iOS 26.0, macOS 26.0, *) {
            let hashed = SHA3_256.hash(data: data)
            return Data(hashed)
        }
        return nil
    }

    @objc(sha3_384:) public class func sha3_384(data: Data) -> Data? {
        if #available(iOS 26.0, macOS 26.0, *) {
            let hashed = SHA3_384.hash(data: data)
            return Data(hashed)
        }
        return nil
    }

    @objc(sha3_512:) public class func sha3_512(data: Data) -> Data? {
        if #available(iOS 26.0, macOS 26.0, *) {
            let hashed = SHA3_512.hash(data: data)
            return Data(hashed)
        }
        return nil
    }

    @objc(hmacSha1: :) public class func hmacSha1(key: Data, data: Data) -> Data {
        var hmac = [UInt8](repeating: 0, count: Int(20))
        data.withUnsafeBytes { messageBytes in
            key.withUnsafeBytes { keyBytes in
                CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1),
                       keyBytes.baseAddress, key.count,
                       messageBytes.baseAddress, data.count,
                       &hmac)
            }
        }
        return Data(hmac)
    }

    @objc(hmacSha256: :) public class func hmacSha256(key: Data, data: Data) -> Data {
        let symmetricKey = SymmetricKey(data: key)
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: symmetricKey)
        return Data(mac)
    }
    
    @objc(hmacSha384: :) public class func hmacSha384(key: Data, data: Data) -> Data {
        let symmetricKey = SymmetricKey(data: key)
        let mac = HMAC<SHA384>.authenticationCode(for: data, using: symmetricKey)
        return Data(mac)
    }
    
    @objc(hmacSha512: :) public class func hmacSha512(key: Data, data: Data) -> Data {
        let symmetricKey = SymmetricKey(data: key)
        let mac = HMAC<SHA512>.authenticationCode(for: data, using: symmetricKey)
        return Data(mac)
    }
    
    @objc(aesGcmEncrypt: : : :) public class func aesGcmEncrypt(key: Data, plainText: Data, nonce: Data, aad: Data?) -> Data? {
        guard (key.count == 16 || key.count == 24 || key.count == 32), nonce.count == 12 else {
            return nil
        }
        let symmetricKey = SymmetricKey(data: key)
        do {
            let gcmNonce = try AES.GCM.Nonce(data: nonce)
            let sealedBox: AES.GCM.SealedBox
            if let aad = aad {
                sealedBox = try AES.GCM.seal(plainText, using: symmetricKey, nonce: gcmNonce, authenticating: aad)
            } else {
                sealedBox = try AES.GCM.seal(plainText, using: symmetricKey, nonce: gcmNonce)
            }
            var ret = sealedBox.ciphertext
            ret.append(sealedBox.tag)
            return ret
        } catch {
            return nil
        }
    }
    
    @objc(aesGcmDecrypt: : : : :) public class func aesGcmDecrypt(key: Data, cipherText: Data, tag: Data, nonce: Data, aad: Data?) -> Data? {
        guard (key.count == 16 || key.count == 24 || key.count == 32), nonce.count == 12, tag.count == 16 else {
            return nil
        }
        let symmetricKey = SymmetricKey(data: key)
        do {
            let gcmNonce = try AES.GCM.Nonce(data: nonce)
            let sealedBox = try AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: cipherText, tag: tag)
            if let aad = aad {
                return try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: aad)
            } else {
                return try AES.GCM.open(sealedBox, using: symmetricKey)
            }
        } catch {
            return nil
        }
    }

    @objc(chaChaPolyEncrypt: : : :) public class func chaChaPolyEncrypt(key: Data, plainText: Data, nonce: Data, aad: Data?) -> Data? {
        guard key.count == 32, nonce.count == 12 else {
            return nil
        }
        let symmetricKey = SymmetricKey(data: key)
        do {
            let polyNonce = try ChaChaPoly.Nonce(data: nonce)
            let sealedBox: ChaChaPoly.SealedBox
            if let aad = aad {
                sealedBox = try ChaChaPoly.seal(plainText, using: symmetricKey, nonce: polyNonce, authenticating: aad)
            } else {
                sealedBox = try ChaChaPoly.seal(plainText, using: symmetricKey, nonce: polyNonce)
            }
            var ret = sealedBox.ciphertext
            ret.append(sealedBox.tag)
            return ret
        } catch {
            return nil
        }
    }

    @objc(chaChaPolyDecrypt: : : : :) public class func chaChaPolyDecrypt(key: Data, cipherText: Data, tag: Data, nonce: Data, aad: Data?) -> Data? {
        guard key.count == 32, nonce.count == 12, tag.count == 16 else {
            return nil
        }
        let symmetricKey = SymmetricKey(data: key)
        do {
            let polyNonce = try ChaChaPoly.Nonce(data: nonce)
            let sealedBox = try ChaChaPoly.SealedBox(nonce: polyNonce, ciphertext: cipherText, tag: tag)
            if let aad = aad {
                return try ChaChaPoly.open(sealedBox, using: symmetricKey, authenticating: aad)
            } else {
                return try ChaChaPoly.open(sealedBox, using: symmetricKey)
            }
        } catch {
            return nil
        }
    }

    @objc(aesCbcEncrypt: : :) public class func aesCbcEncrypt(key: Data, plainText: Data, iv: Data) -> Data? {
        guard (key.count == 16 || key.count == 24 || key.count == 32), iv.count == kCCBlockSizeAES128 else {
            return nil
        }
        var outLength: Int = 0
        let bufferSize = plainText.count + kCCBlockSizeAES128
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        var status: CCCryptorStatus = CCCryptorStatus(kCCSuccess)
        key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                plainText.withUnsafeBytes { dataBytes in
                    status = CCCrypt(CCOperation(kCCEncrypt),
                                     CCAlgorithm(kCCAlgorithmAES),
                                     CCOptions(kCCOptionPKCS7Padding),
                                     keyBytes.baseAddress, key.count,
                                     ivBytes.baseAddress,
                                     dataBytes.baseAddress, plainText.count,
                                     &buffer, bufferSize,
                                     &outLength)
                }
            }
        }
        guard status == kCCSuccess else {
            return nil
        }
        return Data(buffer.prefix(outLength))
    }

    @objc(aesCbcDecrypt: : :) public class func aesCbcDecrypt(key: Data, cipherText: Data, iv: Data) -> Data? {
        guard (key.count == 16 || key.count == 24 || key.count == 32),
              iv.count == kCCBlockSizeAES128,
              cipherText.count >= kCCBlockSizeAES128,
              cipherText.count % kCCBlockSizeAES128 == 0 else {
            return nil
        }
        var outLength: Int = 0
        let bufferSize = cipherText.count
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        var status: CCCryptorStatus = CCCryptorStatus(kCCSuccess)
        key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                cipherText.withUnsafeBytes { dataBytes in
                    status = CCCrypt(CCOperation(kCCDecrypt),
                                     CCAlgorithm(kCCAlgorithmAES),
                                     CCOptions(kCCOptionPKCS7Padding),
                                     keyBytes.baseAddress, key.count,
                                     ivBytes.baseAddress,
                                     dataBytes.baseAddress, cipherText.count,
                                     &buffer, bufferSize,
                                     &outLength)
                }
            }
        }
        guard status == kCCSuccess, outLength < cipherText.count, outLength >= cipherText.count - kCCBlockSizeAES128 else {
            return nil
        }
        return Data(buffer.prefix(outLength))
    }
    
    static let CURVE_P256 = 1
    static let CURVE_P384 = 2
    static let CURVE_P521 = 3
    static let CURVE_X25519 = 4
    
    @objc(createEcPrivateKey:) public class func createEcPrivateKey(curve: Int) -> Array<Data> {
        switch (curve) {
        case CURVE_P256:
            let key = P256.Signing.PrivateKey.init(compactRepresentable: false)
            return [Data(key.rawRepresentation), Data(key.publicKey.rawRepresentation)]
        case CURVE_P384:
            let key = P384.Signing.PrivateKey.init(compactRepresentable: false)
            return [Data(key.rawRepresentation), Data(key.publicKey.rawRepresentation)]
        case CURVE_P521:
            let key = P521.Signing.PrivateKey.init(compactRepresentable: false)
            return [Data(key.rawRepresentation), Data(key.publicKey.rawRepresentation)]
        case CURVE_X25519:
            let key = Curve25519.KeyAgreement.PrivateKey()
            return [Data(key.rawRepresentation), Data(key.publicKey.rawRepresentation)]
        default:
            return []
        }
    }

    @objc(ecPrivateKeyFromScalar: :) public class func ecPrivateKeyFromScalar(curve: Int, scalar: Data) -> Data? {
        switch (curve) {
        case CURVE_P256:
            guard let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: scalar) else {
                return nil
            }
            return Data(key.publicKey.rawRepresentation)
        case CURVE_P384:
            guard let key = try? P384.KeyAgreement.PrivateKey(rawRepresentation: scalar) else {
                return nil
            }
            return Data(key.publicKey.rawRepresentation)
        case CURVE_P521:
            guard let key = try? P521.KeyAgreement.PrivateKey(rawRepresentation: scalar) else {
                return nil
            }
            return Data(key.publicKey.rawRepresentation)
        case CURVE_X25519:
            guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: scalar) else {
                return nil
            }
            return Data(key.publicKey.rawRepresentation)
        default:
            return nil
        }
    }
    
    static let ACCESS_CONTROL_DEVICE_PASSCODE = 1
    static let ACCESS_CONTROL_BIOMETRY_CURRENT_SET = 2
    static let ACCESS_CONTROL_BIOMETRY_ANY = 4
    static let ACCESS_CONTROL_USER_PRESENCE = 8
    
    private class func createAccessControl(accessControlCreateFlags: Int) -> SecAccessControl? {
        var flags = SecAccessControlCreateFlags([.privateKeyUsage])
        if (accessControlCreateFlags & ACCESS_CONTROL_DEVICE_PASSCODE != 0) {
            flags.insert(.devicePasscode)
        }
        if (accessControlCreateFlags & ACCESS_CONTROL_BIOMETRY_CURRENT_SET != 0) {
            flags.insert(.biometryCurrentSet)
        }
        if (accessControlCreateFlags & ACCESS_CONTROL_BIOMETRY_ANY != 0) {
            flags.insert(.biometryAny)
        }
        if (accessControlCreateFlags & ACCESS_CONTROL_USER_PRESENCE != 0) {
            flags.insert(.userPresence)
        }
        
        var error: Unmanaged<CFError>?
        return SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            flags,
            &error
        )
    }

    @objc(secureEnclaveCreateEcPrivateKey: :) public class func secureEnclaveCreateEcPrivateKey(isForKeyAgreement: Bool, accessControlCreateFlags: Int) -> Array<Data> {
        let authContext = LAContext()
        guard let accessControl = createAccessControl(accessControlCreateFlags: accessControlCreateFlags) else {
            return []
        }
        
        if (!isForKeyAgreement) {
            guard let key = try? SecureEnclave.P256.Signing.PrivateKey.init(
                accessControl: accessControl,
                authenticationContext: authContext
            ) else {
                return []
            }
            return [key.dataRepresentation, Data(key.publicKey.rawRepresentation)]
        } else {
            guard let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey.init(
                accessControl: accessControl,
                authenticationContext: authContext
            ) else {
                return []
            }
            return [key.dataRepresentation, Data(key.publicKey.rawRepresentation)]
        }
    }
    
    @objc(secureEnclaveEcSign: : :) public class func secureEnclaveEcSign(
        keyBlob: Data, dataToSign: Data, authContext: LAContext?) -> Data? {
        do {
            let key = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: keyBlob,
                authenticationContext: authContext)
            let signature = try key.signature(for: dataToSign)
            return Data(signature.rawRepresentation)
        } catch {
            return nil
        }
    }
    
    @objc(secureEnclaveEcKeyAgreement: : :) public class func secureEnclaveEcKeyAgreement(
        keyBlob: Data, otherPublicKeyRepresentation: Data, authContext: LAContext?) -> Data? {
        do {
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: keyBlob,
                authenticationContext: authContext)
            let otherKey = try P256.KeyAgreement.PublicKey(rawRepresentation: otherPublicKeyRepresentation)
            let sharedSecret = try key.sharedSecretFromKeyAgreement(with: otherKey)
            return sharedSecret.withUnsafeBytes { return Data(Array($0)) }
        } catch {
            return nil
        }
    }

    @objc(secureEnclaveCreateMlDsaPrivateKey: :) public class func secureEnclaveCreateMlDsaPrivateKey(
        algorithm: String, accessControlCreateFlags: Int) -> Array<Data> {
        if #available(iOS 26.0, macOS 26.0, *) {
            let authContext = LAContext()
            guard let accessControl = createAccessControl(accessControlCreateFlags: accessControlCreateFlags) else {
                return []
            }
            if algorithm == "ML-DSA-65" {
                guard let key = try? SecureEnclave.MLDSA65.PrivateKey(
                    accessControl: accessControl,
                    authenticationContext: authContext
                ) else {
                    return []
                }
                return [key.dataRepresentation, key.publicKey.rawRepresentation]
            } else if algorithm == "ML-DSA-87" {
                guard let key = try? SecureEnclave.MLDSA87.PrivateKey(
                    accessControl: accessControl,
                    authenticationContext: authContext
                ) else {
                    return []
                }
                return [key.dataRepresentation, key.publicKey.rawRepresentation]
            }
        }
        return []
    }

    @objc(secureEnclaveMlDsaSign: : : :) public class func secureEnclaveMlDsaSign(
        algorithm: String, keyBlob: Data, dataToSign: Data, authContext: LAContext?) -> Data? {
        return secureEnclaveMlDsaSignWithContext(
            algorithm: algorithm,
            keyBlob: keyBlob,
            dataToSign: dataToSign,
            context: Data(),
            authContext: authContext
        )
    }

    @objc(secureEnclaveMlDsaSignWithContext:::::) public class func secureEnclaveMlDsaSignWithContext(
        algorithm: String, keyBlob: Data, dataToSign: Data, context: Data, authContext: LAContext?) -> Data? {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-DSA-65" {
                guard let key = try? SecureEnclave.MLDSA65.PrivateKey(
                    dataRepresentation: keyBlob,
                    authenticationContext: authContext
                ) else {
                    return nil
                }
                if context.isEmpty {
                    return try? key.signature(for: dataToSign)
                } else {
                    return try? key.signature(for: dataToSign, context: context)
                }
            } else if algorithm == "ML-DSA-87" {
                guard let key = try? SecureEnclave.MLDSA87.PrivateKey(
                    dataRepresentation: keyBlob,
                    authenticationContext: authContext
                ) else {
                    return nil
                }
                if context.isEmpty {
                    return try? key.signature(for: dataToSign)
                } else {
                    return try? key.signature(for: dataToSign, context: context)
                }
            }
        }
        return nil
    }

    @objc(secureEnclaveCreateMlKemPrivateKey: :) public class func secureEnclaveCreateMlKemPrivateKey(
        algorithm: String, accessControlCreateFlags: Int) -> Array<Data> {
        if #available(iOS 26.0, macOS 26.0, *) {
            let authContext = LAContext()
            guard let accessControl = createAccessControl(accessControlCreateFlags: accessControlCreateFlags) else {
                return []
            }
            if algorithm == "ML-KEM-768" {
                guard let key = try? SecureEnclave.MLKEM768.PrivateKey(
                    accessControl: accessControl,
                    authenticationContext: authContext
                ) else {
                    return []
                }
                return [key.dataRepresentation, key.publicKey.rawRepresentation]
            } else if algorithm == "ML-KEM-1024" {
                guard let key = try? SecureEnclave.MLKEM1024.PrivateKey(
                    accessControl: accessControl,
                    authenticationContext: authContext
                ) else {
                    return []
                }
                return [key.dataRepresentation, key.publicKey.rawRepresentation]
            }
        }
        return []
    }

    @objc(secureEnclaveMlKemDecapsulate: : : :) public class func secureEnclaveMlKemDecapsulate(
        algorithm: String, keyBlob: Data, ciphertext: Data, authContext: LAContext?) -> Data? {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-KEM-768" {
                guard let key = try? SecureEnclave.MLKEM768.PrivateKey(
                    dataRepresentation: keyBlob,
                    authenticationContext: authContext
                ),
                let sharedSecret = try? key.decapsulate(ciphertext) else {
                    return nil
                }
                return sharedSecret.withUnsafeBytes { Data($0) }
            } else if algorithm == "ML-KEM-1024" {
                guard let key = try? SecureEnclave.MLKEM1024.PrivateKey(
                    dataRepresentation: keyBlob,
                    authenticationContext: authContext
                ),
                let sharedSecret = try? key.decapsulate(ciphertext) else {
                    return nil
                }
                return sharedSecret.withUnsafeBytes { Data($0) }
            }
        }
        return nil
    }

    @objc(secureEnclaveIsPqcSupported) public class func secureEnclaveIsPqcSupported() -> Bool {
        if #available(iOS 26.0, macOS 26.0, *) {
            return true
        }
        return false
    }

    @objc(ecSign: : : :) public class func ecSign(
        privateKeyCurve: Int,
        privateKeyRepresentation: Data,
        digestAlgorithm: String,
        dataToSign: Data
    ) -> Data? {
        do {
            switch (privateKeyCurve) {
            case CURVE_P256:
                let key = try P256.Signing.PrivateKey(rawRepresentation: privateKeyRepresentation)
                let signature: P256.Signing.ECDSASignature
                switch digestAlgorithm {
                case "SHA256":
                    signature = try key.signature(for: SHA256.hash(data: dataToSign))
                case "SHA384":
                    signature = try key.signature(for: SHA384.hash(data: dataToSign))
                case "SHA512":
                    signature = try key.signature(for: SHA512.hash(data: dataToSign))
                default:
                    return nil
                }
                return Data(signature.rawRepresentation)
            case CURVE_P384:
                let key = try P384.Signing.PrivateKey(rawRepresentation: privateKeyRepresentation)
                let signature: P384.Signing.ECDSASignature
                switch digestAlgorithm {
                case "SHA256":
                    signature = try key.signature(for: SHA256.hash(data: dataToSign))
                case "SHA384":
                    signature = try key.signature(for: SHA384.hash(data: dataToSign))
                case "SHA512":
                    signature = try key.signature(for: SHA512.hash(data: dataToSign))
                default:
                    return nil
                }
                return Data(signature.rawRepresentation)
            case CURVE_P521:
                let key = try P521.Signing.PrivateKey(rawRepresentation: privateKeyRepresentation)
                let signature: P521.Signing.ECDSASignature
                switch digestAlgorithm {
                case "SHA256":
                    signature = try key.signature(for: SHA256.hash(data: dataToSign))
                case "SHA384":
                    signature = try key.signature(for: SHA384.hash(data: dataToSign))
                case "SHA512":
                    signature = try key.signature(for: SHA512.hash(data: dataToSign))
                default:
                    return nil
                }
                return Data(signature.rawRepresentation)
            default:
                return nil
            }
        } catch {
            return nil
        }
    }

    @objc(ecVerifySignature: : : : :) public class func ecVerifySignature(
        publicKeyCurve: Int,
        publicKeyRepresentation: Data,
        digestAlgorithm: String,
        dataThatWasSigned: Data,
        signature: Data
    ) -> Bool {
        do {
            switch (publicKeyCurve) {
            case CURVE_P256:
                let key = try P256.Signing.PublicKey(rawRepresentation: publicKeyRepresentation)
                let ecdsaSignature = try P256.Signing.ECDSASignature(rawRepresentation: signature)
                switch digestAlgorithm {
                case "SHA256":
                    return key.isValidSignature(ecdsaSignature, for: SHA256.hash(data: dataThatWasSigned))
                case "SHA384":
                    return key.isValidSignature(ecdsaSignature, for: SHA384.hash(data: dataThatWasSigned))
                case "SHA512":
                    return key.isValidSignature(ecdsaSignature, for: SHA512.hash(data: dataThatWasSigned))
                default:
                    return false
                }
            case CURVE_P384:
                let key = try P384.Signing.PublicKey(rawRepresentation: publicKeyRepresentation)
                let ecdsaSignature = try P384.Signing.ECDSASignature(rawRepresentation: signature)
                switch digestAlgorithm {
                case "SHA256":
                    return key.isValidSignature(ecdsaSignature, for: SHA256.hash(data: dataThatWasSigned))
                case "SHA384":
                    return key.isValidSignature(ecdsaSignature, for: SHA384.hash(data: dataThatWasSigned))
                case "SHA512":
                    return key.isValidSignature(ecdsaSignature, for: SHA512.hash(data: dataThatWasSigned))
                default:
                    return false
                }
            case CURVE_P521:
                let key = try P521.Signing.PublicKey(rawRepresentation: publicKeyRepresentation)
                let ecdsaSignature = try P521.Signing.ECDSASignature(rawRepresentation: signature)
                switch digestAlgorithm {
                case "SHA256":
                    return key.isValidSignature(ecdsaSignature, for: SHA256.hash(data: dataThatWasSigned))
                case "SHA384":
                    return key.isValidSignature(ecdsaSignature, for: SHA384.hash(data: dataThatWasSigned))
                case "SHA512":
                    return key.isValidSignature(ecdsaSignature, for: SHA512.hash(data: dataThatWasSigned))
                default:
                    return false
                }
            default:
                return false
            }
        } catch {
            return false
        }
    }

    @objc(ecKeyAgreement: : :) public class func ecKeyAgreement(privateKeyCurve: Int, privateKeyRepresentation: Data, otherPublicKeyRepresentation: Data) -> Data? {
        do {
            switch (privateKeyCurve) {
            case CURVE_P256:
                let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKeyRepresentation)
                let otherKey = try P256.KeyAgreement.PublicKey(rawRepresentation: otherPublicKeyRepresentation)
                let sharedSecret = try key.sharedSecretFromKeyAgreement(with: otherKey)
                return sharedSecret.withUnsafeBytes { return Data(Array($0)) }
            case CURVE_P384:
                let key = try P384.KeyAgreement.PrivateKey(rawRepresentation: privateKeyRepresentation)
                let otherKey = try P384.KeyAgreement.PublicKey(rawRepresentation: otherPublicKeyRepresentation)
                let sharedSecret = try key.sharedSecretFromKeyAgreement(with: otherKey)
                return sharedSecret.withUnsafeBytes { return Data(Array($0)) }
            case CURVE_P521:
                let key = try P521.KeyAgreement.PrivateKey(rawRepresentation: privateKeyRepresentation)
                let otherKey = try P521.KeyAgreement.PublicKey(rawRepresentation: otherPublicKeyRepresentation)
                let sharedSecret = try key.sharedSecretFromKeyAgreement(with: otherKey)
                return sharedSecret.withUnsafeBytes { return Data(Array($0)) }
            case CURVE_X25519:
                let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKeyRepresentation)
                let otherKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: otherPublicKeyRepresentation)
                let sharedSecret = try key.sharedSecretFromKeyAgreement(with: otherKey)
                return sharedSecret.withUnsafeBytes { return Data(Array($0)) }
            default:
                return nil
            }
        } catch {
            return nil
        }
    }

    @objc(rsaCreatePrivateKey:) public class func rsaCreatePrivateKey(keySizeBits: Int) -> Array<Data> {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: keySizeBits
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            return []
        }
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            return []
        }
        guard let privData = SecKeyCopyExternalRepresentation(privateKey, &error) as Data?,
              let pubData = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            return []
        }
        return [privData, pubData]
    }

    @objc(rsaSign: : :) public class func rsaSign(
        privateKeyPkcs1: Data,
        algorithm: String,
        dataToSign: Data
    ) -> Data? {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateWithData(privateKeyPkcs1 as CFData, attributes as CFDictionary, &error) else {
            return nil
        }
        let secKeyAlgorithm: SecKeyAlgorithm
        switch algorithm {
        case "RS256":
            secKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
        case "RS384":
            secKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA384
        case "RS512":
            secKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA512
        case "PS256":
            secKeyAlgorithm = .rsaSignatureMessagePSSSHA256
        case "PS384":
            secKeyAlgorithm = .rsaSignatureMessagePSSSHA384
        case "PS512":
            secKeyAlgorithm = .rsaSignatureMessagePSSSHA512
        default:
            return nil
        }
        guard SecKeyIsAlgorithmSupported(privateKey, .sign, secKeyAlgorithm) else {
            return nil
        }
        guard let signature = SecKeyCreateSignature(privateKey, secKeyAlgorithm, dataToSign as CFData, &error) else {
            return nil
        }
        return signature as Data
    }

    @objc(rsaVerifySignature: : : :) public class func rsaVerifySignature(
        publicKeyPkcs1: Data,
        algorithm: String,
        dataThatWasSigned: Data,
        signature: Data
    ) -> Bool {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic
        ]
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCreateWithData(publicKeyPkcs1 as CFData, attributes as CFDictionary, &error) else {
            return false
        }
        let secKeyAlgorithm: SecKeyAlgorithm
        switch algorithm {
        case "RS256":
            secKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
        case "RS384":
            secKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA384
        case "RS512":
            secKeyAlgorithm = .rsaSignatureMessagePKCS1v15SHA512
        case "PS256":
            secKeyAlgorithm = .rsaSignatureMessagePSSSHA256
        case "PS384":
            secKeyAlgorithm = .rsaSignatureMessagePSSSHA384
        case "PS512":
            secKeyAlgorithm = .rsaSignatureMessagePSSSHA512
        default:
            return false
        }
        guard SecKeyIsAlgorithmSupported(publicKey, .verify, secKeyAlgorithm) else {
            return false
        }
        return SecKeyVerifySignature(publicKey, secKeyAlgorithm, dataThatWasSigned as CFData, signature as CFData, &error)
    }

    @objc(x509CertGetKey:) public class func x509CertGetKey(encodedX509Cert: Data) -> Data? {
        guard let certificate = SecCertificateCreateWithData(nil, encodedX509Cert as CFData),
              let key = SecCertificateCopyKey(certificate) else {
            return nil
        }
        let data = SecKeyCopyExternalRepresentation(key, nil)
        return data as Data?
    }

    @objc(mldsaCreatePrivateKey:) public class func mldsaCreatePrivateKey(algorithm: String) -> Array<Data> {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-DSA-65" {
                if let key = try? MLDSA65.PrivateKey() {
                    return [key.seedRepresentation, key.publicKey.rawRepresentation]
                }
            } else if algorithm == "ML-DSA-87" {
                if let key = try? MLDSA87.PrivateKey() {
                    return [key.seedRepresentation, key.publicKey.rawRepresentation]
                }
            }
        }
        return []
    }

    @objc(mldsaSign::::) public class func mldsaSign(algorithm: String, seed: Data, pubKey: Data, message: Data) -> Data? {
        return mldsaSignWithContext(algorithm: algorithm, seed: seed, pubKey: pubKey, message: message, context: Data())
    }

    @objc(mldsaSignWithContext:::::) public class func mldsaSignWithContext(algorithm: String, seed: Data, pubKey: Data, message: Data, context: Data) -> Data? {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-DSA-65" {
                if let pub = try? MLDSA65.PublicKey(rawRepresentation: pubKey),
                   let priv = try? MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: pub) {
                    if context.isEmpty {
                        return try? priv.signature(for: message)
                    } else {
                        return try? priv.signature(for: message, context: context)
                    }
                }
            } else if algorithm == "ML-DSA-87" {
                if let pub = try? MLDSA87.PublicKey(rawRepresentation: pubKey),
                   let priv = try? MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: pub) {
                    if context.isEmpty {
                        return try? priv.signature(for: message)
                    } else {
                        return try? priv.signature(for: message, context: context)
                    }
                }
            }
        }
        return nil
    }

    @objc(mldsaVerifySignature::::) public class func mldsaVerifySignature(algorithm: String, pubKey: Data, message: Data, signature: Data) -> Bool {
        return mldsaVerifySignatureWithContext(algorithm: algorithm, pubKey: pubKey, message: message, signature: signature, context: Data())
    }

    @objc(mldsaVerifySignatureWithContext:::::) public class func mldsaVerifySignatureWithContext(algorithm: String, pubKey: Data, message: Data, signature: Data, context: Data) -> Bool {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-DSA-65" {
                if let pub = try? MLDSA65.PublicKey(rawRepresentation: pubKey) {
                    if context.isEmpty {
                        return pub.isValidSignature(signature, for: message)
                    } else {
                        return pub.isValidSignature(signature, for: message, context: context)
                    }
                }
            } else if algorithm == "ML-DSA-87" {
                if let pub = try? MLDSA87.PublicKey(rawRepresentation: pubKey) {
                    if context.isEmpty {
                        return pub.isValidSignature(signature, for: message)
                    } else {
                        return pub.isValidSignature(signature, for: message, context: context)
                    }
                }
            }
        }
        return false
    }

    @objc(mlkemCreatePrivateKey:) public class func mlkemCreatePrivateKey(algorithm: String) -> Array<Data> {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-KEM-768" {
                if let key = try? MLKEM768.PrivateKey() {
                    return [key.seedRepresentation, key.publicKey.rawRepresentation]
                }
            } else if algorithm == "ML-KEM-1024" {
                if let key = try? MLKEM1024.PrivateKey() {
                    return [key.seedRepresentation, key.publicKey.rawRepresentation]
                }
            }
        }
        return []
    }

    @objc(mlkemPrivateKeyFromSeed::) public class func mlkemPrivateKeyFromSeed(algorithm: String, seed: Data) -> Data? {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-KEM-768" {
                if let key = try? MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil) {
                    return key.publicKey.rawRepresentation
                }
            } else if algorithm == "ML-KEM-1024" {
                if let key = try? MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil) {
                    return key.publicKey.rawRepresentation
                }
            }
        }
        return nil
    }

    @objc(mlkemEncapsulate::) public class func mlkemEncapsulate(algorithm: String, pubKey: Data) -> Array<Data>? {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-KEM-768" {
                if let pub = try? MLKEM768.PublicKey(rawRepresentation: pubKey),
                   let res = try? pub.encapsulate() {
                    let secretData = res.sharedSecret.withUnsafeBytes { Data($0) }
                    return [secretData, res.encapsulated]
                }
            } else if algorithm == "ML-KEM-1024" {
                if let pub = try? MLKEM1024.PublicKey(rawRepresentation: pubKey),
                   let res = try? pub.encapsulate() {
                    let secretData = res.sharedSecret.withUnsafeBytes { Data($0) }
                    return [secretData, res.encapsulated]
                }
            }
        }
        return nil
    }

    @objc(mlkemDecapsulate::::) public class func mlkemDecapsulate(algorithm: String, seed: Data, pubKey: Data, ciphertext: Data) -> Data? {
        if #available(iOS 26.0, macOS 26.0, *) {
            if algorithm == "ML-KEM-768" {
                if let pub = try? MLKEM768.PublicKey(rawRepresentation: pubKey),
                   let priv = try? MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: pub),
                   let secret = try? priv.decapsulate(ciphertext) {
                    return secret.withUnsafeBytes { Data($0) }
                }
            } else if algorithm == "ML-KEM-1024" {
                if let pub = try? MLKEM1024.PublicKey(rawRepresentation: pubKey),
                   let priv = try? MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: pub),
                   let secret = try? priv.decapsulate(ciphertext) {
                    return secret.withUnsafeBytes { Data($0) }
                }
            }
        }
        return nil
    }
    
    @objc(generateDeviceAttestation::) public class func generateDeviceAttestation(
        dataHash: Data,
        completionHandler: @escaping (String?, Data?, Error?) -> Void
    ) -> Void {
        let attestService = DCAppAttestService.shared
        guard attestService.isSupported == true else {
            completionHandler(nil, nil, NSError(domain: "org.multipaz", code: 1, userInfo: [
                "message": "This device does not support attestation"
            ]))
            return
        }
        
        guard dataHash.count == 32 else {
            print("Invalid dataHash size")
            completionHandler(nil, nil, NSError(domain: "org.multipaz", code: 2, userInfo: [
                "message": "dataHash length must be 32 bytes"
            ]))
            return
        }
        
        attestService.generateKey { keyId, err in
            guard err == nil, let keyId = keyId else {
                completionHandler(nil, nil, err ?? NSError(domain: "org.multipaz", code: 3, userInfo: [
                    "message": "Missing keyId from DCAppAttestService"
                ]))
                return
            }

            attestService.attestKey(keyId, clientDataHash: dataHash) { attestation, err in
                guard err == nil else {
                    completionHandler(nil, nil, err)
                    return
                }
                completionHandler(keyId, attestation, nil)
            }
        }
    }
    
    @objc(generateDeviceAssertion:::) public class func generateDeviceAssertion(
        keyId: String,
        dataHash: Data,
        completionHandler: @escaping (Data?, Error?) -> Void
    ) -> Void {
        DCAppAttestService.shared.generateAssertion(
            keyId,
            clientDataHash: dataHash,
            completionHandler: completionHandler
        )
    }

    @objc(verifySignature::::) public class func verifySignature(
        encodedCertificate: Data,
        message: Data,
        signatureAlgorithmOid: String,
        signature: Data
    ) -> Error? {
        guard let certificate = SecCertificateCreateWithData(nil, encodedCertificate as CFData) else {
            return NSError(domain: "org.multipaz", code: 2, userInfo: [
                "message": "error parsing certificate"
            ])
        }
        guard let key = SecCertificateCopyKey(certificate) else {
            return NSError(domain: "org.multipaz", code: 2, userInfo: [
                "message": "error extracting certificate key"
            ])
        }
        // TODO: add mappings for more signature algorithms
        var algorithm: SecKeyAlgorithm
        switch (signatureAlgorithmOid) {
        case "1.2.840.10045.4.3.2":
            algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256
        case "1.2.840.10045.4.3.3":
            algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA384
        case "1.2.840.10045.4.3.4":
            algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA512
        case "1.2.840.113549.1.1.11":
            algorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
        case "1.2.840.113549.1.1.12":
            algorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA384
        case "1.2.840.113549.1.1.13":
            algorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA512
        default:
            return NSError(domain: "org.multipaz", code: 2, userInfo: [
                "message": "unknown signature algorithm: " + signatureAlgorithmOid
            ])
        }
        var error: Unmanaged<CFError>? = nil
        guard SecKeyVerifySignature(key, algorithm, message as CFData, signature as CFData, &error) else {
            return error?.takeRetainedValue() as Error? ?? NSError(domain: "org.multipaz", code: 2, userInfo: [
                "message": "signature verification failed"
            ])
        }
        return nil
    }

    @objc(generateQrCode:) public class func generateQrCode(url: String) -> UIImage? {
        let data = url.data(using: String.Encoding.ascii)
        if let filter = CIFilter(name: "CIQRCodeGenerator") {
            filter.setValue(data, forKey: "inputMessage")
            let scalingFactor = 4.0
            let transform = CGAffineTransform(scaleX: scalingFactor, y: scalingFactor)
            if let output = filter.outputImage?.transformed(by: transform) {
                // iOS QR Code generator doesn't add the proper Quiet Zone so we need
                // to do this ourselves. Add four modules as required by the standard.
                //
                let quietZonePadding = 4*scalingFactor
                let context = CIContext()
                guard let cgImage = context.createCGImage(
                    output,
                    from: CGRect(
                        x: -quietZonePadding,
                        y: -quietZonePadding,
                        width: output.extent.width + 2*quietZonePadding,
                        height: output.extent.height + 2*quietZonePadding
                    )
                ) else {
                    return nil
                }
                return UIImage(cgImage: cgImage)
            }
        }
        return nil
    }

@objc public class DocRegInfo: NSObject {
    @objc public let documentIdentifier: String
    @objc public let credentialFormat: String
    @objc public let documentTypes: [String]
    @objc public let supportedAuthorityKeyIdentifiers: [Data]
    @objc public let supportedIssuerAuthorityKeyIdentifiers: [Data]
    @objc public let invalidationDate: Date?

    @objc public init(
        documentIdentifier: String,
        credentialFormat: String,
        documentTypes: [String],
        supportedAuthorityKeyIdentifiers: [Data],
        supportedIssuerAuthorityKeyIdentifiers: [Data],
        invalidationDate: Date?
    ) {
        self.documentIdentifier = documentIdentifier
        self.credentialFormat = credentialFormat
        self.documentTypes = documentTypes
        self.supportedAuthorityKeyIdentifiers = supportedAuthorityKeyIdentifiers
        self.supportedIssuerAuthorityKeyIdentifiers = supportedIssuerAuthorityKeyIdentifiers
        self.invalidationDate = invalidationDate
    }
}

    @objc(docRegIsOpenID4VPSupported) public class func docRegIsOpenID4VPSupported() -> Bool {
#if compiler(>=6.4)
        if #available(iOS 27.3, *) {
            return true
        }
#endif
        return false
    }

    @objc(docRegAdd::::::) public class func docRegAdd(
        documentIdentifier: String,
        documentType: String,
        supportedAuthorityKeyIdentifiers: [Data],
        supportedIssuerAuthorityKeyIdentifiers: [Data],
        invalidationDate: Date?
    ) async throws -> Bool {
#if compiler(>=6.4)
        if #available(iOS 27.0, *) {
            let store = IdentityDocumentProviderRegistrationStore()
            let registration = MobileDocumentRegistration(
                mobileDocumentType: documentType,
                supportedIssuerKeyIdentifiers: supportedIssuerAuthorityKeyIdentifiers,
                supportedAuthorityKeyIdentifiers: supportedAuthorityKeyIdentifiers,
                documentIdentifier: documentIdentifier,
                invalidationDate: invalidationDate
            )
            try await store.addRegistration(registration)
            return true
        }
#endif
        if #available(iOS 26.0, *) {
            let store = IdentityDocumentProviderRegistrationStore()
            let registration = MobileDocumentRegistration(
                mobileDocumentType: documentType,
                supportedAuthorityKeyIdentifiers: supportedAuthorityKeyIdentifiers,
                documentIdentifier: documentIdentifier,
                invalidationDate: invalidationDate
            )
            try await store.addRegistration(registration)
            return true
        }
        return false
    }

    @objc(docRegAddVerifiableCredential::::::) public class func docRegAddVerifiableCredential(
        documentIdentifier: String,
        verifiableCredentialTypes: [String],
        supportedAuthorityKeyIdentifiers: [Data],
        supportedIssuerAuthorityKeyIdentifiers: [Data],
        invalidationDate: Date?
    ) async throws -> Bool {
#if compiler(>=6.4)
        if #available(iOS 27.3, *) {
            let store = IdentityDocumentProviderRegistrationStore()
            let registration = VerifiableCredentialRegistration(
                verifiableCredentialTypes: verifiableCredentialTypes,
                supportedIssuerKeyIdentifiers: supportedIssuerAuthorityKeyIdentifiers,
                supportedAuthorityKeyIdentifiers: supportedAuthorityKeyIdentifiers,
                documentIdentifier: documentIdentifier,
                invalidationDate: invalidationDate
            )
            try await store.addRegistration(registration)
            return true
        }
#endif
        return false
    }

    @objc(docRegRemoveAll:) public class func docRegRemoveAll() async throws -> Int {
        if #available(iOS 26.0, *) {
            var numRemoved = 0
            let store = IdentityDocumentProviderRegistrationStore()
            let registrations = try await store.registrations
            for registration in registrations {
                try await store.removeRegistration(forDocumentIdentifier: registration.documentIdentifier)
                numRemoved += 1
            }
            return numRemoved
        }
        return 0
    }

    @objc(docRegGetAll:) public class func docRegGetAll() async throws -> [DocRegInfo] {
        if #available(iOS 26.0, *) {
            let store = IdentityDocumentProviderRegistrationStore()
            let registrations = try await store.registrations
            var ret: [DocRegInfo] = []
            for registration in registrations {
                if let mobileDocReg = registration as? MobileDocumentRegistration {
                    let issuerKeyIds: [Data]
#if compiler(>=6.4)
                    if #available(iOS 27.0, *) {
                        issuerKeyIds = mobileDocReg.supportedIssuerKeyIdentifiers
                    } else {
                        issuerKeyIds = []
                    }
#else
                    issuerKeyIds = []
#endif
                    ret.append(DocRegInfo(
                        documentIdentifier: mobileDocReg.documentIdentifier,
                        credentialFormat: "mso_mdoc",
                        documentTypes: [mobileDocReg.mobileDocumentType],
                        supportedAuthorityKeyIdentifiers: mobileDocReg.supportedAuthorityKeyIdentifiers,
                        supportedIssuerAuthorityKeyIdentifiers: issuerKeyIds,
                        invalidationDate: mobileDocReg.invalidationDate
                    ))
                }
#if compiler(>=6.4)
                if #available(iOS 27.3, *), let vcReg = registration as? VerifiableCredentialRegistration {
                    ret.append(DocRegInfo(
                        documentIdentifier: vcReg.documentIdentifier,
                        credentialFormat: "dc+sd-jwt",
                        documentTypes: vcReg.verifiableCredentialTypes,
                        supportedAuthorityKeyIdentifiers: vcReg.supportedAuthorityKeyIdentifiers,
                        supportedIssuerAuthorityKeyIdentifiers: vcReg.supportedIssuerKeyIdentifiers,
                        invalidationDate: vcReg.invalidationDate
                    ))
                }
#endif
            }
            return ret
        }
        return []
    }

    @objc(docRegRemove::) public class func docRegRemove(documentIdentifier: String) async throws -> Bool {
        if #available(iOS 26.0, *) {
            let store = IdentityDocumentProviderRegistrationStore()
            try await store.removeRegistration(forDocumentIdentifier: documentIdentifier)
            return true
        }
        return false
    }

    @objc(docRegGetStatus:) public class func docRegGetStatus() async -> String {
        if #available(iOS 26.0, *) {
            let store = IdentityDocumentProviderRegistrationStore()
            let status = await store.status
            switch status {
            case .authorized:
                return "authorized"
            case .notAuthorized:
                return "notAuthorized"
            case .notDetermined:
                return "notDetermined"
            case .notSupported:
                return "notSupported"
            @unknown default:
                return "unknown"
            }
        }
        return ""
    }

    // Launches ASWebAuthenticationSession with the iOS 17.4+ Callback API that supports
    // HTTPS redirect URLs. Older iOS versions and the legacy callbackURLScheme-based API
    // cannot intercept HTTPS redirects, so this bridge function is needed to access the
    // newer Swift-only API from Kotlin/Native.
    //
    // Parameters:
    //   urlString: the OAuth authorization page URL
    //   callbackHost: the host component of the redirect URL (e.g. "tools.multipaz.org")
    //   callbackPath: the path prefix of the redirect URL (e.g. "/redirect/")
    //   ephemeral: if false, shares cookies with Safari (needed for OpenID flows)
    //   completionHandler: called with (redirectURL, error) when the session completes
    @objc(launchOAuthSession:::::) public class func launchOAuthSession(
        urlString: String,
        callbackHost: String,
        callbackPath: String,
        ephemeral: Bool,
        completionHandler: @escaping (String?, Error?) -> Void
    ) -> Void {
        let sanitizedUrl: String
        if var components = URLComponents(string: urlString) {
            components.query = nil
            components.fragment = nil
            sanitizedUrl = components.string ?? "<redacted>"
        } else {
            sanitizedUrl = "<invalid URL>"
        }
        NSLog("In launchOAuthSession: \(sanitizedUrl), \(callbackHost), \(callbackPath)")

        guard let url = URL(string: urlString) else {
            completionHandler(nil, NSError(
                domain: "org.multipaz",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Invalid OAuth URL"]
            ))
            return
        }
        
        if #available(iOS 17.4, *) {
            DispatchQueue.main.async {
                // presentationContextProvider is a weak property on
                // ASWebAuthenticationSession, so we must hold a strong reference
                // to prevent it from being deallocated before the session uses it.
                let contextProvider = WebAuthContextProvider()
                NSLog("Starting new ASWebAuthenticationSession")
                let session = ASWebAuthenticationSession(
                    url: url,
                    callback: .https(host: callbackHost, path: callbackPath)
                ) { callbackURL, error in
                    // prevent contextProvider from being collected while session is active
                    _ = contextProvider
                    if let callbackURL = callbackURL {
                        completionHandler(callbackURL.absoluteString, nil)
                    } else if let error = error {
                        NSLog("Encountered an error during OAuth session: \(error)")
                        completionHandler(nil, error)
                    } else {
                        completionHandler(nil, NSError(
                            domain: "org.multipaz",
                            code: 3,
                            userInfo: [NSLocalizedDescriptionKey: "No callback URL and no error"]
                        ))
                    }
                }
                session.prefersEphemeralWebBrowserSession = ephemeral
                session.presentationContextProvider = contextProvider
                session.start()
            }
        } else {
            completionHandler(nil, NSError(
                domain: "org.multipaz",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "HTTPS callback requires iOS 17.4+"]
            ))
        }
    }

    @objc(keychainGetGenericPassword::::) public class func keychainGetGenericPassword(
        service: String,
        account: String,
        accessGroup: String?,
        completionHandler: @escaping (Data?, Error?) -> Void
    ) -> Void {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        if let accessGroup = accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let data = result as? Data else {
                completionHandler(
                    nil,
                    NSError(
                        domain: "org.multipaz",
                        code: 1,
                        userInfo: [NSLocalizedDescriptionKey: "Unexpected Keychain result type"]
                    )
                )
                return
            }
            completionHandler(data, nil)
        } else if status == errSecItemNotFound {
            completionHandler(nil, nil)
        } else {
            completionHandler(
                nil,
                NSError(
                    domain: NSOSStatusErrorDomain,
                    code: Int(status),
                    userInfo: [NSLocalizedDescriptionKey: "Keychain read failed with OSStatus \(status)"]
                )
            )
        }
    }

    @objc(keychainAddGenericPassword::::::) public class func keychainAddGenericPassword(
        service: String,
        account: String,
        accessGroup: String?,
        accessibility: String,
        data: Data,
        completionHandler: @escaping (Bool, Error?) -> Void
    ) -> Void {
        let accessibleAttr: CFString
        switch accessibility {
        case "afterFirstUnlockThisDeviceOnly":
            accessibleAttr = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case "whenUnlockedThisDeviceOnly":
            accessibleAttr = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        case "whenPasscodeSetThisDeviceOnly":
            accessibleAttr = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        default:
            completionHandler(
                false,
                NSError(
                    domain: "org.multipaz",
                    code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "Unsupported Keychain accessibility: \(accessibility)"]
                )
            )
            return
        }
        var attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: accessibleAttr,
            kSecAttrSynchronizable as String: false,
            kSecValueData as String: data
        ]
        if let accessGroup = accessGroup {
            attributes[kSecAttrAccessGroup as String] = accessGroup
        }
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecSuccess {
            completionHandler(true, nil)
        } else if status == errSecDuplicateItem {
            completionHandler(false, nil)
        } else {
            completionHandler(
                false,
                NSError(
                    domain: NSOSStatusErrorDomain,
                    code: Int(status),
                    userInfo: [NSLocalizedDescriptionKey: "Keychain write failed with OSStatus \(status)"]
                )
            )
        }
    }

    @objc(keychainDeleteGenericPassword::::) public class func keychainDeleteGenericPassword(
        service: String,
        account: String,
        accessGroup: String?,
        completionHandler: @escaping (Bool, Error?) -> Void
    ) -> Void {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false
        ]
        if let accessGroup = accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess {
            completionHandler(true, nil)
        } else if status == errSecItemNotFound {
            completionHandler(false, nil)
        } else {
            completionHandler(
                false,
                NSError(
                    domain: NSOSStatusErrorDomain,
                    code: Int(status),
                    userInfo: [NSLocalizedDescriptionKey: "Keychain delete failed with OSStatus \(status)"]
                )
            )
        }
    }

    @objc(prepareNonBackedUpDatabasePath:::) public class func prepareNonBackedUpDatabasePath(
        documentsPath: String,
        filename: String,
        completionHandler: @escaping (String?, Error?) -> Void
    ) -> Void {
        guard !filename.isEmpty,
              filename != ".",
              !filename.contains(".."),
              !filename.contains("/"),
              !filename.contains("\\"),
              !filename.contains("\0") else {
            completionHandler(
                nil,
                NSError(
                    domain: NSCocoaErrorDomain,
                    code: NSFileReadInvalidFileNameError,
                    userInfo: [NSLocalizedDescriptionKey: "Invalid database filename: \(filename)"]
                )
            )
            return
        }

        let fileManager = FileManager.default
        let docsUrl = URL(fileURLWithPath: documentsPath, isDirectory: true)
        var noBackupDirUrl = docsUrl.appendingPathComponent("NoBackup", isDirectory: true)
        do {
            try fileManager.createDirectory(at: noBackupDirUrl, withIntermediateDirectories: true)
            var resourceValues = URLResourceValues()
            resourceValues.isExcludedFromBackup = true
            try noBackupDirUrl.setResourceValues(resourceValues)

            let targetDbUrl = noBackupDirUrl.appendingPathComponent(filename, isDirectory: false)
            let legacyDbUrl = docsUrl.appendingPathComponent(filename, isDirectory: false)
            if fileManager.fileExists(atPath: legacyDbUrl.path) && !fileManager.fileExists(atPath: targetDbUrl.path) {
                // Move sidecar files before the main database file so that if any move fails or the
                // process terminates mid-migration, legacyDbUrl still exists on the next launch and
                // all remaining files are moved together before SQLite opens targetDbUrl.
                for suffix in ["-wal", "-shm", "-journal", ""] {
                    let srcUrl = docsUrl.appendingPathComponent("\(filename)\(suffix)", isDirectory: false)
                    let dstUrl = noBackupDirUrl.appendingPathComponent("\(filename)\(suffix)", isDirectory: false)
                    if fileManager.fileExists(atPath: srcUrl.path) {
                        try fileManager.moveItem(at: srcUrl, to: dstUrl)
                    }
                }
            }
            completionHandler(targetDbUrl.path, nil)
        } catch {
            completionHandler(nil, error)
        }
    }
}

// Provides the presentation anchor (window) for ASWebAuthenticationSession.
private class WebAuthContextProvider: NSObject, ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        return UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap { $0.windows }
            .first { $0.isKeyWindow } ?? ASPresentationAnchor()
    }
}

