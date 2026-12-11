# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.104.0] - Expected Jan / Feb 2027
Significant changes since Multipaz 0.103.0 include:

- (Will be filled out at release time, do not add anything here)

## [0.103.0] - 2026-12-11
Significant changes since Multipaz 0.102.0 include:

- **ISO/IEC 18013-5 Second Edition FDIS compliance**: Aligned the SDK, UI, and verifier with ISO/IEC 18013-5 Second Edition FDIS and verified against Annex D test vectors (clauses D.2–D.8), adding v1.1 response versioning, multi-chain response encryption, `same-document` matching constraints, mDL `age_over_NN` nearest-attestation substitution and capping, and X.509 revocation aggregation support.
- **Reader QR engagement, NFC Concurrent Channel Engagement, and connection methods**: Added ISO/IEC 18013-5 Reader QR engagement using the `mdocreader:` URI scheme with Android/iOS deep-link support, updated NFCv2 to NFC Concurrent Channel Engagement (`MdocNfcCceService`), and refactored `MdocConnectionMethod` into single-mode types.
- **OpenID4VP 1.0 Final compliance**: Introduced typed `AuthorizationRequest`, `AuthorizationResponse`, and `VpToken` models, `client_metadata` and `vp_formats_supported` negotiation (including JWE AES-CBC-HMAC), `request_uri_method=post` with wallet metadata, Section 8.5 error responses, multi-credential matching (`multiple = true`), strict `x509_san_dns:` / `x509_hash:` client ID binding, Android CredMan WASM matcher parity, and removal of legacy Draft 24 support.
- **Post-quantum and PQ/T hybrid cryptography**: Added PQ/T hybrid composite signatures (`draft-ietf-jose-pq-composite-sigs-07` / RFC 10073, including Apple Secure Enclave on iOS 26+), hybrid HPKE KEMs (`draft-ietf-hpke-pq-05`), ChaCha20-Poly1305, and SHA-3 across JVM/Android, iOS, and Web. Enabled non-EC signing keys across ISO mdoc auth and PKCS#12 containers, and added NIST P-384 and P-521 support to `AndroidKeystoreSecureArea`.
- **Delegated SD-JWT**: Implemented `DelegatedSdJwt` (`draft-ietf-oauth-delegate-sd-jwt`) with multi-hop delegation, selective disclosure redaction, mandate verification, and end-to-end support in OpenID4VP and ISO/IEC 18013-5 transaction flows.
- **Keyless credentials and key-binding APIs**: Added end-to-end support for non-key-bound ISO mdocs (`KeylessMdocCredential`) and keyless SD-JWT VCs with anti-stripping checks, and unified API terminology around `keyBound` and `keyBindingRequired`.
- **User-space BLE HCI, NFC NCI 2.0, Desktop Compose, and Web Bluetooth**: Added the `multipaz-bthci` module (Linux `HCI_CHANNEL_USER` sockets and Android USB Bluetooth HCI adapters) and `multipaz-nci` module (NCI 2.0 card emulation and polling over Linux I2C + GPIO), added a Desktop JVM target to `multipaz-compose` with Linux hardware support in `samples/testapp`, and added a Web Bluetooth central HAL for browser proximity presentment.
- **Redesigned consent prompts, simple biometric consent, and transaction renderers**: Modernized consent prompts, multi-certificate `X509CertViewer`, and `SegmentedItemList` across Compose and SwiftUI with purpose/risk classification, a simplified `PresentmentData` model, and Compose/SwiftUI golden screenshot suites. Added combined simple age-verification consent with Android `EmbeddedBiometricPrompt`, extensible `TransactionDataRenderer` plugins (refusing unrenderable transactions), a WYSIWYS `TextAcceptanceTransaction` type, and raw CBOR/JSON/JWT request viewers.
- **Digital Credentials API updates**: Added OpenID4VP and `otherVcts` / issuer AKI registration in `multipaz-dcapi-ios` for iOS 27.3+, and added W3C Digital Credentials API issuance (`navigator.credentials.create()`) in `multipaz-dcapi-credman` on Android.
- **Encrypted storage and native JPEG 2000**: Added the multiplatform `EncryptedStorage` envelope-encryption decorator with plaintext migration support, and replaced `jj2000` with the new native OpenJPEG-backed `multipaz-jpeg2000` module.
- **Longfellow ZKP WebAssembly and web verifiers**: Compiled `multipaz-longfellow` to WebAssembly for client-side browser ZKP verification, rewrote the ISO/IEC 18013-5 web verifier (`/verifier`), and added an interactive OpenID4VP 1.0 web verifier (`/verifier-openid4vp`) in `multipaz-tools` with live revocation artifact inspection and `purposeHints` support.
- **OpenID4VCI, Multipaz Pass, and SDK enhancements**: Added optional OpenID4VCI Section 11 credential notifications and issuer-provided claim display names, extended `MpzPass` with localized claim/group metadata and `DocumentType` synthesis, added custom UI support for `FaceMatcher`, and added backwards-compatible default property values in `@CborSerializable`.
- **Telemetry and proximity reliability**: Added anonymized `PresentmentTelemetry` and `MdocTransportStats` across mdoc transports, reduced proximity turnaround latency, and hardened BLE and NFC transport state machines.
- **Security policy and hardening**: Added `SECURITY.md` with the OpenWallet Foundation vulnerability disclosure policy and completed a broad security audit across all SDK modules (addressing 29 GitHub Security Advisories), tightening CBOR/ASN.1/JSON/JWE bounds, certificate and token validation, NFC re-tap identity binding, and FFI/WASM parsers.
- **Repository cleanup, iOS CI, and translations**: Moved the legacy reference/demo server modules to `openwallet-foundation/multipaz-utopia`, removed the unused `xcframework` module, added macOS iOS build/simulator test and SwiftUI golden CI jobs, and updated all 22 locale translations across `multipaz-compose` and `multipaz-doctypes`.
- **Release stats**: 153 commits across 119 merged pull requests from 12 contributors over 50 days since `0.102.0`, changing 1,728 files (+293,215 / -51,091 lines), adding 3 new published SDK modules (`multipaz-bthci`, `multipaz-nci`, `multipaz-jpeg2000`), 1,077 net new unit tests across 109 new and 72 modified test files, and 210 golden UI screenshots.

## [0.102.0] - 2026-10-22
Significant changes since Multipaz 0.101.0 include:

- Biometric face matching and liveness (`multipaz-facenet`): Introduced a cross-platform biometric verification framework (`FaceMatcher`, `FaceMatcherSession`, `FaceMatcherLivenessSession`, and full-screen interactive prompts in Compose Multiplatform and SwiftUI with screen brightness and background color control) along with the new `multipaz-facenet` module implementing on-device face detection, 4-point Procrustes face alignment, MobileFaceNet embedding extraction, single-frame passive anti-spoofing (MiniFASNetV2), and configurable head-pose capture across Android, iOS, and JVM. Added end-to-end support for biometric face matching during ISO mdoc and OpenID4VP presentment according to ISO/IEC 23220-5 (`CHV_1` and portrait image equivalence) with relying-party-aware `FaceMatchingMode` policies.
- Post-quantum and RSA cryptography: Added support for ML-DSA (FIPS 204) digital signatures (`ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`), ML-KEM (FIPS 203) key encapsulation (`ML_KEM_512`, `ML_KEM_768`, `ML_KEM_1024`), and RSA (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` across 2048, 3072, and 4096-bit keys) across `Crypto` (JVM/Android, iOS, and Web Crypto), `PublicKey`/`PrivateKey`/`Signature` abstractions, X.509 certificates, COSE/CWT, JWS, SD-JWT / SD-JWT+KB, `SoftwareSecureArea`, `AndroidKeystoreSecureArea` (including ML-DSA on Android 17 / KeyMint 5.0+), `SecureEnclaveSecureArea` (including ML-DSA and ML-KEM on iOS 26+), `CloudSecureArea`, and the Multipaz Web Developer Tools.
- Key material memory zeroing and type safety: Introduced `SecureByteString` and `SecretKey` (`AutoCloseable`) with deterministic memory wiping (`ByteArray.secureZero()`), GC safety-net cleaners (`KeyDisposer`), constant-time equality, and private key duplication (`PrivateKey.duplicate()`). Updated `PrivateKey`, `AsymmetricKey`, `SessionEncryption`, `Hkdf`, `Crypto`, and `SecureArea` (`keyAgreement()` and `kemDecapsulate()`) to enforce type safety between input keying material and symmetric cipher keys and securely zero sensitive buffers upon disposal.
- Cryptographically secure and testable randomness: Added `Crypto.secureRandom` backed by platform CSPRNGs (`SecureRandom`, `SecRandomCopyBytes`, and `crypto.getRandomValues`) and updated security-sensitive APIs across the SDK and servers to accept a `Random` parameter defaulting to `Crypto.secureRandom`.
- Cloud Secure Area CBOR-RPC rework: Replaced the custom Cloud Secure Area command protocol, E2EE session layer, and manual state serialization with Multipaz CBOR-based RPC (`@RpcInterface` `CloudSecureAreaProtocol` and `@RpcState` server states) and device-assertion authentication (`RpcAuthIssuerAssertion` and `RpcAuthClientSession`).
- Longfellow ZKP Rust migration and 16 KB page alignment: Switched `multipaz-longfellow` from the legacy C++ JNI pipeline to an in-repo Rust cross-compilation pipeline (`longfellow-zk`) using JNA across JVM and Android, and updated JNA to 5.19.1 with 16 KB ELF segment alignment across all Android native libraries for Android 15+ compatibility.
- Credential structure validation: Added comprehensive validation routines (`validate()`, `validateAgainstMso()`, and `validateVc()`) and a structured `ValidationResult` / `ValidationFinding` DSL for inspecting ISO/IEC 18013-5 (`IssuerSignedItem`, `IssuerNamespaces`, `MobileSecurityObject`, `MdocCredential`) and RFC 9901 / SD-JWT VC (`Disclosure`, `SdJwt`, `SdJwtVcCredential`) payloads prior to certification.
- Digital Credentials API module split and Credman enhancements: Split `multipaz-dcapi` into platform-specific `multipaz-dcapi-credman` (Android) and `multipaz-dcapi-ios` (iOS) modules with explicit instantiation. Added support in `multipaz-dcapi-credman` for omitting claim values when registering credentials (`Document.androidCredmanOmitClaims`), matching OpenID4VP DCQL array claim paths (`null` wildcards and integer indices), and encoding native Android app origins with URL-safe Base64.
- KMP NFC APDU routing and mdoc services: Moved mdoc NFC engagement and data-transfer services (`NfcApduRouter`, `NfcApduService`, `MdocNdefService`, `MdocNfcV2Service`, and `MdocNfcDataTransferService`) from `multipaz-compose` (`androidMain`) to `multipaz` (`commonMain`) with strongly-typed `CommandApdu`/`ResponseApdu` routing and `NfcDeactivationReason`.
- Google Android Key Attestation verifier on JVM: Delegated `validateAndroidKeyAttestation()` on JVM (`jvmMain`, targeting Java 21 while keeping Android targets at Java 17) to Google's `com.android.keyattestation:keyattestation` library with certificate revocation checking support.
- Secure-by-default API and configuration parameters: Audited and hardened default parameter values and server configuration fallbacks across device/key attestation, credential validation (`now = Clock.System.now()`), `SdJwt.verify()` / `SdJwtKb.verify()`, and Cloud Secure Area settings.
- iOS Secure Enclave key invalidation and unlock reasons: Added biometric domain-state tracking in `SecureEnclaveSecureArea` to detect key invalidation (`getKeyInvalidated()` and `KeyInvalidatedException`) for `BIOMETRY_CURRENT_SET` keys, and automatic localized unlock reason conversion via `PromptModel` in `SecureEnclaveDefaultKeyUnlockDataProvider`.
- Doctype updates (EU PID and Aadhaar): Aligned `EUPersonalID` with the EUDI PID Rulebook v1.7 (structured `place_of_birth`, JSON-only `house_number`, updated age and portrait equivalence requests) and aligned `Aadhaar` attribute identifiers and request selectors with Google Wallet.
- BLE, NFC, and presentment reliability fixes: Fixed NFC engagement and BLE session cleanup on repeated taps, closed NFC tags on reader transport failure so the iOS system scan sheet dismisses promptly, fixed an iOS BLE peripheral stall when sending large responses off the main thread, failed BLE peripheral transports immediately upon central disconnection, retried Android BLE service discovery after connection, and rejected duplicate transports in `waitForConnection()`.
- Protocol and cryptographic bug fixes: Fixed empty CRL parsing and generation per RFC 5280, fixed `JsonWebEncryption.encrypt()` Concat KDF input when `apu`/`apv` are absent per RFC 7518, omitted empty `_sd` arrays when generating SD-JWTs, fixed query-only URI parsing and improved HTTP error diagnostics in `uriSchemePresentment()`, and derived the MSO COSE signing algorithm from the document signer key in `DocumentType.createMdocCredentialWithSampleData()`.

## [0.101.0] - 2026-09-10
Significant changes since Multipaz 0.100.0 include:

- Multipaz Web Developer Tools: Introduced https://tools.multipaz.org, a web-based developer suite featuring decoders, inspectors, and generators for ISO mdoc, SD-JWT VC, CBOR/CDN, X.509 certificates, PKCS#12 files, `.mpzpass` containers, `.mpzevent` files, and an ISO 18013-7 Annex C / W3C Digital Credentials verifier with Longfellow ZKP support.
- Concise Diagnostic Notation (CDN): Full parser and generator support for Concise Diagnostic Notation according to `draft-ietf-cbor-edn-literals`, including application extensions, formatted diagnostics in `Logger.cbor()`, and web-based interactive conversion.
- PKCS#12 container support: Implemented multiplatform encoding and decoding of PKCS#12 (`.p12` / `.pfx`) key and certificate files according to RFC 7292, with PBES2 (AES-CBC and HMAC-SHA-256) password encryption and AES-CBC cipher support in `Crypto` across JVM, iOS, and Web Crypto.
- Transaction data architecture rework: Completely decoupled and refactored transaction data handling across presentation protocols (ISO/IEC 18013-5 and OpenID4VP) and credential formats (ISO mdoc and SD-JWT VC), adding typed Kotlin transaction models, element-level device key authorization enforcement in the MSO, tipping support, and updated consent prompts in Compose and SwiftUI.
- Reader and issuer identifiers (AKI): Added comprehensive support for reader identifiers and issuer identifiers using Authority Key Identifiers across ISO/IEC 18013-5 Second Edition, OpenID4VP `trusted_authorities`, Android Credential Manager matcher (WebAssembly engine), iOS document registration, and verifier reader endpoints.
- MpzPass format enhancements: Extended the `.mpzpass` format and tools to support digitally signed pass containers (`COSE_Sign1`), shareable pass configuration, reader identifiers, and user authentication requirements for software keys.
- Presentment lifecycle and multi-tap NFCv2: Factored presentment into three discrete phases (consent, authentication/key unlocking, response generation) with `SecureArea.unlockKey()` and `PreloadedKeyUnlockDataProvider` to support pre-unlocking keys before tapping. Added wallet-side and reader-side support for NFCv2 multi-tap presentment and continuous scanning on NFC-only engagements.
- Multi-document presentment: Added support in presentment UI and `PresentmentActivity` for presenting credentials from multiple documents simultaneously with card stacking.
- ISO/IEC 18013-5 Second Edition inspection checks: Implemented second-edition inspection procedure checks in verifier, including verifying Document Signer certificate validity against `signedAt` and `validUntil`, matching leaf and IACA country/state names, verifying VICAL authorized doctypes, and validating element-level device key authorizations for `DeviceSigned` elements per clause 9.3.3.4.
- DeviceRequest version 1.0 support: Support for version 1.0 lenient claim matching versus version 1.1 strict matching in `DeviceRequest` and Credman matcher, configurable via the verifier server.
- Excluded root certificates from COSE `x5chain`: Updated MSO `issuerAuth` and reader authentication COSE `x5chain` headers to exclude root CA certificates per RFC 9360 and ISO/IEC 18013-5.
- SD-JWT VC format identifier update: Updated the document format string for SD-JWT VC credentials from `"sd-jwt+kb"` to `"dc+sd-jwt"` across the SDK, matcher, and verifier to match latest specifications.
- Certified key pool abstraction: Added `CertifiedKeyManager` for managing pools of pre-certified keys across secure areas.
- Revocation checking enhancements: Added high-level `RevocationChecker` API and `CachingRevocationChecker` implementation, exposed `revocationStatus` on `VerifiedPresentation`, and improved expiration handling for revocation data.
- Hardened certificate path validation: Hardened `X509CertChain.validate()` and trust managers, supporting bypassing CA validity interval checks for hardware key attestation chains, handling missing SKI, and preventing circular trust paths.
- Unified card list layout engine: Extracted mathematical layout and interaction state models (`CardListLayoutCalculator` and `VerticalCardListModel`) into the core KMP library, eliminating layout jumps and unifying card list behaviors across Compose and SwiftUI.
- Document display ordering: Added `DocumentModel` API to query and configure document display order across Compose and SwiftUI.
- Provisioning and refresh improvements: Added Secure Area selection and custom application data support during provisioning, ensured cleanup of uncertified pending credentials on error, avoided unnecessary network requests during credential refresh, and switched card art assets to JPEG format for significantly reduced payload sizes.
- SQLite busy timeout: Configured a default 5-second busy timeout on SQLite storage on iOS to eliminate database lock contention failures across app processes and extensions.
- Verification event telemetry: Expanded `EventVerification` into specialized types (`EventVerificationDigitalCredentials` and `EventVerificationIso18013Proximity`) capturing complete protocol context, phase timings, scanning durations, and transport metrics.
- Default log sanitization: Audited logging across libraries to eliminate PII from default log levels, and added a configurable debug logging toggle.
- New `custom_head_html` server setting: Injected into the `<head>` of every HTML page served by `serveResources()`, so a deployment can restyle built-in pages without forking markup.
- Direct Ktor `ApplicationCall` access: Allowed server handlers to directly access the underlying Ktor `ApplicationCall`.
- Fixed `ASN1Boolean` decoding: Decodes non-zero, non-`0xFF` content octets as `true` per X.690 8.2.2 while preserving the raw octet for byte-exact re-encoding, fixing Android key attestation parsing on certain KeyMint implementations.
- Removed `Package.swift` and provide guidance for how to best consume the Multipaz SDK on iOS.

## [0.100.0] - 2026-07-08
Significant changes since Multipaz 0.99.0 include:

- Support for a new NFCv2 engagement protocol, including support for sequence numbers.
- Implementation of SD-JWT Digital Payment Credentials (DPC) and support for SD-JWT VC in ISO 18013-5 DeviceRequest and DeviceResponse.
- Introduction of higher-level Verifier APIs, and fully decoupled the `VerificationSession` API from DCQL.
- Support for controlling how documents are exported to Android Credential Manager (Credman), and fallback support for matching protocols in the Digital Credentials API.
- Support for parsing additional fields from OpenID4VCI display metadata, and support for multi-signed requests.
- ZKP improvements, including issuing ZKP-friendly mDLs in the test app and surfacing ZKP errors to Kotlin.
- Hoisted state in `VerticalCardList` for SwiftUI and Compose, and added support for use-case driven consent prompts.
- BLE reliability improvements, including L2CAP connect retry logic.
- Splitting off `multipaz-utopia` into its own repository.
- Fixed Ed25519 signing in `AndroidKeystoreSecureArea`.

## [0.99.0] - 2026-05-04
Significant changes since Multipaz 0.98.0 include:

- New `multipaz-utopia` module for non-standardized doctypes and payment services.
- Introduction of the Multipaz Pass file format for sharing credentials.
- Improved Swift integration by using SKIE Bundling to move Swift code into KMP libraries.
- Support for web-based verification transactions and proximity reading transaction data.
- Enhanced OpenID4VCI and OpenID4VP support, including Android Keystore attestation and state propagation.
- New `WebStorage` implementation for JS and WasmJS using IndexedDB.
- Support for document badges and attribute sensitivity levels.
- Improved cross-platform UI with browser tabs for authorization and new Swift UI components.
- Enhanced event logging with support for app-specific and provisioning events.
- Updated to Longfellow ZK version 0.9 with bundled circuits for easier deployment.
- Continued internationalization efforts, including translations for the `multipaz-doctypes` module.
- Support for app-provided configuration for document provisioning.
- Support in DeviceCheck for non-hardware-backed environments.

## [0.98.0] - 2026-03-19
Significant changes since Multipaz 0.97.0 include:

- Add translation infrastructure and translations for 21 languages
- Add support for ISO/IEC 18013-5 Second Edition query language
- Add support ISO/IEC 18013-7:2025 Annex A on verifier.multipaz.org and in TestApp
- Add support for USB-connected NFC readers, (https://www.youtube.com/watch?v=KR8U-dZM6f4)
- New vertical document list composable/view for both Compose and SwiftUI including support
  for QuickAccessWallet on Android (https://www.youtube.com/watch?v=YUkJMlIxr0A,
  https://youtu.be/rdLyNJPpEsQ)
- Unification of proximity and online presentment UI/UX (https://youtu.be/nbNL2e7Ckjs)
- TrustManager enhancements including composables for editing trust lists in multipaz-compose
- New event logging framework for recording significant user events such as presentment
- Support for sharing files on Android and iOS
- Better exception handling throughout the library
- Preliminary support for Digital Payment Credentials
- Support for Aadhaar doctype, including in https://verifier.multipaz.org

Starting with Multipaz 0.98.0 we are now doing releases on [Maven Central](https://mvnrepository.com/artifact/org.multipaz/multipaz) instead
of [GMaven](https://maven.google.com/).

## [0.97.0] - 2026-02-17
Changes since Multipaz 0.96.0 include:
- Export library version in `Platform` singleton.
- Use correct COSE algorithm in 18013-5 DeviceRequest.
- Update to Ktor 3.x series.
- Publish JavaScript and WasmJS variants of libraries and start implementing abstractions
  for the web platform, including `Crypto` backed by Web Crypto.
- Add support for display data in OpenID4VCI.
- Add support for refreshing credentials using OpenID4VCI.
- Add W3C Digital Credentials support on iOS.
- Don't force KMP resources on apps using multipaz-compose.
- Simplify presentment APIs.
- Add multipaz-swift library and Swift test app.
- Update to Longfellow ZK version 0.8.6.
- DocumentCarousel UI enhancements (haptics, reordering).
- Support for creating SD-JWTs without fully recursive disclosures.
- New generic key/value storage ("Tags") for documents and credentials.
- Update Dokka to 1.2.0.
- Bug fixes.

## [0.96.0] - 2025-12-11
Changes since Multipaz 0.95.0 include:
- Longfellow support for iOS, see https://youtu.be/pJPrjxGb9Ro
- Support for RICAL according to 18013-5 Second Edition drafts.
- Support for 18013-5 Second Edition in `DeviceResponse`, `MobileSecurityObject`
  including support for encrypted documents. Additional 18013-5 Second Edition
  features (mainly just the new Query Language) will be added in a future
  release.
- Update PhotoID doctype according to latest 23220-4 draft, in particular change
  to the lowercase doctype and namespace name.
- OpenID4VCI fixes in response to OpenID interop event.
- ISO 18013-5 fixes in response to ISO SC17 WG10 interop event in New Zealand.
- Support for IETF Status List, Identifier List, and CRLs.
- Multiplatform file and image picker dialogs in multipaz-compose.
- DocumentCarousel composable in multipaz-compose.
- PromptModel improvements.
- DocumentStore optimizations.
- Update to Kotlin 2.2.21 and XCode 26.1.1.

## [0.95.0] - 2025-11-11
Changes since Multipaz 0.94.0 include:
- Longfellow updates to latest version and compliance with latest 18013-5 Second Edition draft
- Support for Longfellow on MacOS arm64.
- Support for parsing and generating X.509 CRLs
- Merge multipaz-models library into multipaz library.
- Move W3C DC API implementations into multipaz-dcapi library.
- Support for [Observe Mode](https://github.com/kormax/apple-enhanced-contactless-polling)
- New AsymmetricKey abstraction for nicer APIs supporting both local and remote keys.
- OpenID4VCI fixes.
- Age Verification doctype updates.
- SecureArea improvements for unlocking.
- W3C Digital Credentials API app-to-app presentment fixes on Android
- Improved HKDF and HPKE implementations
- Move some code to new [Multipaz Extras repository](https://github.com/openwallet-foundation/multipaz-extras), including multipaz-vision library.
- Support for external NFC readers connected via USB in Multipaz Test App.
- Bug fixes.

## [0.94.0] - 2025-09-26
Changes since Multipaz 0.93.0 include:
- Improved and standards-compliant DCQL support in OpenID4VP implementation.
- Generalizing of the Multipaz X.509 extension including adding support for
  using this extension on reader certificates for conveying reader identity.
- OpenID4VCI support with `ProvisioningModel` and `ProvisioningClient`.
- Support for querying and setting whether Bluetooth is enabled.
- High-level composable for simpler QR mdoc presentment.
- Support for creating AttestKey in Android Keystore Secure Area.
- Native support for W3 Digital Credentials API on Android.
- New `org.multipaz.verification` package with utility functions to
  make it easier to create W3C DC requests and validate W3C DC Responses.
- Support for EU Age Verification ISO mdoc document type (`eu.europa.ec.av.1`)
  with support for this in both the issuer, testapp, and verifier.
- Support for 18013-5 Second Edition in `DeviceRequest` and
  `DeviceEngagement`. Additional support 18013-5 Second Edition will appear
  in future releases.
- New `org.multipaz.loyality.1` ISO mdoc document type, for use in samples
  and codelabs.
- Update PhotoID document type to latest ISO/IEC 23220-4 draft.
- System of Record and Issuer enhancements.
- NFC Reading enhancements.

## [0.93.0] - 2025-08-04
Changes since Multipaz 0.92.1 include:
- TrustManager rearchitecture to better support applications allowing
  the user to add/remove/edit entries, e.g. [Multipaz Identity Reader](https://apps.multipaz.org).
- W3C Digital Credential improvements on Android to include the Exchange Protocol, as required.
- Make DeviceRequestGenerator work with keys in a `SecureArea`.
- New system-of-record server and OpenID4VCI interoperability fixes.
- Allow scanning NFC without a dialog, for platforms that support it (e.g. Android).
- Support for [Longfellow ZK](https://github.com/google/longfellow-zk) and new ZKP plumbing in
  latest [ISO/IEC 18013-5 Second Edition drafts](https://github.com/ISOWG10/ISO-18013).
- OpenID4VP 1.0 support using URI schemes.
- Support requests with multiple protocols in W3C DC API in verifier.multipaz.org and properly
  handle it in Multipaz Test App.
- Unit tests for Android Credential Manager Matcher.
- Face matching support in multipaz-vision, using [LiteRT](https://ai.google.dev/edge/litert)
  and [FaceNet](https://en.wikipedia.org/wiki/FaceNet).
- Update of all dependencies to latest version, including kotlinx-datetime 0.7.1 which includes
  the migration of `Instant` and `Clock` from `kotlinx.datetime` to `kotlin.time`.
- Bug fixes and other enhancements.

## [0.92.1] - 2025-06-27
Changes since Multipaz 0.92.1 include:
- Fix BLE GATT on older Android devices.
- Pass the full JWS for OpenID4VCI key attestations, not just the body of the JWT.

## [0.92.0] - 2025-06-25
Changes since Multipaz 0.91 include:
- Face Detection routines and Selfie detection, using MLKit
- BLE GATT data race fixes.
- Update SD-JWT implementation to properly handle non-top-level disclosures.
- Update JWE, JWS routines to work on Kotlin Multiplatform and drop dependency on Nimbus library.
- Update to latest W3C Digital Credential API.
- OpenID4VP Draft 29 support.
- OpenID4VCI interoperability fixes.
- Removal of BouncyCastle Dependency.
- Consent Prompt enhancements.
- Exporting of Android services/activities to make W3C DC API and NFC Engagement easier to implement.
- Fix for Annex C implementation discovered during interop testing ("Response" -> "response").
- Migration of all server code to use Ktor environment, making it easier to deploy.
- Stand up at https://verifier.multipaz.org, https://issuer.multipaz.org, and https://csa.multipaz.org.
- New "Raw DCQL" box in online verifier code.
- Rework QR code generation and scanning and drop some dependencies.
- Generate and publish Multipaz.xcframework w/ Package.swift file for easy consumption in Swift projects.

## [0.91.0] - 2025-05-30
Changes since Multipaz 0.90 include
- Fix generated reader auth certificates to contain required extensions from 
  ISO/IEC 18013-5:2021 Annex B.1.7.
- Multiplatform Camera composable in `multipaz-compose` library.
- OpenID4VP draft 24 updates, based on interoperability testing.
- OpenID4VCI updates.
- Preliminary ZKP support.
- Preliminary support for scanning barcodes, using MLKit.
- Updated RPC schema hash calculations to better support with different Kotlin versions.
- Better support for semantic versioning.
- New icons.
- New https://apps.multipaz.org/ website with prebuilt APKs.

## [0.90] - 2025-03-26
This is the first release with the CHANGELOG.md file and also the first release using the new
Multipaz name. Main changes since the Identity Credential version 202411.1 include:
- The project has been renamed to Multipaz and all package names have been
  changed from `com.android.identity` to `org.multipaz`.
- New `multipaz-models` and `multipaz-compose` libraries
- Removal of `appholder` module.
- Conversion of DocumentStore, Document, Credential to use suspend methods.
- Conversion of SecureArea to use suspend methods.
- Introduction of new PromptModel to handle interaction with the user for
  asynchronous methods on SecureArea and NFC tag reading.
- New multiplatform ASN.1 and X.509 code.
- New multiplatform ISO/IEC 18013-5 proximity presentment stack.
- New multiplatform NFC stack and NFC tag reader abstraction.
- New multiplatform storage backend.
- New presentment model and composable.
- New HTML/Markdown, Notifications, LockScreen multiplatform composables.
