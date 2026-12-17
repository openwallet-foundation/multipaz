package org.multipaz.crypto

import kotlin.enums.enumEntries

/**
 * Algorithm identifiers.
 *
 * This is an enumeration of algorithms and has support for multiple registries, including
 * [COSE](https://www.iana.org/assignments/cose/cose.xhtml#algorithms),
 * [JOSE](https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms), and the
 * [Named Information Hash Algorithm Registry](https://www.iana.org/assignments/named-information/named-information.xhtml#hash-alg).
 *
 * Applications should not rely on the ordinals in this enumeration, they might change in the future as algorithms
 * are added or things are rearranged. Use [name] for a stable identifier if serialization is needed.
 *
 * @param coseAlgorithmIdentifier the [COSE algorithm identifier](https://www.iana.org/assignments/cose/cose.xhtml#algorithms)
 *   or `null` if this algorithm does not exists in this registry.
 * @param joseAlgorithmIdentifier the [JOSE algorithm identifier](https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms)
 *   or `null` if this algorithm does not exists in this registry.
 * @param hashAlgorithmName the hash algorithm name from the
 *   [Named Information Hash Algorithm Registry](https://www.iana.org/assignments/named-information/named-information.xhtml#hash-alg)
 *   or `null` if this algorithm does not exists in this registry.
 * @param fullySpecified `true` if this completely specifies an algorithm, `false` otherwise. See
 *   [Fully-Specified Algorithms for JOSE and COSE draft](https://datatracker.ietf.org/doc/draft-ietf-jose-fully-specified-algorithms/)
 *   for more information on what constitutes a fully specified algorithm.
 * @param curve the [EcCurve] used in the algorithm or `null` if not applicable or not a fully specified algorithm.
 * @param hashAlgorithm the hash algorithm in the algorithm or `null` if not applicable or not a fully specified algorithm.
 * @param isSigning `true` if the algorithm is for signing, `false` if not applicable or not a fully specified algorithm.
 * @param isKeyAgreement `true` if the algorithm is for key agreement, `false` if not applicable or not a fully specified algorithm.
 * @param isKeyEncapsulation `true` if the algorithm is for key encapsulation, `false` if not applicable or not a fully specified algorithm.
 * @param keySizeBits the RSA key size in bits or `null` if not applicable or not a fully specified algorithm.
 * @param description A human readable description of the algorithm.
 */
enum class Algorithm(
    val coseAlgorithmIdentifier: Int? = null,
    val joseAlgorithmIdentifier: String? = null,
    val hashAlgorithmName: String? = null,
    val fullySpecified: Boolean = false,
    val curve: EcCurve? = null,
    val hashAlgorithm: Algorithm? = null,
    val isSigning: Boolean = false,
    val isKeyAgreement: Boolean = false,
    val isKeyEncapsulation: Boolean = false,
    val keySizeBits: Int? = null,
    val description: String,
) {
    /** Used to indicate the algorithm is unset.  */
    UNSET(description = "Unset"),

    /** The algorithm identifier for signatures using ECDSA with SHA-256  */
    ES256(coseAlgorithmIdentifier = -7,
        description = "ECDSA with SHA-256"),

    /** The algorithm identifier for signatures using ECDSA with SHA-384  */
    ES384(coseAlgorithmIdentifier = -35,
        description = "ECDSA with SHA-384"),

    /** The algorithm identifier for signatures using ECDSA with SHA-512  */
    ES512(coseAlgorithmIdentifier = -36,
        description = "ECDSA with SHA-512"),

    /** The algorithm identifier for signatures using EdDSA  */
    EDDSA(coseAlgorithmIdentifier = -8, joseAlgorithmIdentifier = "EdDSA",
        description = "EdDSA"),

    /** SHA-1 Hash (insecure, shouldn't be used) */
    INSECURE_SHA1(coseAlgorithmIdentifier = -14,
        description = "SHA-1 (Insecure)"),

    /** SHA-2 256-bit Hash */
    SHA256(coseAlgorithmIdentifier = -16, hashAlgorithmName = "sha-256",
        description = "SHA-2 (256 bit)"),

    /** SHA-2 384-bit Hash */
    SHA384(coseAlgorithmIdentifier = -43, hashAlgorithmName = "sha-384",
        description = "SHA-2 (384 bit)"),

    /** SHA-2 512-bit Hash */
    SHA512(coseAlgorithmIdentifier = -44, hashAlgorithmName = "sha-512",
        description = "SHA-2 (512 bit)"),

    /** SHA-3 256-bit Hash */
    SHA3_256(hashAlgorithmName = "sha3-256",
        description = "SHA-3 (256 bit)"),

    /** SHA-3 384-bit Hash */
    SHA3_384(hashAlgorithmName = "sha3-384",
        description = "SHA-3 (384 bit)"),

    /** SHA-3 512-bit Hash */
    SHA3_512(hashAlgorithmName = "sha3-512",
        description = "SHA-3 (512 bit)"),

    /** HMAC w/ SHA-1 (insecure, shouldn't be used) */
    HMAC_INSECURE_SHA1(joseAlgorithmIdentifier = "HS1",  // Note: doesn't exist in COSE registry
        description = "HMAC with SHA-1"),

    /** HMAC w/ SHA-256 */
    HMAC_SHA256(coseAlgorithmIdentifier = 5, joseAlgorithmIdentifier = "HS256",
        description = "HMAC with SHA-256"),

    /** HMAC w/ SHA-384 */
    HMAC_SHA384(coseAlgorithmIdentifier = 6, joseAlgorithmIdentifier = "HS384",
        description = "HMAC with SHA-384"),

    /** HMAC w/ SHA-512 */
    HMAC_SHA512(coseAlgorithmIdentifier = 7, joseAlgorithmIdentifier = "HS512",
        description = "HMAC with SHA-512"),

    /** AES-GCM mode w/ 128-bit key, 128-bit tag */
    A128GCM(coseAlgorithmIdentifier = 1, joseAlgorithmIdentifier = "A128GCM",
        description = "AES-GCM mode w/ 128-bit key, 128-bit tag"),

    /** AES-GCM mode w/ 192-bit key, 128-bit tag */
    A192GCM(coseAlgorithmIdentifier = 2, joseAlgorithmIdentifier = "A192GCM",
        description = "AES-GCM mode w/ 192-bit key, 128-bit tag"),

    /** AES-GCM mode w/ 256-bit key, 128-bit tag */
    A256GCM(coseAlgorithmIdentifier = 3, joseAlgorithmIdentifier = "A256GCM",
        description = "AES-GCM mode w/ 256-bit key, 128-bit tag"),

    /** AES-CBC mode w/ 128-bit key and PKCS#7 padding */
    A128CBC(coseAlgorithmIdentifier = -65531, joseAlgorithmIdentifier = "A128CBC",
        description = "AES-CBC mode w/ 128-bit key and PKCS#7 padding"),

    /** AES-CBC mode w/ 192-bit key and PKCS#7 padding */
    A192CBC(coseAlgorithmIdentifier = -65530, joseAlgorithmIdentifier = "A192CBC",
        description = "AES-CBC mode w/ 192-bit key and PKCS#7 padding"),

    /** AES-CBC mode w/ 256-bit key and PKCS#7 padding */
    A256CBC(coseAlgorithmIdentifier = -65529, joseAlgorithmIdentifier = "A256CBC",
        description = "AES-CBC mode w/ 256-bit key and PKCS#7 padding"),

    /** AES-CBC mode w/ 128-bit key and HMAC-SHA-256 authenticated encryption (RFC 7518 Section 5.2) */
    A128CBC_HS256(joseAlgorithmIdentifier = "A128CBC-HS256",
        description = "AES-CBC w/ 128-bit key and HMAC-SHA-256"),

    /** AES-CBC mode w/ 192-bit key and HMAC-SHA-384 authenticated encryption (RFC 7518 Section 5.2) */
    A192CBC_HS384(joseAlgorithmIdentifier = "A192CBC-HS384",
        description = "AES-CBC w/ 192-bit key and HMAC-SHA-384"),

    /** AES-CBC mode w/ 256-bit key and HMAC-SHA-512 authenticated encryption (RFC 7518 Section 5.2) */
    A256CBC_HS512(joseAlgorithmIdentifier = "A256CBC-HS512",
        description = "AES-CBC w/ 256-bit key and HMAC-SHA-512"),

    /** ChaCha20/Poly1305 AEAD w/ 256-bit key, 96-bit nonce, 128-bit tag (RFC 8439). */
    CHACHA20_POLY1305(coseAlgorithmIdentifier = 24,
        description = "ChaCha20/Poly1305 w/ 256-bit key, 128-bit tag"),

    /** RSASSA-PKCS1-v1_5 using SHA-256 */
    RS256(coseAlgorithmIdentifier = -257, joseAlgorithmIdentifier = "RS256",
        description = "RSASSA-PKCS1-v1_5 using SHA-256",
        isSigning = true, hashAlgorithm = SHA256),

    /** RSASSA-PKCS1-v1_5 using SHA-384 */
    RS384(coseAlgorithmIdentifier = -258, joseAlgorithmIdentifier = "RS384",
        description = "RSASSA-PKCS1-v1_5 using SHA-384",
        isSigning = true, hashAlgorithm = SHA384),

    /** RSASSA-PKCS1-v1_5 using SHA-512 */
    RS512(coseAlgorithmIdentifier = -259, joseAlgorithmIdentifier = "RS512",
        description = "RSASSA-PKCS1-v1_5 using SHA-512",
        isSigning = true, hashAlgorithm = SHA512),

    /** RSASSA-PSS using SHA-256 and MGF1 with SHA-256 */
    PS256(coseAlgorithmIdentifier = -37, joseAlgorithmIdentifier = "PS256",
        description = "RSASSA-PSS using SHA-256 and MGF1 with SHA-256",
        isSigning = true, hashAlgorithm = SHA256),

    /** RSASSA-PSS using SHA-384 and MGF1 with SHA-384 */
    PS384(coseAlgorithmIdentifier = -38, joseAlgorithmIdentifier = "PS384",
        description = "RSASSA-PSS using SHA-384 and MGF1 with SHA-384",
        isSigning = true, hashAlgorithm = SHA384),

    /** RSASSA-PSS using SHA-512 and MGF1 with SHA-512 */
    PS512(coseAlgorithmIdentifier = -39, joseAlgorithmIdentifier = "PS512",
        description = "RSASSA-PSS using SHA-512 and MGF1 with SHA-512",
        isSigning = true, hashAlgorithm = SHA512),

    /** JWE key agreement with Elliptic Curve Diffie-Hellman Ephemeral Static (RFC 7518 Section 4.6). */
    ECDH_ES(joseAlgorithmIdentifier = "ECDH-ES",
        description = "ECDH-ES"),

    // Fully-specified algorithms start here, see also
    //  https://datatracker.ietf.org/doc/draft-ietf-jose-fully-specified-algorithms/
    //

    /** ECDSA using P-256 curve and SHA-256 */
    ESP256(coseAlgorithmIdentifier = -9, joseAlgorithmIdentifier = "ES256", fullySpecified = true,
        description = "ECDSA using P-256 curve and SHA-256",
        curve = EcCurve.P256, hashAlgorithm = SHA256, isSigning = true),

    /** ECDSA using P-384 curve and SHA-384 */
    ESP384(coseAlgorithmIdentifier = -51, joseAlgorithmIdentifier = "ES384", fullySpecified = true,
        description = "ECDSA using P-384 curve and SHA-384",
        curve = EcCurve.P384, hashAlgorithm = SHA384, isSigning = true),

    /** ECDSA using P-521 curve and SHA-512 */
    ESP512(coseAlgorithmIdentifier = -52, joseAlgorithmIdentifier = "ES512", fullySpecified = true,
        description = "ECDSA using P-521 curve and SHA-512",
        curve = EcCurve.P521, hashAlgorithm = SHA512, isSigning = true),

    /** ECDSA using BrainpoolP256r1 curve and SHA-256 */
    ESB256(coseAlgorithmIdentifier = -261, joseAlgorithmIdentifier = "ESB256", fullySpecified = true,
        description = "ECDSA using BrainpoolP256r1 curve and SHA-256",
        curve = EcCurve.BRAINPOOLP256R1, hashAlgorithm = SHA256, isSigning = true),

    /** ECDSA using BrainpoolP320r1 curve and SHA-384 */
    ESB320(coseAlgorithmIdentifier = -262, joseAlgorithmIdentifier = "ESB320", fullySpecified = true,
        description = "ECDSA using BrainpoolP320r1 curve and SHA-384",
        curve = EcCurve.BRAINPOOLP320R1, hashAlgorithm = SHA384, isSigning = true),

    /** ECDSA using BrainpoolP384r1 curve and SHA-384 */
    ESB384(coseAlgorithmIdentifier = -263, joseAlgorithmIdentifier = "ESB384", fullySpecified = true,
        description = "ECDSA using BrainpoolP384r1 curve and SHA-384",
        curve = EcCurve.BRAINPOOLP384R1, hashAlgorithm = SHA384, isSigning = true),

    /** ECDSA using BrainpoolP512r1 curve and SHA-512 */
    ESB512(coseAlgorithmIdentifier = -264, joseAlgorithmIdentifier = "ESB512", fullySpecified = true,
        description = "ECDSA using BrainpoolP512r1 curve and SHA-512",
        curve = EcCurve.BRAINPOOLP512R1, hashAlgorithm = SHA512, isSigning = true),

    /** EdDSA using Ed25519 curve */
    ED25519(coseAlgorithmIdentifier = -19, joseAlgorithmIdentifier = "Ed25519", fullySpecified = true,
        description = "EdDSA using Ed25519 curve",
        curve = EcCurve.ED25519, isSigning = true),

    /** EdDSA using Ed448 curve */
    ED448(coseAlgorithmIdentifier = -53, joseAlgorithmIdentifier = "Ed448", fullySpecified = true,
        description = "EdDSA using Ed448 curve",
        curve = EcCurve.ED448, isSigning = true),

    /** ECDH using P-256 curve without KDF */
    ECDH_P256(fullySpecified = true,
        description = "ECDH using P-256 curve without KDF", curve = EcCurve.P256,
        isKeyAgreement = true),

    /** ECDH using P-384 curve without KDF */
    ECDH_P384(fullySpecified = true,
        description = "ECDH using P-384 curve without KDF", curve = EcCurve.P384,
        isKeyAgreement = true),

    /** ECDH using P-521 curve without KDF */
    ECDH_P521(fullySpecified = true,
        description = "ECDH using P-521 curve without KDF", curve = EcCurve.P521,
        isKeyAgreement = true),

    /** ECDH using BrainpoolP256r1 curve without KDF */
    ECDH_BRAINPOOLP256R1(fullySpecified = true,
        description = "ECDH using BrainpoolP256r1 curve without KDF", curve = EcCurve.BRAINPOOLP256R1,
        isKeyAgreement = true),

    /** ECDH using BrainpoolP320r1 curve without KDF */
    ECDH_BRAINPOOLP320R1(fullySpecified = true,
        description = "ECDH using BrainpoolP320r1 curve without KDF", curve = EcCurve.BRAINPOOLP320R1,
        isKeyAgreement = true),

    /** ECDH using BrainpoolP384r1 curve without KDF */
    ECDH_BRAINPOOLP384R1(fullySpecified = true,
        description = "ECDH using BrainpoolP384r1 curve without KDF", curve = EcCurve.BRAINPOOLP384R1,
        isKeyAgreement = true),

    /** ECDH using BrainpoolP512r1 curve without KDF */
    ECDH_BRAINPOOLP512R1(fullySpecified = true,
        description = "ECDH using BrainpoolP512r1 curve without KDF", curve = EcCurve.BRAINPOOLP512R1,
        isKeyAgreement = true),

    /** ECDH using X25519 curve without KDF */
    ECDH_X25519(fullySpecified = true,
        description = "ECDH using X25519 curve without KDF", curve = EcCurve.X25519,
        isKeyAgreement = true),

    /** ECDH using X448 curve without KDF */
    ECDH_X448(fullySpecified = true,
        description = "ECDH using X448 curve without KDF", curve = EcCurve.X448,
        isKeyAgreement = true),

    /** Key purpose for Android Keystore attest keys (`PURPOSE_ATTEST_KEY`) used to sign key attestations. */
    ANDROID_KEYSTORE_ATTEST_KEY(
        description = "Android Keystore Attest Key",
        fullySpecified = true
    ),

    /** RSASSA-PKCS1-v1_5 using SHA-256 and 2048-bit key */
    RS256_2048(coseAlgorithmIdentifier = -257, joseAlgorithmIdentifier = "RS256", fullySpecified = true,
        description = "RSASSA-PKCS1-v1_5 using SHA-256 and 2048-bit key",
        hashAlgorithm = SHA256, isSigning = true, keySizeBits = 2048),

    /** RSASSA-PKCS1-v1_5 using SHA-256 and 3072-bit key */
    RS256_3072(coseAlgorithmIdentifier = -257, joseAlgorithmIdentifier = "RS256", fullySpecified = true,
        description = "RSASSA-PKCS1-v1_5 using SHA-256 and 3072-bit key",
        hashAlgorithm = SHA256, isSigning = true, keySizeBits = 3072),

    /** RSASSA-PKCS1-v1_5 using SHA-256 and 4096-bit key */
    RS256_4096(coseAlgorithmIdentifier = -257, joseAlgorithmIdentifier = "RS256", fullySpecified = true,
        description = "RSASSA-PKCS1-v1_5 using SHA-256 and 4096-bit key",
        hashAlgorithm = SHA256, isSigning = true, keySizeBits = 4096),

    /** RSASSA-PKCS1-v1_5 using SHA-384 and 3072-bit key */
    RS384_3072(coseAlgorithmIdentifier = -258, joseAlgorithmIdentifier = "RS384", fullySpecified = true,
        description = "RSASSA-PKCS1-v1_5 using SHA-384 and 3072-bit key",
        hashAlgorithm = SHA384, isSigning = true, keySizeBits = 3072),

    /** RSASSA-PKCS1-v1_5 using SHA-384 and 4096-bit key */
    RS384_4096(coseAlgorithmIdentifier = -258, joseAlgorithmIdentifier = "RS384", fullySpecified = true,
        description = "RSASSA-PKCS1-v1_5 using SHA-384 and 4096-bit key",
        hashAlgorithm = SHA384, isSigning = true, keySizeBits = 4096),

    /** RSASSA-PKCS1-v1_5 using SHA-512 and 4096-bit key */
    RS512_4096(coseAlgorithmIdentifier = -259, joseAlgorithmIdentifier = "RS512", fullySpecified = true,
        description = "RSASSA-PKCS1-v1_5 using SHA-512 and 4096-bit key",
        hashAlgorithm = SHA512, isSigning = true, keySizeBits = 4096),

    /** RSASSA-PSS using SHA-256, MGF1 with SHA-256, and 2048-bit key */
    PS256_2048(coseAlgorithmIdentifier = -37, joseAlgorithmIdentifier = "PS256", fullySpecified = true,
        description = "RSASSA-PSS using SHA-256, MGF1 with SHA-256, and 2048-bit key",
        hashAlgorithm = SHA256, isSigning = true, keySizeBits = 2048),

    /** RSASSA-PSS using SHA-256, MGF1 with SHA-256, and 3072-bit key */
    PS256_3072(coseAlgorithmIdentifier = -37, joseAlgorithmIdentifier = "PS256", fullySpecified = true,
        description = "RSASSA-PSS using SHA-256, MGF1 with SHA-256, and 3072-bit key",
        hashAlgorithm = SHA256, isSigning = true, keySizeBits = 3072),

    /** RSASSA-PSS using SHA-256, MGF1 with SHA-256, and 4096-bit key */
    PS256_4096(coseAlgorithmIdentifier = -37, joseAlgorithmIdentifier = "PS256", fullySpecified = true,
        description = "RSASSA-PSS using SHA-256, MGF1 with SHA-256, and 4096-bit key",
        hashAlgorithm = SHA256, isSigning = true, keySizeBits = 4096),

    /** RSASSA-PSS using SHA-384, MGF1 with SHA-384, and 3072-bit key */
    PS384_3072(coseAlgorithmIdentifier = -38, joseAlgorithmIdentifier = "PS384", fullySpecified = true,
        description = "RSASSA-PSS using SHA-384, MGF1 with SHA-384, and 3072-bit key",
        hashAlgorithm = SHA384, isSigning = true, keySizeBits = 3072),

    /** RSASSA-PSS using SHA-384, MGF1 with SHA-384, and 4096-bit key */
    PS384_4096(coseAlgorithmIdentifier = -38, joseAlgorithmIdentifier = "PS384", fullySpecified = true,
        description = "RSASSA-PSS using SHA-384, MGF1 with SHA-384, and 4096-bit key",
        hashAlgorithm = SHA384, isSigning = true, keySizeBits = 4096),

    /** RSASSA-PSS using SHA-512, MGF1 with SHA-512, and 4096-bit key */
    PS512_4096(coseAlgorithmIdentifier = -39, joseAlgorithmIdentifier = "PS512", fullySpecified = true,
        description = "RSASSA-PSS using SHA-512, MGF1 with SHA-512, and 4096-bit key",
        hashAlgorithm = SHA512, isSigning = true, keySizeBits = 4096),

    /** ML-DSA-44 post-quantum digital signature algorithm (FIPS 204). */
    ML_DSA_44(coseAlgorithmIdentifier = -48, joseAlgorithmIdentifier = "ML-DSA-44", fullySpecified = true,
        description = "ML-DSA-44", isSigning = true),

    /** ML-DSA-65 post-quantum digital signature algorithm (FIPS 204). */
    ML_DSA_65(coseAlgorithmIdentifier = -49, joseAlgorithmIdentifier = "ML-DSA-65", fullySpecified = true,
        description = "ML-DSA-65", isSigning = true),

    /** ML-DSA-87 post-quantum digital signature algorithm (FIPS 204). */
    ML_DSA_87(coseAlgorithmIdentifier = -50, joseAlgorithmIdentifier = "ML-DSA-87", fullySpecified = true,
        description = "ML-DSA-87", isSigning = true),

    /**
     * ML-DSA-44 + ECDSA P-256 with SHA-256 pre-hash composite signature algorithm
     * (draft-ietf-jose-pq-composite-sigs-07, TBD requested COSE ID -54).
     */
    ML_DSA_44_ES256(coseAlgorithmIdentifier = -54, joseAlgorithmIdentifier = "ML-DSA-44-ES256",
        fullySpecified = true, description = "ML-DSA-44-ES256", isSigning = true),

    /**
     * ML-DSA-65 + ECDSA P-256 with SHA-512 pre-hash composite signature algorithm
     * (draft-ietf-jose-pq-composite-sigs-07, TBD requested COSE ID -55).
     */
    ML_DSA_65_ES256(coseAlgorithmIdentifier = -55, joseAlgorithmIdentifier = "ML-DSA-65-ES256",
        fullySpecified = true, description = "ML-DSA-65-ES256", isSigning = true),

    /**
     * ML-DSA-65 + ECDSA P-384 with SHA-512 pre-hash composite signature algorithm
     * (draft-ietf-jose-pq-composite-sigs-07, TBD requested COSE ID -56).
     */
    ML_DSA_65_ES384(coseAlgorithmIdentifier = -56, joseAlgorithmIdentifier = "ML-DSA-65-ES384",
        fullySpecified = true, description = "ML-DSA-65-ES384", isSigning = true),

    /**
     * ML-DSA-87 + ECDSA P-384 with SHA-512 pre-hash composite signature algorithm
     * (draft-ietf-jose-pq-composite-sigs-07, TBD requested COSE ID -57).
     */
    ML_DSA_87_ES384(coseAlgorithmIdentifier = -57, joseAlgorithmIdentifier = "ML-DSA-87-ES384",
        fullySpecified = true, description = "ML-DSA-87-ES384", isSigning = true),

    /**
     * ML-DSA-44 + Ed25519 with SHA-512 pre-hash composite signature algorithm
     * (draft-ietf-jose-pq-composite-sigs-07, TBD requested COSE ID -58).
     */
    ML_DSA_44_ED25519(coseAlgorithmIdentifier = -58, joseAlgorithmIdentifier = "ML-DSA-44-Ed25519",
        fullySpecified = true, description = "ML-DSA-44-Ed25519", isSigning = true),

    /** ML-KEM-512 post-quantum key encapsulation mechanism (FIPS 203). */
    ML_KEM_512(coseAlgorithmIdentifier = null, joseAlgorithmIdentifier = "ML-KEM-512", fullySpecified = true,
        description = "ML-KEM-512", isKeyEncapsulation = true),

    /** ML-KEM-768 post-quantum key encapsulation mechanism (FIPS 203). */
    ML_KEM_768(coseAlgorithmIdentifier = null, joseAlgorithmIdentifier = "ML-KEM-768", fullySpecified = true,
        description = "ML-KEM-768", isKeyEncapsulation = true),

    /** ML-KEM-1024 post-quantum key encapsulation mechanism (FIPS 203). */
    ML_KEM_1024(coseAlgorithmIdentifier = null, joseAlgorithmIdentifier = "ML-KEM-1024", fullySpecified = true,
        description = "ML-KEM-1024", isKeyEncapsulation = true),

    /**
     * MLKEM768-P256 PQ/T hybrid key encapsulation mechanism
     * (`draft-irtf-cfrg-concrete-hybrid-kems-04` / `draft-ietf-hpke-pq-05`).
     */
    MLKEM768_P256(coseAlgorithmIdentifier = null, joseAlgorithmIdentifier = "MLKEM768-P256",
        fullySpecified = true, description = "MLKEM768-P256", isKeyEncapsulation = true),

    /**
     * MLKEM1024-P384 PQ/T hybrid key encapsulation mechanism
     * (`draft-irtf-cfrg-concrete-hybrid-kems-04` / `draft-ietf-hpke-pq-05`).
     */
    MLKEM1024_P384(coseAlgorithmIdentifier = null, joseAlgorithmIdentifier = "MLKEM1024-P384",
        fullySpecified = true, description = "MLKEM1024-P384", isKeyEncapsulation = true),

    /**
     * MLKEM768-X25519 (X-Wing) PQ/T hybrid key encapsulation mechanism
     * (`draft-irtf-cfrg-concrete-hybrid-kems-04` / `draft-ietf-hpke-pq-05`).
     */
    MLKEM768_X25519(coseAlgorithmIdentifier = null, joseAlgorithmIdentifier = "MLKEM768-X25519",
        fullySpecified = true, description = "MLKEM768-X25519 (X-Wing)", isKeyEncapsulation = true),

    /**
     * JWE Integrated Encryption with HPKE using DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
     * and AES-128-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 1).
     */
    HPKE_0(joseAlgorithmIdentifier = "HPKE-0", fullySpecified = true,
        description = "HPKE-0 (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using DHKEM(P-384, HKDF-SHA384), HKDF-SHA384,
     * and AES-256-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 1).
     */
    HPKE_1(joseAlgorithmIdentifier = "HPKE-1", fullySpecified = true,
        description = "HPKE-1 (DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using DHKEM(P-521, HKDF-SHA512), HKDF-SHA512,
     * and AES-256-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 1).
     */
    HPKE_2(joseAlgorithmIdentifier = "HPKE-2", fullySpecified = true,
        description = "HPKE-2 (DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, AES-256-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
     * and AES-128-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 1).
     */
    HPKE_3(joseAlgorithmIdentifier = "HPKE-3", fullySpecified = true,
        description = "HPKE-3 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
     * and ChaCha20Poly1305 (`draft-ietf-jose-hpke-encrypt-22` Table 1).
     */
    HPKE_4(joseAlgorithmIdentifier = "HPKE-4", fullySpecified = true,
        description = "HPKE-4 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305)"),

    /**
     * JWE Integrated Encryption with HPKE using DHKEM(X448, HKDF-SHA512), HKDF-SHA512,
     * and AES-256-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 1).
     */
    HPKE_5(joseAlgorithmIdentifier = "HPKE-5", fullySpecified = true,
        description = "HPKE-5 (DHKEM(X448, HKDF-SHA512), HKDF-SHA512, AES-256-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using DHKEM(X448, HKDF-SHA512), HKDF-SHA512,
     * and ChaCha20Poly1305 (`draft-ietf-jose-hpke-encrypt-22` Table 1).
     */
    HPKE_6(joseAlgorithmIdentifier = "HPKE-6", fullySpecified = true,
        description = "HPKE-6 (DHKEM(X448, HKDF-SHA512), HKDF-SHA512, ChaCha20Poly1305)"),

    /**
     * JWE Integrated Encryption with HPKE using DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 1).
     */
    HPKE_7(joseAlgorithmIdentifier = "HPKE-7", fullySpecified = true,
        description = "HPKE-7 (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
     * and AES-128-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 2).
     */
    HPKE_0_KE(joseAlgorithmIdentifier = "HPKE-0-KE", fullySpecified = true,
        description = "HPKE-0-KE (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM)"),

    /**
     * JWE Key Encryption with HPKE using DHKEM(P-384, HKDF-SHA384), HKDF-SHA384,
     * and AES-256-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 2).
     */
    HPKE_1_KE(joseAlgorithmIdentifier = "HPKE-1-KE", fullySpecified = true,
        description = "HPKE-1-KE (DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using DHKEM(P-521, HKDF-SHA512), HKDF-SHA512,
     * and AES-256-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 2).
     */
    HPKE_2_KE(joseAlgorithmIdentifier = "HPKE-2-KE", fullySpecified = true,
        description = "HPKE-2-KE (DHKEM(P-521, HKDF-SHA512), HKDF-SHA512, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
     * and AES-128-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 2).
     */
    HPKE_3_KE(joseAlgorithmIdentifier = "HPKE-3-KE", fullySpecified = true,
        description = "HPKE-3-KE (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM)"),

    /**
     * JWE Key Encryption with HPKE using DHKEM(X448, HKDF-SHA512), HKDF-SHA512,
     * and AES-256-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 2).
     */
    HPKE_5_KE(joseAlgorithmIdentifier = "HPKE-5-KE", fullySpecified = true,
        description = "HPKE-5-KE (DHKEM(X448, HKDF-SHA512), HKDF-SHA512, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-encrypt-22` Table 2).
     */
    HPKE_7_KE(joseAlgorithmIdentifier = "HPKE-7-KE", fullySpecified = true,
        description = "HPKE-7-KE (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using MLKEM768-P256, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 1).
     */
    HPKE_8(joseAlgorithmIdentifier = "HPKE-8", fullySpecified = true,
        description = "HPKE-8 (MLKEM768-P256, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using MLKEM768-X25519, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 1).
     */
    HPKE_9(joseAlgorithmIdentifier = "HPKE-9", fullySpecified = true,
        description = "HPKE-9 (MLKEM768-X25519, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using MLKEM1024-P384, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 1).
     */
    HPKE_10(joseAlgorithmIdentifier = "HPKE-10", fullySpecified = true,
        description = "HPKE-10 (MLKEM1024-P384, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using ML-KEM-768, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 2).
     */
    HPKE_12(joseAlgorithmIdentifier = "HPKE-12", fullySpecified = true,
        description = "HPKE-12 (ML-KEM-768, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Integrated Encryption with HPKE using ML-KEM-1024, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 2).
     */
    HPKE_13(joseAlgorithmIdentifier = "HPKE-13", fullySpecified = true,
        description = "HPKE-13 (ML-KEM-1024, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using MLKEM768-P256, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 3).
     */
    HPKE_8_KE(joseAlgorithmIdentifier = "HPKE-8-KE", fullySpecified = true,
        description = "HPKE-8-KE (MLKEM768-P256, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using MLKEM768-X25519, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 3).
     */
    HPKE_9_KE(joseAlgorithmIdentifier = "HPKE-9-KE", fullySpecified = true,
        description = "HPKE-9-KE (MLKEM768-X25519, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using MLKEM1024-P384, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 3).
     */
    HPKE_10_KE(joseAlgorithmIdentifier = "HPKE-10-KE", fullySpecified = true,
        description = "HPKE-10-KE (MLKEM1024-P384, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using ML-KEM-768, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 4).
     */
    HPKE_12_KE(joseAlgorithmIdentifier = "HPKE-12-KE", fullySpecified = true,
        description = "HPKE-12-KE (ML-KEM-768, SHAKE256, AES-256-GCM)"),

    /**
     * JWE Key Encryption with HPKE using ML-KEM-1024, SHAKE256,
     * and AES-256-GCM (`draft-ietf-jose-hpke-pq-pqt-02` Table 4).
     */
    HPKE_13_KE(joseAlgorithmIdentifier = "HPKE-13-KE", fullySpecified = true,
        description = "HPKE-13-KE (ML-KEM-1024, SHAKE256, AES-256-GCM)"),

    ;

    /** Whether this is an ML-DSA post-quantum signature algorithm. */
    val isMlDsa: Boolean
        get() = when (this) {
            ML_DSA_44, ML_DSA_65, ML_DSA_87 -> true
            else -> false
        }

    /** Whether this is a PQ/T hybrid composite signature algorithm. */
    val isHybridSigning: Boolean
        get() = when (this) {
            ML_DSA_44_ES256,
            ML_DSA_65_ES256,
            ML_DSA_65_ES384,
            ML_DSA_87_ES384,
            ML_DSA_44_ED25519 -> true
            else -> false
        }

    /** Whether this is an ML-KEM post-quantum key encapsulation mechanism algorithm. */
    val isMlKem: Boolean
        get() = when (this) {
            ML_KEM_512, ML_KEM_768, ML_KEM_1024 -> true
            else -> false
        }

    /** Whether this is a PQ/T hybrid key encapsulation mechanism algorithm. */
    val isHybridKem: Boolean
        get() = when (this) {
            MLKEM768_P256, MLKEM1024_P384, MLKEM768_X25519 -> true
            else -> false
        }

    /**
     * Whether this is a JOSE-HPKE Integrated Encryption algorithm
     * (`draft-ietf-jose-hpke-encrypt-22` Table 1 or `draft-ietf-jose-hpke-pq-pqt-02` Tables 1-2).
     */
    val isJoseHpkeIntegrated: Boolean
        get() = when (this) {
            HPKE_0, HPKE_1, HPKE_2, HPKE_3, HPKE_4, HPKE_5, HPKE_6, HPKE_7,
            HPKE_8, HPKE_9, HPKE_10, HPKE_12, HPKE_13 -> true
            else -> false
        }

    /**
     * Whether this is a JOSE-HPKE Key Encryption algorithm
     * (`draft-ietf-jose-hpke-encrypt-22` Table 2 or `draft-ietf-jose-hpke-pq-pqt-02` Tables 3-4).
     */
    val isJoseHpkeKeyEncryption: Boolean
        get() = when (this) {
            HPKE_0_KE, HPKE_1_KE, HPKE_2_KE, HPKE_3_KE, HPKE_5_KE, HPKE_7_KE,
            HPKE_8_KE, HPKE_9_KE, HPKE_10_KE, HPKE_12_KE, HPKE_13_KE -> true
            else -> false
        }

    /** Whether this is a JOSE-HPKE algorithm (Integrated Encryption or Key Encryption). */
    val isJoseHpke: Boolean
        get() = isJoseHpkeIntegrated || isJoseHpkeKeyEncryption

    /**
     * Whether this is a quantum-resistant (pure PQ or PQ/T hybrid) JOSE-HPKE algorithm
     * (`draft-ietf-jose-hpke-pq-pqt-02`).
     */
    val isJoseHpkeQuantumResistant: Boolean
        get() = when (this) {
            HPKE_8, HPKE_9, HPKE_10, HPKE_12, HPKE_13,
            HPKE_8_KE, HPKE_9_KE, HPKE_10_KE, HPKE_12_KE, HPKE_13_KE -> true
            else -> false
        }

    /**
     * The underlying [Hpke.CipherSuite] for a JOSE-HPKE algorithm, or `null` if this algorithm
     * is not a JOSE-HPKE algorithm.
     */
    val hpkeCipherSuite: Hpke.CipherSuite?
        get() = when (this) {
            HPKE_0, HPKE_0_KE -> Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM
            HPKE_1, HPKE_1_KE -> Hpke.CipherSuite.DHKEM_P384_HKDF_SHA384_HKDF_SHA384_AES_256_GCM
            HPKE_2, HPKE_2_KE -> Hpke.CipherSuite.DHKEM_P521_HKDF_SHA512_HKDF_SHA512_AES_256_GCM
            HPKE_3, HPKE_3_KE -> Hpke.CipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM
            HPKE_4 -> Hpke.CipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305
            HPKE_5, HPKE_5_KE -> Hpke.CipherSuite.DHKEM_X448_HKDF_SHA512_HKDF_SHA512_AES_256_GCM
            HPKE_6 -> Hpke.CipherSuite.DHKEM_X448_HKDF_SHA512_HKDF_SHA512_CHACHA20_POLY1305
            HPKE_7, HPKE_7_KE -> Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_256_GCM
            HPKE_8, HPKE_8_KE -> Hpke.CipherSuite.MLKEM768_P256_SHAKE256_AES_256_GCM
            HPKE_9, HPKE_9_KE -> Hpke.CipherSuite.MLKEM768_X25519_SHAKE256_AES_256_GCM
            HPKE_10, HPKE_10_KE -> Hpke.CipherSuite.MLKEM1024_P384_SHAKE256_AES_256_GCM
            HPKE_12, HPKE_12_KE -> Hpke.CipherSuite.ML_KEM_768_SHAKE256_AES_256_GCM
            HPKE_13, HPKE_13_KE -> Hpke.CipherSuite.ML_KEM_1024_SHAKE256_AES_256_GCM
            else -> null
        }

    companion object {
        private val coseIdentifierToAlgorithm: Map<Int, Algorithm> by lazy {
            buildMap {
                enumEntries<Algorithm>().forEach {
                    if (it.coseAlgorithmIdentifier != null && !containsKey(it.coseAlgorithmIdentifier)) {
                        put(it.coseAlgorithmIdentifier, it)
                    }
                }
            }
        }

        private val joseIdentifierToAlgorithm: Map<String, Algorithm> by lazy {
            buildMap {
                enumEntries<Algorithm>().forEach {
                    if (it.joseAlgorithmIdentifier != null && !containsKey(it.joseAlgorithmIdentifier)) {
                        put(it.joseAlgorithmIdentifier, it)
                    }
                }
            }
        }

        private val hashIdentifierToAlgorithm: Map<String, Algorithm> by lazy {
            buildMap {
                enumEntries<Algorithm>().forEach {
                    if (it.hashAlgorithmName != null) {
                        put(it.hashAlgorithmName, it)
                    }
                }
            }
        }

        private val nameToAlgorithm: Map<String, Algorithm> by lazy {
            buildMap {
                enumEntries<Algorithm>().forEach {
                    put(it.name, it)
                }
            }
        }

        /**
         * Creates a [Algorithm] from a
         * [COSE algorithm identifier](https://www.iana.org/assignments/cose/cose.xhtml#algorithms).
         *
         * @param coseAlgorithmIdentifier the COSE identifier.
         * @return the matching [Algorithm].
         * @throws IllegalArgumentException if the identifier isn't in the [Algorithm] enumeration.
         */
        fun fromCoseAlgorithmIdentifier(coseAlgorithmIdentifier: Int): Algorithm =
            coseIdentifierToAlgorithm.get(coseAlgorithmIdentifier)
                ?: throw IllegalArgumentException("No algorithm with COSE identifier $coseAlgorithmIdentifier")

        /**
         * Creates an [Algorithm] from a
         * [JOSE algorithm identifier](https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms).
         *
         * @param joseAlgorithmIdentifier the JOSE identifier.
         * @return the matching [Algorithm].
         * @throws IllegalArgumentException if there is no corresponding value.
         */
        fun fromJoseAlgorithmIdentifier(joseAlgorithmIdentifier: String): Algorithm =
            joseIdentifierToAlgorithm.get(joseAlgorithmIdentifier)
                ?: throw IllegalArgumentException("No algorithm with JOSE identifier $joseAlgorithmIdentifier")

        /**
         * Creates an [Algorithm] from a hash algorithm identifier from the
         * [Named Information Hash Algorithm Registry](https://www.iana.org/assignments/named-information/named-information.xhtml#hash-alg).
         *
         * @param hashAlgorithmIdentifier the hash algorithm identifier.
         * @return the matching [Algorithm].
         * @throws IllegalArgumentException if there is no corresponding value.
         */
        fun fromHashAlgorithmIdentifier(hashAlgorithmIdentifier: String): Algorithm =
            hashIdentifierToAlgorithm.get(hashAlgorithmIdentifier)
                ?: throw IllegalArgumentException("No hash algorithm for $hashAlgorithmIdentifier")

        /**
         * Creates an [Algorithm] from its name.
         *
         * @param name name of the algorithm.
         * @return the matching [Algorithm].
         * @throws IllegalArgumentException if there is no corresponding value.
         */
        fun fromName(name: String): Algorithm {
            return nameToAlgorithm.get(name)
                ?: throw IllegalArgumentException("No algorithm for name $name")
        }
    }

}