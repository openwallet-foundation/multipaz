# Bouncy Castle classes and members accessed via reflection by BouncyCastlePqc.
# Each rule is gated with -if so R8 only retains these classes when BouncyCastlePqc
# is reachable in the app (and is a no-op when bcprov is not on the classpath).

# --- Shared Bouncy Castle core crypto types ---

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.KeyGenerationParameters

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.AsymmetricCipherKeyPair {
    public org.bouncycastle.crypto.params.AsymmetricKeyParameter getPublic();
    public org.bouncycastle.crypto.params.AsymmetricKeyParameter getPrivate();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep interface org.bouncycastle.crypto.CipherParameters

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.AsymmetricKeyParameter

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.ParametersWithContext {
    public <init>(org.bouncycastle.crypto.CipherParameters, byte[]);
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep interface org.bouncycastle.crypto.SecretWithEncapsulation {
    public byte[] getSecret();
    public byte[] getEncapsulation();
}

# --- ML-DSA (Bouncy Castle 1.87+ org.bouncycastle.crypto.*) ---

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.MLDSAParameters {
    public static final org.bouncycastle.crypto.params.MLDSAParameters ml_dsa_44;
    public static final org.bouncycastle.crypto.params.MLDSAParameters ml_dsa_65;
    public static final org.bouncycastle.crypto.params.MLDSAParameters ml_dsa_87;
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters {
    public <init>(java.security.SecureRandom, org.bouncycastle.crypto.params.MLDSAParameters);
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator {
    public <init>();
    public void init(org.bouncycastle.crypto.KeyGenerationParameters);
    public org.bouncycastle.crypto.AsymmetricCipherKeyPair generateKeyPair();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.MLDSAPublicKeyParameters {
    public <init>(org.bouncycastle.crypto.params.MLDSAParameters, byte[]);
    public byte[] getEncoded();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters {
    public <init>(org.bouncycastle.crypto.params.MLDSAParameters, byte[]);
    public byte[] getEncoded();
    public byte[] getSeed();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.signers.MLDSASigner {
    public <init>();
    public void init(boolean, org.bouncycastle.crypto.CipherParameters);
    public void update(byte[], int, int);
    public byte[] generateSignature();
    public boolean verifySignature(byte[]);
}

# --- ML-KEM (Bouncy Castle 1.87+ org.bouncycastle.crypto.*) ---

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.MLKEMParameters {
    public static final org.bouncycastle.crypto.params.MLKEMParameters ml_kem_512;
    public static final org.bouncycastle.crypto.params.MLKEMParameters ml_kem_768;
    public static final org.bouncycastle.crypto.params.MLKEMParameters ml_kem_1024;
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters {
    public <init>(java.security.SecureRandom, org.bouncycastle.crypto.params.MLKEMParameters);
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator {
    public <init>();
    public void init(org.bouncycastle.crypto.KeyGenerationParameters);
    public org.bouncycastle.crypto.AsymmetricCipherKeyPair generateKeyPair();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.MLKEMPublicKeyParameters {
    public <init>(org.bouncycastle.crypto.params.MLKEMParameters, byte[]);
    public byte[] getEncoded();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters {
    public <init>(org.bouncycastle.crypto.params.MLKEMParameters, byte[]);
    public byte[] getEncoded();
    public byte[] getSeed();
    public byte[] getPublicKey();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.kems.MLKEMGenerator {
    public <init>(java.security.SecureRandom);
    public org.bouncycastle.crypto.SecretWithEncapsulation generateEncapsulated(org.bouncycastle.crypto.params.AsymmetricKeyParameter);
    public org.bouncycastle.crypto.SecretWithEncapsulation internalGenerateEncapsulated(org.bouncycastle.crypto.params.AsymmetricKeyParameter, byte[]);
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.kems.MLKEMExtractor {
    public <init>(org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters);
    public byte[] extractSecret(byte[]);
}

# --- ML-DSA (legacy Bouncy Castle <= 1.83 org.bouncycastle.pqc.crypto.mldsa.*) ---

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters {
    public static final org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters ml_dsa_44;
    public static final org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters ml_dsa_65;
    public static final org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters ml_dsa_87;
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters {
    public <init>(java.security.SecureRandom, org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters);
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator {
    public <init>();
    public void init(org.bouncycastle.crypto.KeyGenerationParameters);
    public org.bouncycastle.crypto.AsymmetricCipherKeyPair generateKeyPair();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters {
    public <init>(org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters, byte[]);
    public byte[] getEncoded();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters {
    public <init>(org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters, byte[]);
    public byte[] getEncoded();
    public byte[] getSeed();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mldsa.MLDSASigner {
    public <init>();
    public void init(boolean, org.bouncycastle.crypto.CipherParameters);
    public void update(byte[], int, int);
    public byte[] generateSignature();
    public boolean verifySignature(byte[]);
}

# --- ML-KEM (legacy Bouncy Castle <= 1.83 org.bouncycastle.pqc.crypto.mlkem.*) ---

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters {
    public static final org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters ml_kem_512;
    public static final org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters ml_kem_768;
    public static final org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters ml_kem_1024;
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters {
    public <init>(java.security.SecureRandom, org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters);
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator {
    public <init>();
    public void init(org.bouncycastle.crypto.KeyGenerationParameters);
    public org.bouncycastle.crypto.AsymmetricCipherKeyPair generateKeyPair();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters {
    public <init>(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters, byte[]);
    public byte[] getEncoded();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters {
    public <init>(org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters, byte[]);
    public byte[] getEncoded();
    public byte[] getSeed();
    public byte[] getPublicKey();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator {
    public <init>(java.security.SecureRandom);
    public org.bouncycastle.crypto.SecretWithEncapsulation generateEncapsulated(org.bouncycastle.crypto.params.AsymmetricKeyParameter);
    public org.bouncycastle.crypto.SecretWithEncapsulation internalGenerateEncapsulated(org.bouncycastle.crypto.params.AsymmetricKeyParameter, byte[]);
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor {
    public <init>(org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters);
    public byte[] extractSecret(byte[]);
}

# --- EC & X25519 scalar derivation (Hybrid KEM) ---

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.ec.CustomNamedCurves {
    public static org.bouncycastle.asn1.x9.X9ECParameters getByName(java.lang.String);
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.asn1.x9.X9ECParameters {
    public org.bouncycastle.math.ec.ECPoint getG();
    public java.math.BigInteger getN();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.math.ec.ECPoint {
    public org.bouncycastle.math.ec.ECPoint multiply(java.math.BigInteger);
    public org.bouncycastle.math.ec.ECPoint normalize();
    public org.bouncycastle.math.ec.ECFieldElement getAffineXCoord();
    public org.bouncycastle.math.ec.ECFieldElement getAffineYCoord();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.math.ec.ECFieldElement {
    public byte[] getEncoded();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.X25519PrivateKeyParameters {
    public <init>(byte[], int);
    public org.bouncycastle.crypto.params.X25519PublicKeyParameters generatePublicKey();
}

-if class org.multipaz.crypto.BouncyCastlePqc
-keep class org.bouncycastle.crypto.params.X25519PublicKeyParameters {
    public byte[] getEncoded();
}
