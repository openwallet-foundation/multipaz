package org.multipaz.request

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.toBase64Url
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

class OpenID4VPRequesterIdentityTest {
    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private fun generalName(tag: Int, value: String) = ASN1TaggedObject(
        ASN1TagClass.CONTEXT_SPECIFIC,
        ASN1Encoding.PRIMITIVE,
        tag,
        value.encodeToByteString()
    )

    private suspend fun certChain(subjectAltNames: List<ASN1TaggedObject>?): X509CertChain {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val builder = X509Cert.Builder(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Verifier"),
            issuer = X500Name.fromName("CN=Verifier"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        )
        if (subjectAltNames != null) {
            builder.addExtension(
                OID.X509_EXTENSION_SUBJECT_ALT_NAME.oid,
                false,
                ASN1.encode(ASN1Sequence(subjectAltNames))
            )
        }
        return X509CertChain(listOf(builder.build()))
    }

    @Test
    fun subjectAlternativeNameDnsNamesSkipsOtherNames() = runTest {
        val chain = certChain(
            listOf(
                generalName(2, "verifier.example"),
                generalName(6, "https://verifier.example"),
                generalName(2, "other.example"),
            )
        )
        assertEquals(
            listOf("verifier.example", "other.example"),
            chain.certificates.first().subjectAlternativeNameDnsNames
        )
    }

    @Test
    fun subjectAlternativeNameDnsNamesWithoutExtension() = runTest {
        assertEquals(emptyList(), certChain(null).certificates.first().subjectAlternativeNameDnsNames)
    }

    @Test
    fun x509SanDnsMatchingAnyDnsName() = runTest {
        val chain = certChain(listOf(generalName(2, "verifier.example"), generalName(2, "other.example")))
        val identity = OpenID4VPRequesterIdentity.fromSignedRequest(chain, "x509_san_dns:other.example")
        assertEquals("x509_san_dns:other.example", identity.clientId)
        assertEquals(chain, identity.certChain)
    }

    @Test
    fun x509SanDnsMatchesIgnoringCase() = runTest {
        val chain = certChain(listOf(generalName(2, "Verifier.Example")))
        OpenID4VPRequesterIdentity.fromSignedRequest(chain, "x509_san_dns:verifier.example")
    }

    @Test
    fun x509SanDnsNotInCertificateIsRejected() = runTest {
        val chain = certChain(listOf(generalName(2, "verifier.example")))
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPRequesterIdentity.fromSignedRequest(chain, "x509_san_dns:impersonated.example")
        }
    }

    @Test
    fun x509SanDnsOnlyInOtherNameTypesIsRejected() = runTest {
        val chain = certChain(listOf(generalName(6, "verifier.example")))
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPRequesterIdentity.fromSignedRequest(chain, "x509_san_dns:verifier.example")
        }
    }

    @Test
    fun x509SanDnsWithoutSubjectAlternativeNameIsRejected() = runTest {
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPRequesterIdentity.fromSignedRequest(certChain(null), "x509_san_dns:verifier.example")
        }
    }

    @Test
    fun x509SanDnsWithEmptyNameIsRejected() = runTest {
        val chain = certChain(listOf(generalName(2, "")))
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPRequesterIdentity.fromSignedRequest(chain, "x509_san_dns:")
        }
    }

    @Test
    fun x509SanDnsWithLowercaseSanAndUppercaseClientIdMatches() = runTest {
        val chain = certChain(listOf(generalName(2, "verifier.example")))
        val identity = OpenID4VPRequesterIdentity.fromSignedRequest(chain, "x509_san_dns:Verifier.Example")
        assertEquals("x509_san_dns:Verifier.Example", identity.clientId)
        assertEquals(chain, identity.certChain)
    }

    @Test
    fun x509HashMatchingLeafCertificateIsAccepted() = runTest {
        val chain = certChain(null)
        val leafHash = Crypto.digest(
            Algorithm.SHA256,
            chain.certificates.first().encoded.toByteArray()
        ).toBase64Url()
        val clientId = "x509_hash:$leafHash"
        val identity = OpenID4VPRequesterIdentity.fromSignedRequest(chain, clientId)
        assertEquals(clientId, identity.clientId)
        assertEquals(chain, identity.certChain)
    }

    @Test
    fun x509HashMismatchedOrPaddedIsRejected() = runTest {
        val chain = certChain(null)
        val leafHash = Crypto.digest(
            Algorithm.SHA256,
            chain.certificates.first().encoded.toByteArray()
        ).toBase64Url()
        for (badClientId in listOf(
            "x509_hash:",
            "x509_hash:wronghash",
            "x509_hash:$leafHash=",
            "x509_hash:$leafHash==",
        )) {
            assertFailsWith<IllegalArgumentException>(badClientId) {
                OpenID4VPRequesterIdentity.fromSignedRequest(chain, badClientId)
            }
        }
    }

    @Test
    fun emptyCertificateChainIsRejected() = runTest {
        val emptyChain = X509CertChain(emptyList())
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPRequesterIdentity.fromSignedRequest(emptyChain, "x509_san_dns:verifier.example")
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPRequesterIdentity.fromSignedRequest(emptyChain, "x509_hash:abc")
        }
    }

    @Test
    fun wildcardAndMalformedX509SanDnsNamesAreRejected() = runTest {
        val wildcardChain = certChain(listOf(generalName(2, "*.example.com")))
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPRequesterIdentity.fromSignedRequest(wildcardChain, "x509_san_dns:*.example.com")
        }

        for (badDnsName in listOf("a/b", "a:8443", "a b", "*.example.com")) {
            val chain = certChain(listOf(generalName(2, badDnsName)))
            assertFailsWith<IllegalArgumentException>(badDnsName) {
                OpenID4VPRequesterIdentity.fromSignedRequest(chain, "x509_san_dns:$badDnsName")
            }
        }
    }

    @Test
    fun constructedDnsNameInSanExtensionIsRejected() = runTest {
        val constructedDns = ASN1TaggedObject(
            ASN1TagClass.CONTEXT_SPECIFIC,
            ASN1Encoding.CONSTRUCTED,
            2,
            "verifier.example".encodeToByteString()
        )
        val chain = certChain(listOf(constructedDns))
        assertEquals(emptyList(), chain.certificates.first().subjectAlternativeNameDnsNames)
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPRequesterIdentity.fromSignedRequest(chain, "x509_san_dns:verifier.example")
        }
    }

    @Test
    fun nonSequenceSanExtensionIsRejected() = runTest {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val cert = X509Cert.Builder(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Verifier"),
            issuer = X500Name.fromName("CN=Verifier"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ).addExtension(
            OID.X509_EXTENSION_SUBJECT_ALT_NAME.oid,
            false,
            ASN1.encode(ASN1Integer(1))
        ).build()
        assertFailsWith<IllegalArgumentException> {
            cert.subjectAlternativeNameDnsNames
        }
    }

    @Test
    fun disallowedAndUnprefixedClientIdsAreRejected() = runTest {
        val chain = certChain(
            listOf(
                generalName(2, "bank.example"),
                generalName(6, "https://bank.example"),
            )
        )
        for (disallowedClientId in listOf(
            "origin:https://bank.example",
            "web-origin:https://bank.example",
            "redirect_uri:https://bank.example/cb",
            "decentralized_identifier:did:web:bank.example",
            "verifier_attestation:bank.example",
            "openid_federation:https://bank.example",
            "x509_san_uri:https://bank.example",
            "bank.example",
            "https://bank.example",
            "",
            "   ",
        )) {
            assertFailsWith<IllegalArgumentException>(disallowedClientId) {
                OpenID4VPRequesterIdentity.fromSignedRequest(chain, disallowedClientId)
            }
        }
    }
}
