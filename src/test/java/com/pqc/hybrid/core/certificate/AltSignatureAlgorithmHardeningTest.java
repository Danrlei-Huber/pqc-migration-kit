package com.pqc.hybrid.core.certificate;

import com.pqc.hybrid.core.BaseTest;
import com.pqc.hybrid.core.common.oid.AlgorithmOIDRegistry;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.exception.InvalidSignatureException;
import com.pqc.hybrid.core.keygen.HybridKeyGenerator;
import com.pqc.hybrid.core.keygen.HybridKeyPair;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * verifyAltSignature only lets ML-DSA-44/65/87 (absent parameters, same parameter set as the
 * issuer's alternative key) reach the provider: the algorithm is chosen by the certificate.
 */
@DisplayName("verifyAltSignature — altSignatureAlgorithm hardening")
class AltSignatureAlgorithmHardeningTest extends BaseTest {

    private static HybridKeyPair mldsa65;
    private static HybridKeyPair mldsa44;

    @BeforeAll
    static void generateKeys() {
        CryptographicProviderFactory.initialize();
        mldsa65 = HybridKeyGenerator.generate(
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_65));
        mldsa44 = HybridKeyGenerator.generate(
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44));
    }

    private static ContentSigner signer(String alg, PrivateKey key) throws Exception {
        return new JcaContentSignerBuilder(alg).setProvider(CryptographicProviderFactory.getProvider()).build(key);
    }

    /** Self-signed Catalyst certificate built natively by BouncyCastle with the given alt pair. */
    private static X509Certificate catalyst(PublicKey altPub, PrivateKey altPriv, String altSigAlg)
            throws Exception {
        X500Name dn = new X500Name("CN=alt-hardening");
        Date now = new Date();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(dn, BigInteger.ONE,
                new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000), dn,
                mldsa65.getClassicalPublicKey());
        b.addExtension(Extension.subjectAltPublicKeyInfo, false,
                SubjectPublicKeyInfo.getInstance(altPub.getEncoded()));
        X509CertificateHolder h = b.build(signer("SHA256withECDSA", mldsa65.getClassicalPrivateKey()),
                false, signer(altSigAlg, altPriv));
        return new JcaX509CertificateConverter().setProvider(CryptographicProviderFactory.getProvider())
                .getCertificate(h);
    }

    /**
     * Certificate carrying the three alt extensions with the given altSignatureAlgorithm and a
     * dummy altSignatureValue: the algorithm check happens before any cryptographic verification.
     */
    private static X509Certificate withAltAlgorithm(AlgorithmIdentifier alg) throws Exception {
        X500Name dn = new X500Name("CN=alt-hardening");
        Date now = new Date();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(dn, BigInteger.TWO,
                new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000), dn,
                mldsa65.getClassicalPublicKey());
        b.addExtension(Extension.subjectAltPublicKeyInfo, false,
                SubjectPublicKeyInfo.getInstance(mldsa65.getPQCPublicKey().getEncoded()));
        b.addExtension(Extension.altSignatureAlgorithm, false, alg);
        b.addExtension(Extension.altSignatureValue, false, new DERBitString(new byte[]{1, 2, 3}));
        return new JcaX509CertificateConverter().setProvider(CryptographicProviderFactory.getProvider())
                .getCertificate(b.build(signer("SHA256withECDSA", mldsa65.getClassicalPrivateKey())));
    }

    @Test
    @DisplayName("a genuine ML-DSA-65 alternative signature still verifies")
    void genuine_mldsa_signature_verifies() throws Exception {
        X509Certificate c = catalyst(mldsa65.getPQCPublicKey(), mldsa65.getPQCPrivateKey(), "ML-DSA-65");
        assertThat(HybridCertificateValidator.verifyAltSignature(c, mldsa65.getPQCPublicKey())).isTrue();
    }

    @Test
    @DisplayName("a classical (ECDSA) 'alternative' signature is refused, not verified")
    void classical_alt_signature_is_refused() throws Exception {
        // A downgrade: the PQC layer is really ECDSA. The signature itself is cryptographically
        // valid, so before the hardening verifyAltSignature returned true here.
        X509Certificate c = catalyst(mldsa44.getClassicalPublicKey(), mldsa44.getClassicalPrivateKey(),
                "SHA256withECDSA");
        assertThatThrownBy(() -> HybridCertificateValidator.verifyAltSignature(c, mldsa44.getClassicalPublicKey()))
                .isInstanceOf(InvalidSignatureException.class)
                .hasMessageContaining("is not ML-DSA-44, ML-DSA-65 or ML-DSA-87");
    }

    @Test
    @DisplayName("an ML-DSA algorithm that does not match the issuer key's parameter set is refused")
    void parameter_set_mismatch_is_refused() throws Exception {
        X509Certificate c = catalyst(mldsa65.getPQCPublicKey(), mldsa65.getPQCPrivateKey(), "ML-DSA-65");
        assertThatThrownBy(() -> HybridCertificateValidator.verifyAltSignature(c, mldsa44.getPQCPublicKey()))
                .isInstanceOf(InvalidSignatureException.class)
                .hasMessageContaining("does not match the issuer alternative key (ML-DSA-44)");
    }

    @Test
    @DisplayName("an ML-DSA AlgorithmIdentifier with parameters is refused")
    void parameters_present_is_refused() throws Exception {
        X509Certificate c = withAltAlgorithm(new AlgorithmIdentifier(
                new ASN1ObjectIdentifier(AlgorithmOIDRegistry.OID_ML_DSA_65), DERNull.INSTANCE));
        assertThatThrownBy(() -> HybridCertificateValidator.verifyAltSignature(c, mldsa65.getPQCPublicKey()))
                .isInstanceOf(InvalidSignatureException.class)
                .hasMessageContaining("must have absent parameters");
    }

    @Test
    @DisplayName("a chain whose alternative layer is ECDSA is not PQC-valid")
    void chain_with_classical_alt_layer_is_not_pqc_valid() throws Exception {
        X509Certificate c = catalyst(mldsa44.getClassicalPublicKey(), mldsa44.getClassicalPrivateKey(),
                "SHA256withECDSA");
        var result = HybridCertificateValidator.validateAgainstIssuer(c, c);
        assertThat(result.isPqcSignatureValid()).isFalse();
    }
}
