package com.pqc.hybrid.core.certificate;

import com.pqc.hybrid.core.BaseTest;
import com.pqc.hybrid.core.common.oid.AlgorithmOIDRegistry;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.keygen.HybridKeyGenerator;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.util.printer.HybridCertificateInspector;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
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

/**
 * Regression tests for the findings of the external crypto-API review: inspector
 * classification and null extension sets, validity-period boundaries and the PQC validity flag.
 */
@DisplayName("Reported findings — regression")
class ReportedFindingsRegressionTest extends BaseTest {

    private static HybridKeyPair keys;

    @BeforeAll
    static void generateKeys() {
        CryptographicProviderFactory.initialize();
        keys = HybridKeyGenerator.generate(
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_65));
    }

    private static X509Certificate cert(PublicKey subjectKey, PrivateKey signingKey, String sigAlg,
                                        Date notBefore, Date notAfter, boolean altExtensions)
            throws Exception {
        X500Name dn = new X500Name("CN=regression");
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                dn, BigInteger.ONE, notBefore, notAfter, dn, subjectKey);
        if (altExtensions) {
            AlgorithmIdentifier alg = new AlgorithmIdentifier(
                    new ASN1ObjectIdentifier(AlgorithmOIDRegistry.OID_ML_DSA_65));
            // Non-critical only: getCriticalExtensionOIDs() returns null for this certificate.
            b.addExtension(new ASN1ObjectIdentifier(AlgorithmOIDRegistry.OID_ALT_SIGNATURE_ALGORITHM), false, alg);
            b.addExtension(new ASN1ObjectIdentifier(AlgorithmOIDRegistry.OID_ALT_SIGNATURE_VALUE), false,
                    new DERBitString(new byte[]{1, 2, 3}));
            b.addExtension(new ASN1ObjectIdentifier(AlgorithmOIDRegistry.OID_SUBJECT_ALT_PUBLIC_KEY_INFO), false,
                    SubjectPublicKeyInfo.getInstance(keys.getPQCPublicKey().getEncoded()));
        }
        return new JcaX509CertificateConverter().setProvider(CryptographicProviderFactory.getProvider())
                .getCertificate(b.build(new JcaContentSignerBuilder(sigAlg)
                        .setProvider(CryptographicProviderFactory.getProvider()).build(signingKey)));
    }

    private static X509Certificate plain(Date nb, Date na) throws Exception {
        return cert(keys.getClassicalPublicKey(), keys.getClassicalPrivateKey(), "SHA256withECDSA", nb, na, false);
    }

    @Test
    @DisplayName("ML-DSA-signed certificate with an EC subject key is not reported as hybrid-signed")
    void mldsa_signed_ec_subject_is_not_hybrid() throws Exception {
        Date now = new Date();
        X509Certificate c = cert(keys.getClassicalPublicKey(), keys.getPQCPrivateKey(), "ML-DSA-65",
                new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000), false);
        HybridCertificateInspector inspector = new HybridCertificateInspector();

        String report = inspector.inspectCertificateToString(c);

        assertThat(report).doesNotContain("HYBRID SIGNATURE DETECTED")
                .contains("single (non-hybrid) signature")
                .doesNotContain("Error analyzing extensions");
        assertThat(inspector.isHybridCertificate(c)).isFalse();
    }

    @Test
    @DisplayName("only non-critical alt extensions: inspector and validator still find them")
    void noncritical_only_extensions_are_found() throws Exception {
        Date now = new Date();
        X509Certificate c = cert(keys.getClassicalPublicKey(), keys.getClassicalPrivateKey(), "SHA256withECDSA",
                new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000), true);
        assertThat(c.getCriticalExtensionOIDs()).isNullOrEmpty();
        HybridCertificateInspector inspector = new HybridCertificateInspector();

        assertThat(inspector.isHybridCertificate(c)).isTrue();
        assertThat(inspector.inspectCertificateToString(c))
                .contains("HYBRID SIGNATURE DETECTED", "ML-DSA-65",
                          "Alternative Signature Value (detected)", "Non-Critical Extensions: 3");
        assertThat(new com.pqc.hybrid.core.util.printer.CertificatePrinter().formatCertificate(c))
                .contains("Extensions: 3 extensions")
                .doesNotContain("including critical");
        assertThat(HybridCertificateValidator.extractPQCExtensions(c)).hasSize(3);
        assertThat(HybridCertificateValidator.validatePQCExtensions(c)).isTrue();
    }

    @Test
    @DisplayName("certificate with no extensions at all is inspected without error")
    void no_extensions_inspected_cleanly() throws Exception {
        Date now = new Date();
        X509Certificate c = plain(new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000));

        assertThat(new HybridCertificateInspector().inspectCertificateToString(c))
                .contains("Critical Extensions: 0", "Non-Critical Extensions: 0",
                          "No hybrid-specific extensions detected")
                .doesNotContain("Error analyzing extensions");
    }

    @Test
    @DisplayName("validity period includes both notBefore and notAfter")
    void validity_period_is_inclusive() throws Exception {
        // Whole seconds: X.509 UTCTime has second precision.
        long base = (System.currentTimeMillis() / 1000) * 1000;
        Date nb = new Date(base);
        Date na = new Date(base + 3_600_000);
        X509Certificate c = plain(nb, na);

        assertThat(HybridCertificateValidator.validateValidityPeriod(c, nb)).isTrue();
        assertThat(HybridCertificateValidator.validateValidityPeriod(c, na)).isTrue();
        assertThat(HybridCertificateValidator.validateValidityPeriod(c, new Date(base + 1_000))).isTrue();
        assertThat(HybridCertificateValidator.validateValidityPeriod(c, new Date(base - 1))).isFalse();
        assertThat(HybridCertificateValidator.validateValidityPeriod(c, new Date(na.getTime() + 1))).isFalse();
    }

    @Test
    @SuppressWarnings("deprecation")
    @DisplayName("absent PQC extensions never yield pqcSignatureValid == true")
    void missing_pqc_extensions_are_not_a_valid_pqc_signature() throws Exception {
        Date now = new Date();
        X509Certificate c = plain(new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000));

        var result = HybridCertificateValidator.validateComprehensive(c, keys.getClassicalPublicKey(), keys);

        assertThat(result.isSignatureValid()).isTrue();
        assertThat(result.isPqcExtensionsValid()).isFalse();
        assertThat(result.isPqcSignatureValid()).isFalse();
    }
}
