package com.pqc.hybrid.core.certificate;

import com.pqc.hybrid.core.BaseTest;
import com.pqc.hybrid.core.common.oid.AlgorithmOIDRegistry;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.exception.CertificateException;
import com.pqc.hybrid.core.keygen.HybridKeyGenerator;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.*;

@DisplayName("HybridX509CertificateBuilder Tests")
class HybridX509CertificateBuilderTest extends BaseTest {

    @Test
    @DisplayName("should build certificate with PQC extensions enabled")
    void test_build_with_pqc_extensions() {
        // Arrange
        HybridKeyPair keyPair = HybridKeyGenerator.generate(
                new com.pqc.hybrid.core.config.HybridAlgorithmPair(
                        ClassicalAlgorithm.RSA_2048, PQCAlgorithm.ML_DSA_65));
        HybridCertificateConfig config = HybridCertificateConfig.builder()
                .withSubjectDN("CN=Test Certificate")
                .withIssuerDN("CN=Test Certificate")
                .withValidityDays(365)
                .withSerialNumber(java.math.BigInteger.ONE)
                .withAlgorithmPair(new HybridAlgorithmPair(ClassicalAlgorithm.RSA_2048, PQCAlgorithm.ML_DSA_65))
                .build();

        // Act
        X509Certificate certificate = HybridX509CertificateBuilder.builder(config, keyPair)
                .build();

        // Assert
        assertThat(certificate).isNotNull();
        assertThat(certificate.getSubjectX500Principal().getName()).contains("CN=Test Certificate");
    }

    @Test
    @DisplayName("should build certificate with PQC extensions disabled")
    void test_build_without_pqc_extensions() {
        // Arrange
        HybridKeyPair keyPair = HybridKeyGenerator.generate(
                new com.pqc.hybrid.core.config.HybridAlgorithmPair(
                        ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44));
        HybridCertificateConfig config = HybridCertificateConfig.builder()
                .withSubjectDN("CN=Test Certificate No PQC")
                .withIssuerDN("CN=Test Certificate No PQC")
                .withValidityDays(365)
                .withSerialNumber(java.math.BigInteger.ONE)
                .withAlgorithmPair(new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44))
                .build();

        // Act
        X509Certificate certificate = HybridX509CertificateBuilder.builder(config, keyPair)
                .withPQCExtensions(false)
                .build();

        // Assert
        assertThat(certificate).isNotNull();
        assertThat(certificate.getSubjectX500Principal().getName()).contains("CN=Test Certificate No PQC");
    }

    @Test
    @DisplayName("should throw exception when building with null key pair")
    void test_build_with_null_key_pair_throws_exception() {
        // Arrange
        HybridCertificateConfig config = HybridCertificateConfig.builder()
                .withSubjectDN("CN=Test Certificate")
                .withIssuerDN("CN=Test Certificate")
                .withValidityDays(365)
                .withSerialNumber(java.math.BigInteger.ONE)
                .withAlgorithmPair(new HybridAlgorithmPair(ClassicalAlgorithm.RSA_2048, PQCAlgorithm.ML_DSA_65))
                .build();

        // Act & Assert
        assertThatThrownBy(() -> HybridX509CertificateBuilder.builder(config, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("Key pair cannot be null");
    }

    @Test
    @DisplayName("should throw exception when creating config with null subject DN")
    void test_create_config_with_null_subject_throws_exception() {
        // Act & Assert
        assertThatThrownBy(() -> HybridCertificateConfig.builder()
                .withSubjectDN(null)
                .withIssuerDN("CN=Test Certificate")
                .withValidityDays(365)
                .withSerialNumber(java.math.BigInteger.ONE)
                .withAlgorithmPair(new HybridAlgorithmPair(ClassicalAlgorithm.RSA_2048, PQCAlgorithm.ML_DSA_65))
                .build())
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("Subject DN cannot be null");
    }

    @Test
    @DisplayName("should emit extensions supplied by the extension manager")
    void test_with_extension_manager_emits_custom_extension() throws Exception {
        String customOid = "1.3.6.1.4.1.99999.1";
        HybridKeyPair keyPair = HybridKeyGenerator.generate(
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44));
        HybridCertificateConfig config = HybridCertificateConfig.builder()
                .withSubjectDN("CN=Extension Manager")
                .build();
        X509ExtensionManager extensionManager = new X509ExtensionManager();
        extensionManager.addExtension(customOid, false, new DERUTF8String("managed"));

        X509Certificate certificate = HybridX509CertificateBuilder.builder(config, keyPair)
                .withExtensionManager(extensionManager)
                .build();

        assertThat(certificate.getExtensionValue(customOid)).isNotNull();
        assertThat(certificate.getExtensionValue(AlgorithmOIDRegistry.OID_ALT_SIGNATURE_VALUE)).isNotNull();
    }

    @Test
    @DisplayName("should honor includeAlternativeSignature=false")
    void test_include_alternative_signature_false_emits_classical_only() {
        HybridKeyPair keyPair = HybridKeyGenerator.generate(
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44));
        HybridCertificateConfig config = HybridCertificateConfig.builder()
                .withSubjectDN("CN=Classical Only")
                .withIncludeAlternativeSignature(false)
                .build();

        X509Certificate certificate = HybridX509CertificateBuilder.builder(config, keyPair).build();

        assertThat(certificate.getExtensionValue(AlgorithmOIDRegistry.OID_SUBJECT_ALT_PUBLIC_KEY_INFO)).isNull();
        assertThat(certificate.getExtensionValue(AlgorithmOIDRegistry.OID_ALT_SIGNATURE_ALGORITHM)).isNull();
        assertThat(certificate.getExtensionValue(AlgorithmOIDRegistry.OID_ALT_SIGNATURE_VALUE)).isNull();
    }

    @Test
    @DisplayName("should reject includePrimarySignature=false instead of ignoring it")
    void test_include_primary_signature_false_is_rejected() {
        HybridKeyPair keyPair = HybridKeyGenerator.generate(
                new HybridAlgorithmPair(ClassicalAlgorithm.ECDSA_P256, PQCAlgorithm.ML_DSA_44));
        HybridCertificateConfig config = HybridCertificateConfig.builder()
                .withSubjectDN("CN=No Primary")
                .withIncludePrimarySignature(false)
                .build();

        assertThatThrownBy(() -> HybridX509CertificateBuilder.builder(config, keyPair).build())
                .isInstanceOf(CertificateException.class)
                .hasMessageContaining("primary classical signature");
    }
}
