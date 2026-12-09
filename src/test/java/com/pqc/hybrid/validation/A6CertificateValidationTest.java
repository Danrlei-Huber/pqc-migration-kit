package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.certificate.HybridCertificateValidator;
import com.pqc.hybrid.core.certificate.HybridX509CertificateBuilder;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.keygen.HybridKeyPair;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.cert.X509Certificate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Area 6 — validation of certificates and chains.
 *
 * <p>Records the {@code ValidationResult} for the happy path and for every failure mode the
 * library is expected to catch. A validator is only as good as what it rejects, so the failure
 * cases carry as much evidential weight as the successful one.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
@DisplayName("Area 6 — validation")
class A6CertificateValidationTest extends ValidationTestBase {

    private static final String AREA = "06-validation";
    private static final HybridAlgorithmPair PAIR = HybridAlgorithmPair.recommended(192);
    private static final String CA_DN = "CN=Validation Root CA,O=TCC,C=BR";
    private static final String LEAF_DN = "CN=leaf.tcc.br,O=TCC,C=BR";

    @Test
    @DisplayName("the happy path passes every check")
    void happy_path() {
        HybridKeyPair caKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate caCert = selfSignedRoot(PAIR, caKeys, CA_DN);
        HybridKeyPair leafKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate leaf = leafIssuedBy(PAIR, caKeys, caCert, leafKeys, LEAF_DN);

        var result = api.validateCertificateAgainstIssuer(leaf, caCert);

        assertThat(result.isAllValid()).isTrue();
        assertThat(result.isHybridFullyValid()).isTrue();

        evidence.openCase(AREA, "happy-path", "Legitimate certificate validated against its issuer")
                .note("Not expired", String.valueOf(result.isNotExpiredValid()))
                .note("DNs and chaining", String.valueOf(result.isDnsValid()))
                .note("Validity period", String.valueOf(result.isValidityPeriodValid()))
                .note("Public key", String.valueOf(result.isPublicKeyValid()))
                .note("Classical signature", String.valueOf(result.isSignatureValid()))
                .note("PQC extensions", String.valueOf(result.isPqcExtensionsValid()))
                .note("Alternative signature", String.valueOf(result.isPqcSignatureValid()))
                .note("Overall verdict", String.valueOf(result.isAllValid()))
                .text("validation-result.txt", result.toString())
                .bytes("leaf.der", exporter.exportCertificateToDERBytes(leaf))
                .bytes("issuer.der", exporter.exportCertificateToDERBytes(caCert))
                .finish();
    }

    @Test
    @DisplayName("every failure mode is detected and recorded")
    void failure_modes() {
        HybridKeyPair caKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate caCert = selfSignedRoot(PAIR, caKeys, CA_DN);
        HybridKeyPair leafKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate leaf = leafIssuedBy(PAIR, caKeys, caCert, leafKeys, LEAF_DN);

        HybridKeyPair foreignKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate otherCa = selfSignedRoot(PAIR, foreignKeys, "CN=Other CA,O=TCC,C=BR");

        // 1) Wrong issuer: names, classical and alternative signatures must all fail together.
        var wrongIssuer = api.validateCertificateAgainstIssuer(leaf, otherCa);
        assertThat(wrongIssuer.isDnsValid()).isFalse();
        assertThat(wrongIssuer.isSignatureValid()).isFalse();
        assertThat(wrongIssuer.isPqcSignatureValid()).isFalse();

        // 2) Wrong issuer public key.
        var wrongKey = api.validateCertificate(leaf,
                foreignKeys.getClassicalPublicKey());
        assertThat(wrongKey.isSignatureValid()).isFalse();

        // 3) No issuer key: only a self-signature can be checked, and the leaf is not self-signed.
        var noIssuer = api.validateCertificate(leaf, null);
        assertThat(noIssuer.isSignatureValid())
                .as("no signature was checked, so none can be reported as valid")
                .isFalse();

        // 4) Certificate without the Catalyst extensions.
        X509Certificate classicalOnly = HybridX509CertificateBuilder.builder(
                        HybridCertificateConfig.builder()
                                .withAlgorithmPair(PAIR)
                                .withSubjectDN(LEAF_DN)
                                .withIssuerDN(LEAF_DN)
                                .withValidityDays(365)
                                .build(), leafKeys)
                .withPQCExtensions(false).build();
        assertThat(HybridCertificateValidator.validatePQCExtensions(classicalOnly)).isFalse();
        var noExtensions = api.validateCertificateAgainstIssuer(classicalOnly, classicalOnly);
        assertThat(noExtensions.isPqcExtensionsValid()).isFalse();
        assertThat(noExtensions.isPqcSignatureValid()).isFalse();
        assertThat(noExtensions.isAllValid()).isFalse();

        evidence.openCase(AREA, "failure-modes", "Failure modes detected by validation")
                .note("Wrong issuer — DNs", String.valueOf(wrongIssuer.isDnsValid()))
                .note("Wrong issuer — classical signature",
                        String.valueOf(wrongIssuer.isSignatureValid()))
                .note("Wrong issuer — alternative signature",
                        String.valueOf(wrongIssuer.isPqcSignatureValid()))
                .note("Wrong issuer public key",
                        String.valueOf(wrongKey.isSignatureValid()))
                .note("No issuer key (leaf issued by a CA)",
                        String.valueOf(noIssuer.isSignatureValid()))
                .note("Certificate without Catalyst extensions — extensions",
                        String.valueOf(noExtensions.isPqcExtensionsValid()))
                .note("Certificate without Catalyst extensions — alternative signature",
                        String.valueOf(noExtensions.isPqcSignatureValid()))
                .text("wrong-issuer.txt", wrongIssuer.toString())
                .text("wrong-issuer-key.txt", wrongKey.toString())
                .text("no-issuer-key.txt", noIssuer.toString())
                .text("no-catalyst-extensions.txt", noExtensions.toString())
                .bytes("certificate-without-extensions.der",
                        exporter.exportCertificateToDERBytes(classicalOnly))
                .finish();
    }

    @Test
    @DisplayName("the chain is evaluated in two independent dimensions")
    void chain_in_two_dimensions() {
        HybridKeyPair caKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate caCert = selfSignedRoot(PAIR, caKeys, CA_DN);
        HybridKeyPair leafKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate leaf = leafIssuedBy(PAIR, caKeys, caCert, leafKeys, LEAF_DN);

        var result = api.validateCertificateChain(List.of(leaf, caCert));

        assertThat(result.classicalValid()).isTrue();
        assertThat(result.pqcValid()).isTrue();
        assertThat(result.isValid()).isTrue();

        evidence.openCase(AREA, "chain-two-dimensions",
                        "Chain validation in the classical and post-quantum dimensions")
                .note("Chain links", "2 (leaf → root)")
                .note("Classical dimension (PKIX CertPathValidator)",
                        String.valueOf(result.classicalValid()))
                .note("Post-quantum dimension (alt-signature per link)",
                        String.valueOf(result.pqcValid()))
                .note("Overall verdict", String.valueOf(result.isValid()))
                .line("The two dimensions are computed independently and combined by")
                .line("conjunction: the chain is valid only when both pass. The post-quantum")
                .line("dimension walks each link, verifying the alternative signature against")
                .line("the issuer's alternative key, over the reconstructed pre-TBS.")
                .bytes("leaf.der", exporter.exportCertificateToDERBytes(leaf))
                .bytes("root.der", exporter.exportCertificateToDERBytes(caCert))
                .finish();
    }
}
