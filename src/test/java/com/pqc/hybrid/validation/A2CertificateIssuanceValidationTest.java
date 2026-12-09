package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.certificate.HybridSigner;
import com.pqc.hybrid.core.certificate.HybridX509CertificateBuilder;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.util.printer.HybridCertificateInspector;

import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Area 2 — issuance of hybrid certificates in the Catalyst model.
 *
 * <p>Records, for each recommended security level, the issued certificate in PEM and DER, the
 * OpenSSL textual decode, and the measured size and criticality of the three Catalyst
 * extensions. Also records a certificate built through Layer 1, where the private keys reach
 * the builder only as {@link ContentSigner}s.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
@DisplayName("Area 2 — hybrid certificate issuance")
class A2CertificateIssuanceValidationTest extends ValidationTestBase {

    private static final String AREA = "02-certificate-issuance";
    private static final String OID_ALT_KEY = "2.5.29.72";
    private static final String OID_ALT_ALG = "2.5.29.73";
    private static final String OID_ALT_SIGNATURE = "2.5.29.74";

    @Test
    @DisplayName("each level issues a certificate with the three Catalyst extensions")
    void issuance_per_level() throws Exception {
        HybridCertificateInspector inspector = new HybridCertificateInspector();

        for (int level : new int[]{128, 192, 256}) {
            HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(level);
            HybridKeyPair keys = api.generateHybridKeyPair(pair);
            X509Certificate cert = selfSignedRoot(pair, keys, "CN=level" + level + ".tcc.br,O=TCC,C=BR");

            byte[] der = exporter.exportCertificateToDERBytes(cert);
            String pem = exporter.exportCertificateToPEMString(cert);

            byte[] ext72 = cert.getExtensionValue(OID_ALT_KEY);
            byte[] ext73 = cert.getExtensionValue(OID_ALT_ALG);
            byte[] ext74 = cert.getExtensionValue(OID_ALT_SIGNATURE);

            assertThat(ext72).as("subjectAltPublicKeyInfo at %d bits", level).isNotNull();
            assertThat(ext73).as("altSignatureAlgorithm at %d bits", level).isNotNull();
            assertThat(ext74).as("altSignatureValue at %d bits", level).isNotNull();
            assertThat(cert.getCriticalExtensionOIDs())
                    .as("by default the alternative extensions are not critical")
                    .doesNotContain(OID_ALT_KEY, OID_ALT_ALG, OID_ALT_SIGNATURE);
            assertThat(cert.getSigAlgName())
                    .as("the digest must match the key strength")
                    .isEqualToIgnoringCase(
                            ClassicalAlgorithm.getSignatureAlgorithmForKey(
                                    keys.getClassicalPublicKey()));

            var evidenceCase = evidence.openCase(AREA, "level-" + level,
                            "Self-signed hybrid certificate at " + level + " bits")
                    .note("Algorithm pair", pair.getDescription())
                    .note("Signature algorithm", cert.getSigAlgName()
                            + " (OID " + cert.getSigAlgOID() + ")")
                    .note("Subject", cert.getSubjectX500Principal().getName())
                    .note("Serial number", cert.getSerialNumber().toString())
                    .note("Full certificate", der.length + " bytes (DER)")
                    .note("2.5.29.72 subjectAltPublicKeyInfo", ext72.length + " bytes, non-critical")
                    .note("2.5.29.73 altSignatureAlgorithm", ext73.length + " bytes, non-critical")
                    .note("2.5.29.74 altSignatureValue", ext74.length + " bytes, non-critical")
                    .bytes("certificate.der", der)
                    .text("certificate.pem", pem)
                    .text("inspection.txt", inspector.inspectCertificateToString(cert))
                    .bytes("extension-2.5.29.72.der", ext72)
                    .bytes("extension-2.5.29.73.der", ext73)
                    .bytes("extension-2.5.29.74.der", ext74);

            if (OpensslRunner.available()) {
                Path pemFile = evidenceCase.dir().resolve("certificate.pem");
                var decode = OpensslRunner.run("openssl", "x509", "-in", pemFile.toString(),
                        "-noout", "-text");
                assertThat(decode.ok()).as("openssl must decode the certificate").isTrue();
                evidenceCase.text("openssl-x509.txt", decode.output());
            }
            evidenceCase.finish();
        }
    }

    @Test
    @DisplayName("the criticality of extensions 73/74 is the migration control point")
    void configurable_criticality() throws Exception {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);

        for (boolean critical : new boolean[]{false, true}) {
            HybridCertificateConfig config = HybridCertificateConfig.builder()
                    .withAlgorithmPair(pair)
                    .withSubjectDN("CN=criticality.tcc.br,O=TCC,C=BR")
                    .withIssuerDN("CN=criticality.tcc.br,O=TCC,C=BR")
                    .withValidityDays(365)
                    .withAltSignatureExtensionsCritical(critical)
                    .build();
            X509Certificate cert = HybridX509CertificateBuilder.builder(config, keys)
                    .withPQCExtensions(true).build();

            if (critical) {
                assertThat(cert.getCriticalExtensionOIDs())
                        .contains(OID_ALT_ALG, OID_ALT_SIGNATURE);
            } else {
                assertThat(cert.getNonCriticalExtensionOIDs())
                        .contains(OID_ALT_ALG, OID_ALT_SIGNATURE);
            }
            // The alternative key stays non-critical in both modes.
            assertThat(cert.getNonCriticalExtensionOIDs()).contains(OID_ALT_KEY);

            evidence.openCase(AREA, critical ? "strict-criticality" : "compatible-criticality",
                            "Alternative extensions " + (critical ? "critical" : "non-critical"))
                    .note("altSignatureExtensionsCritical", String.valueOf(critical))
                    .note("Critical extensions", cert.getCriticalExtensionOIDs().toString())
                    .note("Non-critical extensions", cert.getNonCriticalExtensionOIDs().toString())
                    .note("Consequence", critical
                            ? "an RFC 5280 conformant verifier rejects it: prevents silent downgrade"
                            : "a classical verifier ignores the extensions and accepts on the classical signature")
                    .bytes("certificate.der", exporter.exportCertificateToDERBytes(cert))
                    .text("certificate.pem", exporter.exportCertificateToPEMString(cert))
                    .finish();
        }
    }

    @Test
    @DisplayName("Layer 1 issues without the builder needing to know the private key")
    void layer1_external_signer() throws Exception {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);

        // Layer 1: the builder receives only the subject's public keys and two ContentSigners.
        // This is how HSMs, KMSs and tokens are integrated, where the private key never enters the JVM.
        ContentSigner classicalSigner = new JcaContentSignerBuilder(
                ClassicalAlgorithm.getSignatureAlgorithmForKey(keys.getClassicalPublicKey()))
                .setProvider("BC").build(keys.getClassicalPrivateKey());
        ContentSigner pqcSigner = new JcaContentSignerBuilder(keys.getPQCAlgorithm())
                .setProvider("BC").build(keys.getPQCPrivateKey());

        HybridCertificateConfig config = HybridCertificateConfig.builder()
                .withAlgorithmPair(pair)
                .withSubjectDN("CN=layer1.tcc.br,O=TCC,C=BR")
                .withIssuerDN("CN=layer1.tcc.br,O=TCC,C=BR")
                .withValidityDays(365)
                .build();

        X509Certificate cert = HybridX509CertificateBuilder.build(config,
                keys.getClassicalPublicKey(), keys.getPQCPublicKey(),
                new HybridSigner(classicalSigner, pqcSigner), null);

        assertThat(cert.getExtensionValue(OID_ALT_KEY)).isNotNull();
        assertThat(cert.getExtensionValue(OID_ALT_SIGNATURE)).isNotNull();
        assertThat(api.validateCertificateAgainstIssuer(cert, cert).isAllValid())
                .as("the certificate issued through Layer 1 must validate against itself")
                .isTrue();

        evidence.openCase(AREA, "layer1-external-signer",
                        "Issuance through Layer 1 with an externally supplied ContentSigner")
                .note("Classical signer", classicalSigner.getAlgorithmIdentifier()
                        .getAlgorithm().getId())
                .note("Alternative signer", pqcSigner.getAlgorithmIdentifier()
                        .getAlgorithm().getId())
                .note("Private key required by the builder", "none")
                .note("Validation against itself", "passed in both dimensions")
                .bytes("certificate.der", exporter.exportCertificateToDERBytes(cert))
                .text("certificate.pem", exporter.exportCertificateToPEMString(cert))
                .finish();
    }

    @Test
    @DisplayName("the Catalyst signing order is observable in the issued certificate")
    void signing_order() {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);
        X509Certificate cert = selfSignedRoot(pair, keys, "CN=order.tcc.br,O=TCC,C=BR");

        // The PQC signature covers the pre-TBS (with 72, without 73/74) and the classical one covers
        // the full TBS. If the order were different, neither of them would re-validate.
        assertThat(api.validatePQCSignature(cert, keys))
                .as("the alternative signature re-validates over the reconstructed pre-TBS")
                .isTrue();
        assertThat(api.validateCertificate(cert, cert.getPublicKey()).isSignatureValid())
                .as("the classical signature re-validates over the full TBS")
                .isTrue();

        evidence.openCase(AREA, "signing-order", "Signing order of the Catalyst model")
                .line("1. classical public key in the traditional TBS fields")
                .line("2. extension 2.5.29.72 with the alternative public key")
                .line("3. extension 2.5.29.73 with the alternative signature algorithm")
                .line("4. PQC signature over the pre-TBS (contains 72 and 73; without the")
                .line("   signature field and without 74)")
                .line("5. extension 2.5.29.74 with the PQC signature")
                .line("6. classical signature over the full TBS")
                .line("")
                .line("Both re-validate on the issued certificate, which only happens if the order")
                .line("above is respected at issuance and reproduced at validation.")
                .note("Alternative signature over pre-TBS", "valid")
                .note("Classical signature over TBS", "valid")
                .bytes("tbs-certificate.der", tbs(cert))
                .finish();
    }

    private static byte[] tbs(X509Certificate cert) {
        try {
            return cert.getTBSCertificate();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to extract the TBSCertificate", e);
        }
    }

}
