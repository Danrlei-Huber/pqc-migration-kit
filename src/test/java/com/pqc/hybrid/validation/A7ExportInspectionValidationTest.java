package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.signature.HybridSignatureManager;
import com.pqc.hybrid.core.signature.HybridSignaturePair;
import com.pqc.hybrid.core.util.printer.CertificatePrinter;
import com.pqc.hybrid.core.util.printer.HybridCertificateInspector;
import com.pqc.hybrid.core.util.printer.KeyInfoPrinter;
import com.pqc.hybrid.core.util.printer.SignaturePrinter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Area 7 — export and inspection.
 *
 * <p>Records that PEM and DER carry the same certificate, saves the four printer reports
 * verbatim, and documents the deliberate absence of private key export.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
@DisplayName("Area 7 — export and inspection")
class A7ExportInspectionValidationTest extends ValidationTestBase {

    private static final String AREA = "07-export-inspection";

    @Test
    @DisplayName("PEM and DER carry exactly the same certificate")
    void pem_matches_der() throws Exception {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);
        X509Certificate cert = selfSignedRoot(pair, keys, "CN=export.tcc.br,O=TCC,C=BR");

        byte[] der = exporter.exportCertificateToDERBytes(cert);
        String pem = exporter.exportCertificateToPEMString(cert);

        // Decode the PEM back and compare it with the DER, byte by byte.
        String base64 = pem.replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s", "");
        byte[] derFromPem = Base64.getDecoder().decode(base64);

        assertThat(derFromPem)
                .as("the PEM must decode to exactly the same bytes as the DER")
                .isEqualTo(der);
        assertThat(der).isEqualTo(cert.getEncoded());

        // And the DER must rebuild an equivalent certificate.
        X509Certificate rebuilt = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
        assertThat(rebuilt).isEqualTo(cert);

        evidence.openCase(AREA, "pem-matches-der", "Equivalence between the PEM and DER outputs")
                .note("Certificate in DER", der.length + " bytes")
                .note("Certificate in PEM", pem.getBytes(StandardCharsets.US_ASCII).length
                        + " bytes (base64 with envelope)")
                .note("Decoded PEM == DER", "yes, byte by byte")
                .note("DER rebuilds the certificate", "yes")
                .note("SHA-256 of the DER", EvidenceRecorder.sha256(der))
                .bytes("certificate.der", der)
                .text("certificate.pem", pem)
                .finish();
    }

    @Test
    @DisplayName("private key export is not offered by the library")
    void private_key_is_not_exportable() {
        // CertificateExporter exposes certificate export only. The absence of a path for
        // private material is a design decision, and the campaign records it as a verified
        // property rather than as an omission.
        var methods = com.pqc.hybrid.core.util.export.CertificateExporter.class.getMethods();
        boolean exportsPrivate = false;
        StringBuilder signatures = new StringBuilder();
        for (var method : methods) {
            if (method.getDeclaringClass() != Object.class) {
                signatures.append("  ").append(method.getReturnType().getSimpleName())
                        .append(' ').append(method.getName()).append('\n');
                String name = method.getName().toLowerCase();
                exportsPrivate |= name.contains("private") || name.contains("key");
            }
        }

        assertThat(exportsPrivate)
                .as("no exporter method may handle a private key")
                .isFalse();

        evidence.openCase(AREA, "no-private-key-export",
                        "Deliberate absence of private key export")
                .note("Supported formats", "PEM and DER, for certificates only")
                .note("Methods handling a private key", "none")
                .text("exporter-api.txt",
                        "Public methods of CertificateExporter:\n" + signatures)
                .line("The decision reduces the risk of improper exposure of cryptographic material.")
                .line("In production, the private key stays in the HSM/KMS and reaches the library")
                .line("only as a ContentSigner, through Layer 1.")
                .finish();
    }

    @Test
    @DisplayName("the four inspection reports are generated over the real objects")
    void inspection_reports() {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);
        X509Certificate cert = selfSignedRoot(pair, keys, "CN=inspection.tcc.br,O=TCC,C=BR");
        HybridSignaturePair signatures = HybridSignatureManager.sign(
                "inspected content".getBytes(StandardCharsets.UTF_8), keys);

        HybridCertificateInspector inspector = new HybridCertificateInspector();
        CertificatePrinter certPrinter = new CertificatePrinter();
        KeyInfoPrinter keyPrinter = new KeyInfoPrinter();
        SignaturePrinter sigPrinter = new SignaturePrinter();

        String inspection = inspector.inspectCertificateToString(cert);

        assertThat(inspector.isHybridCertificate(cert))
                .as("the inspector must recognise the certificate as hybrid")
                .isTrue();
        // The report names the alternative extensions instead of printing the raw OIDs.
        assertThat(inspection).contains(
                "HYBRID SIGNATURE DETECTED",
                "Alternative Signature Value (detected)",
                "Alternative Public Key Info (detected)",
                "ML-DSA-65");

        evidence.openCase(AREA, "inspection-reports", "Reports produced by the inspectors")
                .note("Recognised as hybrid", String.valueOf(inspector.isHybridCertificate(cert)))
                .note("Public key", keyPrinter.formatKeyCompact(keys.getClassicalPublicKey()))
                .note("Total signature size", sigPrinter.getReadableSize(signatures))
                .text("hybrid-inspection.txt", inspection)
                .text("certificate.txt", certPrinter.formatCertificate(cert))
                .text("certificate-compact.txt", certPrinter.formatCompact(cert))
                .text("classical-public-key.txt",
                        keyPrinter.formatPublicKeyDetails(keys.getClassicalPublicKey()))
                .text("pqc-public-key.txt", keyPrinter.formatKey(keys.getPQCPublicKey()))
                .text("signatures.txt", sigPrinter.formatHybridSignature(signatures))
                .text("signatures-comparison.txt",
                        sigPrinter.formatSignatureComparison(signatures))
                .finish();
    }

    @Test
    @DisplayName("the evidence recorder refuses names that suggest private material")
    void recorder_refuses_private_material() {
        var evidenceCase = evidence.openCase(AREA, "private-material-guard",
                "Safeguard against recording private material");

        assertThatThrownBy(() -> evidenceCase.bytes("signing.key", new byte[]{1}))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("public material only");
        // Deliberately Portuguese: exercises the recorder's "privada" guard.
        assertThatThrownBy(() -> evidenceCase.bytes("chave-privada.der", new byte[]{1}))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> evidenceCase.bytes("private-key.pem", new byte[]{1}))
                .isInstanceOf(IllegalArgumentException.class);

        evidenceCase.note("Refused extensions", ".key, .p12, .pkcs8, .jks")
            .note("Refused names", "any containing \"private\" or \"privada\"")
            .line("The campaign records into a versioned directory, so the safeguard is active and")
            .line("not merely conventional: an attempt to record private material fails instead")
            .line("of producing a committable secret. The .gitignore keeps the private key")
            .line("patterns ignored as a second line of defence.")
            .finish();
    }
}
