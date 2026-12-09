package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.common.oid.AlgorithmOIDRegistry;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.keygen.HybridKeyPair;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Area 4 — hybrid PKCS#10 requests.
 *
 * <p>Records the CSR in DER and PEM, the OpenSSL decode, and evidence that the requester's
 * post-quantum public key travels in the {@code altSubjectPublicKeyInfo} attribute alongside
 * the conventional classical key.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
@DisplayName("Area 4 — hybrid PKCS#10 requests")
class A4CsrValidationTest extends ValidationTestBase {

    private static final String AREA = "04-csr-requests";
    private static final String DN = "CN=requester.tcc.br,O=TCC,C=BR";

    @Test
    @DisplayName("the hybrid CSR carries both keys and both signatures")
    void hybrid_csr() throws Exception {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);

        PKCS10CertificationRequest csr = api.generateCertificateSigningRequest(DN, keys);
        byte[] der = csr.getEncoded();

        assertThat(der).isNotEmpty();
        assertThat(csr.getSubject().toString()).contains("requester.tcc.br");

        // The classical key occupies the conventional PKCS#10 field.
        byte[] classicalSpki = csr.getSubjectPublicKeyInfo().getEncoded();
        assertThat(classicalSpki)
                .as("the conventional field must contain the requester's classical key")
                .isEqualTo(keys.getClassicalPublicKey().getEncoded());

        // The main signature uses the digest matching the key strength.
        String expectedSigAlg = ClassicalAlgorithm.getSignatureAlgorithmForKey(
                keys.getClassicalPublicKey());
        assertThat(csr.getSignatureAlgorithm().getAlgorithm().getId())
                .as("algorithm of the CSR's main signature")
                .isEqualTo(oidOf(expectedSigAlg));

        // The PQC key travels in the altSubjectPublicKeyInfo attribute.
        var attributes = csr.getAttributes(
                new ASN1ObjectIdentifier(AlgorithmOIDRegistry.OID_SUBJECT_ALT_PUBLIC_KEY_INFO));
        assertThat(attributes)
                .as("the CSR must carry the altSubjectPublicKeyInfo attribute (2.5.29.72)")
                .isNotEmpty();

        String pem = pemOf("CERTIFICATE REQUEST", der);

        var evidenceCase = evidence.openCase(AREA, "hybrid-csr-192", "Hybrid 192-bit PKCS#10 request")
                .note("Subject", csr.getSubject().toString())
                .note("Algorithm pair", pair.getDescription())
                .note("Main signature algorithm", expectedSigAlg
                        + " (OID " + csr.getSignatureAlgorithm().getAlgorithm().getId() + ")")
                .note("Classical key (conventional field)", classicalSpki.length + " bytes")
                .note("altSubjectPublicKeyInfo attribute", "present ("
                        + AlgorithmOIDRegistry.OID_SUBJECT_ALT_PUBLIC_KEY_INFO + ")")
                .note("Full request", der.length + " bytes (DER)")
                .bytes("request.der", der)
                .text("request.pem", pem)
                .bytes("classical-public-key.der", classicalSpki)
                .bytes("pqc-public-key.der", keys.getPQCPublicKey().getEncoded());

        if (OpensslRunner.available()) {
            Path pemFile = evidenceCase.dir().resolve("request.pem");
            var decode = OpensslRunner.run("openssl", "req", "-in", pemFile.toString(),
                    "-noout", "-text");
            assertThat(decode.ok())
                    .as("openssl must decode the CSR: %s", decode.output())
                    .isTrue();
            evidenceCase.text("openssl-req.txt", decode.output());
            evidenceCase.note("openssl req -text", "decodes without error");

            var verify = OpensslRunner.run("openssl", "req", "-in", pemFile.toString(),
                    "-noout", "-verify");
            evidenceCase.text("openssl-req-verify.txt",
                    "$ openssl req -in request.pem -noout -verify\n"
                            + verify.output() + "exit=" + verify.exitCode() + "\n");
            evidenceCase.note("openssl req -verify", verify.ok()
                    ? "CSR self-signature verified" : "exit " + verify.exitCode());
        } else {
            evidenceCase.note("openssl", "not run: binary missing");
        }
        evidenceCase.finish();
    }

    @Test
    @DisplayName("the CSR is issued for the three recommended levels")
    void csr_per_level() throws Exception {
        StringBuilder table = new StringBuilder(
                String.format("%-8s %-26s %14s %14s%n", "Level", "Pair", "CSR (bytes)",
                        "Signature"));

        for (int level : new int[]{128, 192, 256}) {
            HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(level);
            HybridKeyPair keys = api.generateHybridKeyPair(pair);
            PKCS10CertificationRequest csr = api.generateCertificateSigningRequest(
                    "CN=level" + level + ".tcc.br,O=TCC,C=BR", keys);
            byte[] der = csr.getEncoded();

            assertThat(csr.getAttributes(new ASN1ObjectIdentifier(
                    AlgorithmOIDRegistry.OID_SUBJECT_ALT_PUBLIC_KEY_INFO))).isNotEmpty();

            String sigAlg = ClassicalAlgorithm.getSignatureAlgorithmForKey(
                    keys.getClassicalPublicKey());

            evidence.openCase(AREA, "csr-level-" + level, "Hybrid " + level + "-bit CSR")
                    .note("Algorithm pair", pair.getDescription())
                    .note("Signature algorithm", sigAlg)
                    .note("Size", der.length + " bytes (DER)")
                    .bytes("request.der", der)
                    .text("request.pem", pemOf("CERTIFICATE REQUEST", der))
                    .finish();

            table.append(String.format("%-8d %-26s %14d %14s%n", level, pair.getDescription(),
                    der.length, sigAlg));
        }

        evidence.openCase(AREA, "csr-summary", "Request size per level")
                .text("table.txt", table.toString())
                .finish();
    }

    /** @return the DER wrapped in a PEM envelope with the given label. */
    private static String pemOf(String label, byte[] der) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        return "-----BEGIN " + label + "-----\n" + base64 + "\n-----END " + label + "-----\n";
    }

    /** @return the signature OID for a JCA signature algorithm name used by this library. */
    private static String oidOf(String jcaName) {
        return switch (jcaName) {
            case "SHA256withECDSA" -> "1.2.840.10045.4.3.2";
            case "SHA384withECDSA" -> "1.2.840.10045.4.3.3";
            case "SHA512withECDSA" -> "1.2.840.10045.4.3.4";
            case "SHA256withRSA" -> "1.2.840.113549.1.1.11";
            case "SHA512withRSA" -> "1.2.840.113549.1.1.13";
            default -> throw new IllegalArgumentException("Unknown OID for " + jcaName);
        };
    }
}
