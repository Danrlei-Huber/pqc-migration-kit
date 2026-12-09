package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.certificate.HybridCertificateAuthority;
import com.pqc.hybrid.core.certificate.HybridCertificateValidator;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.keygen.HybridKeyPair;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Area 3 — operation as a hybrid Certificate Authority.
 *
 * <p>Builds a three-level chain (root → sub-CA → end entity), records every certificate plus
 * the concatenated chain, validates it in both dimensions, and — where an OpenSSL binary
 * exists — records the transcript of an external verifier accepting it.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
@DisplayName("Area 3 — certificate authority")
class A3CertificateAuthorityValidationTest extends ValidationTestBase {

    private static final String AREA = "03-certificate-authority";
    private static final HybridAlgorithmPair PAIR = HybridAlgorithmPair.recommended(192);

    private static final String ROOT_DN = "CN=PQC Hybrid Root CA,O=TCC,C=BR";
    private static final String SUB_DN = "CN=PQC Hybrid Issuing CA,O=TCC,C=BR";
    private static final String LEAF_DN = "CN=secure.tcc.br,O=TCC,C=BR";

    @Test
    @DisplayName("a root → sub-CA → leaf chain validates in both dimensions")
    void three_level_chain() throws Exception {
        HybridKeyPair rootKeys = api.generateHybridKeyPair(PAIR);
        HybridCertificateAuthority root = api.createRootCA(
                caConfig(ROOT_DN, ROOT_DN, 1), rootKeys);
        X509Certificate rootCert = root.getCertificate();

        HybridKeyPair subKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate subCert = api.issueCertificate(root, caConfig(SUB_DN, ROOT_DN, 0),
                subKeys);

        HybridCertificateAuthority subCa = new HybridCertificateAuthority(subKeys, subCert);
        HybridKeyPair leafKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate leafCert = api.issueCertificate(subCa,
                HybridCertificateConfig.builder()
                        .withAlgorithmPair(PAIR)
                        .withSubjectDN(LEAF_DN)
                        .withIssuerDN(SUB_DN)
                        .withValidityDays(365)
                        .withSubjectAltNames(List.of("secure.tcc.br", "www.tcc.br"))
                        .build(),
                leafKeys);

        List<X509Certificate> chain = List.of(leafCert, subCert, rootCert);
        var result = api.validateCertificateChain(chain);

        assertThat(result.classicalValid()).as("classical dimension (PKIX)").isTrue();
        assertThat(result.pqcValid()).as("post-quantum dimension (alt-signature)").isTrue();
        assertThat(result.isValid()).isTrue();

        // Each link must also close on its own against its issuer.
        assertThat(api.validateCertificateAgainstIssuer(leafCert, subCert).isAllValid()).isTrue();
        assertThat(api.validateCertificateAgainstIssuer(subCert, rootCert).isAllValid()).isTrue();
        assertThat(api.validateCertificateAgainstIssuer(rootCert, rootCert).isAllValid()).isTrue();

        String rootPem = exporter.exportCertificateToPEMString(rootCert);
        String subPem = exporter.exportCertificateToPEMString(subCert);
        String leafPem = exporter.exportCertificateToPEMString(leafCert);

        var evidenceCase = evidence.openCase(AREA, "three-level-chain",
                        "Hybrid chain root → sub-CA → end entity")
                .note("Algorithm pair", PAIR.getDescription())
                .note("Root", rootCert.getSubjectX500Principal().getName())
                .note("Sub-CA", subCert.getSubjectX500Principal().getName())
                .note("End entity", leafCert.getSubjectX500Principal().getName())
                .note("Root basicConstraints", "CA:TRUE, pathLen=1")
                .note("Sub-CA basicConstraints", "CA:TRUE, pathLen=0")
                .note("Classical validation (PKIX)", String.valueOf(result.classicalValid()))
                .note("Post-quantum validation", String.valueOf(result.pqcValid()))
                .bytes("root.der", exporter.exportCertificateToDERBytes(rootCert))
                .bytes("subca.der", exporter.exportCertificateToDERBytes(subCert))
                .bytes("leaf.der", exporter.exportCertificateToDERBytes(leafCert))
                .text("root.pem", rootPem)
                .text("subca.pem", subPem)
                .text("leaf.pem", leafPem)
                .text("chain.pem", leafPem + subPem + rootPem);

        if (OpensslRunner.available()) {
            Path anchor = evidenceCase.dir().resolve("root.pem");
            Path intermediates = evidenceCase.dir().resolve("subca.pem");
            Path leaf = evidenceCase.dir().resolve("leaf.pem");
            var verify = OpensslRunner.run("openssl", "verify",
                    "-CAfile", anchor.toString(),
                    "-untrusted", intermediates.toString(),
                    leaf.toString());
            assertThat(verify.ok())
                    .as("an external verifier must accept the chain: %s", verify.output())
                    .isTrue();
            evidenceCase.text("openssl-verify.txt",
                    "$ openssl verify -CAfile root.pem -untrusted subca.pem leaf.pem\n"
                            + verify.output() + "exit=" + verify.exitCode() + "\n");
            evidenceCase.note("openssl verify", "accepted (exit 0)");
        } else {
            evidenceCase.note("openssl verify", "not run: binary missing");
        }
        evidenceCase.finish();
    }

    @Test
    @DisplayName("the chain is rejected when a link is replaced by another issuer")
    void broken_chain_is_rejected() {
        HybridKeyPair rootKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate rootCert = selfSignedRoot(PAIR, rootKeys, ROOT_DN);
        HybridKeyPair leafKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate leafCert = leafIssuedBy(PAIR, rootKeys, rootCert, leafKeys,
                LEAF_DN);

        // A different root, with the same DN, to simulate swapping the trust anchor.
        HybridKeyPair impostorKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate impostorRoot = selfSignedRoot(PAIR, impostorKeys, ROOT_DN);

        var legitimate = api.validateCertificateChain(List.of(leafCert, rootCert));
        var forged = api.validateCertificateChain(List.of(leafCert, impostorRoot));

        assertThat(legitimate.isValid()).isTrue();
        assertThat(forged.isValid())
                .as("the chain with a swapped anchor must not validate")
                .isFalse();
        assertThat(forged.classicalValid()).isFalse();
        assertThat(forged.pqcValid()).isFalse();

        evidence.openCase(AREA, "chain-with-swapped-anchor",
                        "Rejection of a chain whose anchor was replaced")
                .note("DN of both roots", ROOT_DN + " (identical)")
                .note("Legitimate chain", "classical=" + legitimate.classicalValid()
                        + ", pqc=" + legitimate.pqcValid())
                .note("Chain with impostor root", "classical=" + forged.classicalValid()
                        + ", pqc=" + forged.pqcValid())
                .line("Even with an identical Distinguished Name, replacing the anchor is")
                .line("detected in both dimensions: neither the classical nor the alternative")
                .line("signature closes against the impostor root's material.")
                .bytes("legitimate-root.der", exporter.exportCertificateToDERBytes(rootCert))
                .bytes("impostor-root.der", exporter.exportCertificateToDERBytes(impostorRoot))
                .bytes("leaf.der", exporter.exportCertificateToDERBytes(leafCert))
                .finish();
    }

    @Test
    @DisplayName("name chaining is checked against the issuer certificate")
    void name_chaining() {
        HybridKeyPair rootKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate rootCert = selfSignedRoot(PAIR, rootKeys, ROOT_DN);
        HybridKeyPair leafKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate leafCert = leafIssuedBy(PAIR, rootKeys, rootCert, leafKeys,
                LEAF_DN);

        HybridKeyPair otherKeys = api.generateHybridKeyPair(PAIR);
        X509Certificate otherCa = selfSignedRoot(PAIR, otherKeys, "CN=Other CA,O=TCC,C=BR");

        assertThat(HybridCertificateValidator.validateIssuerLinkage(leafCert, rootCert)).isTrue();
        assertThat(HybridCertificateValidator.validateIssuerLinkage(leafCert, otherCa)).isFalse();

        evidence.openCase(AREA, "name-chaining",
                        "Name chaining according to RFC 5280 §6.1.3(a)(4)")
                .note("Issuer declared in the leaf", leafCert.getIssuerX500Principal().getName())
                .note("Subject of the legitimate root", rootCert.getSubjectX500Principal().getName())
                .note("Chains to the legitimate root", "yes")
                .note("Subject of the other CA", otherCa.getSubjectX500Principal().getName())
                .note("Chains to the other CA", "no")
                .line("The comparison uses X500Principal.equals, which compares canonical forms")
                .line("instead of raw strings, so equivalent encodings of the same name are")
                .line("treated as equal.")
                .finish();
    }

    private static HybridCertificateConfig caConfig(String subject, String issuer, int pathLen) {
        return HybridCertificateConfig.builder()
                .withAlgorithmPair(PAIR)
                .withSubjectDN(subject)
                .withIssuerDN(issuer)
                .withValidityDays(3650)
                .asCertificateAuthority(true)
                .withPathLenConstraint(pathLen)
                .build();
    }

}
