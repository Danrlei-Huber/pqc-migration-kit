package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.certificate.HybridCertificateValidator;
import com.pqc.hybrid.core.certificate.HybridCertificateValidator.HybridChainValidationResult;
import com.pqc.hybrid.core.certificate.HybridSigner;
import com.pqc.hybrid.core.certificate.HybridX509CertificateBuilder;
import com.pqc.hybrid.core.certificate.ValidationPolicy;
import com.pqc.hybrid.core.certificate.ValidationReason;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.keygen.HybridKeyPair;

import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Area 9 — the relying party's policy decides the verdict.
 *
 * <p>Reproduces, in this work's environment, the finding of Kim et al.: a legacy verifier accepts
 * a hybrid certificate on its classical part even when the post-quantum part is missing,
 * invalid or outside what the relying party admits. The adversarial certificates are signed
 * with the CA's <em>genuine</em> classical key — the position of an attacker who has broken the
 * classical component.
 *
 * <p>The JDK and OpenSSL verdicts are <b>measured and recorded</b>, not presumed; only the
 * library's behaviour is asserted by the test.
 */
@DisplayName("Area 9 — validation policy")
class A9ValidationPolicyValidationTest extends ValidationTestBase {

    private static final String AREA = "09-validation-policy";
    private static final String CA_DN = "CN=Policy Root CA,O=TCC,C=BR";
    private static final String LEAF_DN = "CN=leaf.policy.example,O=TCC,C=BR";

    private static final ValidationPolicy ONLY_65_AND_87 =
            ValidationPolicy.requireBoth(EnumSet.of(PQCAlgorithm.ML_DSA_65, PQCAlgorithm.ML_DSA_87));

    /** One scenario of the matrix: the presented chain and what the library must decide. */
    private record Scenario(String id, String title, X509Certificate leaf, X509Certificate root,
                            boolean strictAccepts, boolean restrictedAccepts, boolean classicalAccepts,
                            ValidationReason.Code expectedReason) {
    }

    /** A verifier's verdict for one scenario. */
    private record Verdict(boolean accepted, String detail) {
        String label() {
            return accepted ? "accept" : "reject";
        }
    }

    @Test
    @DisplayName("matrix: legacy verifiers accept on the classical part, the policy rejects")
    void policy_matrix() throws Exception {
        List<Scenario> scenarios = buildScenarios();
        boolean opensslAvailable = OpensslRunner.available();

        List<String[]> rows = new ArrayList<>();
        for (Scenario s : scenarios) {
            List<X509Certificate> chain = List.of(s.leaf(), s.root());

            Verdict jdk = jdkPkix(s);
            Verdict openssl = opensslAvailable ? opensslVerify(s) : new Verdict(false, "unavailable");
            HybridChainValidationResult strict = HybridCertificateValidator.validateHybridChain(chain);
            HybridChainValidationResult restricted =
                    HybridCertificateValidator.validateHybridChain(chain, ONLY_65_AND_87);
            HybridChainValidationResult classical =
                    HybridCertificateValidator.validateHybridChain(chain, ValidationPolicy.classicalOnly());

            // Only the library is asserted; JDK and OpenSSL are measured and recorded.
            assertThat(strict.accepted()).as("strict() in %s", s.id()).isEqualTo(s.strictAccepts());
            assertThat(restricted.accepted()).as("REQUIRE_BOTH {65,87} in %s", s.id())
                    .isEqualTo(s.restrictedAccepts());
            assertThat(classical.accepted()).as("CLASSICAL_ONLY in %s", s.id()).isEqualTo(s.classicalAccepts());
            assertThat(classical.classicalValid()).as("classical dimension in %s", s.id())
                    .isEqualTo(s.classicalAccepts());
            if (s.expectedReason() != null) {
                assertThat(restricted.reasons()).extracting(ValidationReason::code)
                        .contains(s.expectedReason());
            }

            rows.add(new String[] {s.title(), jdk.label(),
                    opensslAvailable ? openssl.label() : "n/a",
                    label(strict), label(restricted), label(classical), reasons(restricted)});

            evidence.openCase(AREA, s.id(), s.title())
                    .note("JDK PKIX (without BouncyCastle)", jdk.label())
                    .note("openssl verify", opensslAvailable ? openssl.label() : "unavailable")
                    .note("Library strict()", label(strict))
                    .note("Library REQUIRE_BOTH {ML-DSA-65, ML-DSA-87}", label(restricted))
                    .note("Library CLASSICAL_ONLY", label(classical))
                    .note("Classical dimension (diagnostic)", String.valueOf(restricted.classicalValid()))
                    .note("Post-quantum dimension (diagnostic)", String.valueOf(restricted.pqcValid()))
                    .note("Reasons (REQUIRE_BOTH {65,87})", reasons(restricted))
                    .text("jdk-pkix.txt", jdk.detail() + "\n")
                    .text("openssl-verify.txt", openssl.detail() + "\n")
                    .text("reasons-strict.txt", strict.reasons().toString() + "\n")
                    .text("reasons-restricted.txt", restricted.reasons().toString() + "\n")
                    .bytes("leaf.der", exporter.exportCertificateToDERBytes(s.leaf()))
                    .bytes("root.der", exporter.exportCertificateToDERBytes(s.root()))
                    .finish();
        }

        var summary = evidence.openCase(AREA, "matrix", "Matrix: legacy verifiers × library policy")
                .note("OpenSSL version", OpensslRunner.version())
                .note("Restricted policy", "REQUIRE_BOTH {ML-DSA-65, ML-DSA-87}");
        summary.text("matrix.txt", table(rows));
        summary.line("Except in 'invalid-classical-signature', the adversarial certificates have a")
                .line("valid classical signature, produced with the CA's genuine classical key.")
                .line("JDK and OpenSSL were executed and their verdicts recorded; only the")
                .line("library's behaviour is asserted.")
                .finish();
    }

    // ------------------------------------------------------------------ scenarios

    private List<Scenario> buildScenarios() throws Exception {
        HybridAlgorithmPair pair192 = HybridAlgorithmPair.recommended(192); // ECDSA P-384 + ML-DSA-65
        HybridKeyPair caKeys = api.generateHybridKeyPair(pair192);
        X509Certificate root = selfSignedRoot(pair192, caKeys, CA_DN);
        HybridKeyPair leafKeys = api.generateHybridKeyPair(pair192);
        HybridKeyPair attackerKeys = api.generateHybridKeyPair(pair192);

        // Same classical key and same DN as the CA, but a certificate without the Catalyst extensions.
        X509Certificate classicalRoot = HybridX509CertificateBuilder.builder(
                        HybridCertificateConfig.builder()
                                .withAlgorithmPair(pair192)
                                .withSubjectDN(CA_DN)
                                .withIssuerDN(CA_DN)
                                .withValidityDays(3650)
                                .asCertificateAuthority(true)
                                .build(), caKeys)
                .withPQCExtensions(false)
                .build();

        HybridAlgorithmPair pair128 = HybridAlgorithmPair.recommended(128); // ECDSA P-256 + ML-DSA-44
        HybridKeyPair caKeys44 = api.generateHybridKeyPair(pair128);
        X509Certificate root44 = selfSignedRoot(pair128, caKeys44, CA_DN);
        HybridKeyPair leafKeys44 = api.generateHybridKeyPair(pair128);

        return List.of(
                new Scenario("intact", "Intact",
                        leaf(pair192, leafKeys, HybridSigner.of(classical(caKeys), pqc(caKeys)), root),
                        root, true, true, true, null),
                new Scenario("mixed-signers",
                        "Mixed signers (CA's classical + attacker's ML-DSA)",
                        leaf(pair192, leafKeys, HybridSigner.of(classical(caKeys), pqc(attackerKeys)), root),
                        root, false, false, true, ValidationReason.Code.ALT_SIGNATURE_INVALID),
                new Scenario("stripping", "Stripping (classical only, CA's key)",
                        leaf(pair192, leafKeys, HybridSigner.classicalOnly(classical(caKeys)), root),
                        root, false, false, true, ValidationReason.Code.ALT_EXTENSIONS_MISSING),
                new Scenario("algorithm-not-allowed", "Alternative algorithm not in the allowed list (ML-DSA-44)",
                        leaf(pair128, leafKeys44, HybridSigner.of(classical(caKeys44), pqc(caKeys44)), root44),
                        root44, true, false, true, ValidationReason.Code.ALT_ALGORITHM_NOT_ALLOWED),
                new Scenario("invalid-classical-signature",
                        "Invalid classical signature (attacker's classical + CA's ML-DSA)",
                        leaf(pair192, leafKeys, HybridSigner.of(classical(attackerKeys), pqc(caKeys)), root),
                        root, false, false, false, ValidationReason.Code.CLASSICAL_PATH_INVALID),
                new Scenario("issuer-without-alt-key",
                        "Issuer without alternative key (classical-only CA)",
                        leaf(pair192, leafKeys, HybridSigner.of(classical(caKeys), pqc(caKeys)), classicalRoot),
                        classicalRoot, false, false, true, ValidationReason.Code.ISSUER_ALT_KEY_MISSING));
    }

    private static X509Certificate leaf(HybridAlgorithmPair pair, HybridKeyPair subject, HybridSigner signer,
                                        X509Certificate issuer) throws Exception {
        HybridCertificateConfig config = HybridCertificateConfig.builder()
                .withAlgorithmPair(pair)
                .withSubjectDN(LEAF_DN)
                .withIssuerDN(CA_DN)
                .withValidityDays(365)
                .build();
        PublicKey subjectPqc = signer.hasPqc() ? subject.getPQCPublicKey() : null;
        return HybridX509CertificateBuilder.build(config, subject.getClassicalPublicKey(), subjectPqc,
                signer, issuer);
    }

    private static ContentSigner classical(HybridKeyPair keys) throws Exception {
        return signer(ClassicalAlgorithm.getSignatureAlgorithmForKey(keys.getClassicalPublicKey()),
                keys.getClassicalPrivateKey());
    }

    private static ContentSigner pqc(HybridKeyPair keys) throws Exception {
        return signer(keys.getPQCAlgorithm(), keys.getPQCPrivateKey());
    }

    private static ContentSigner signer(String algorithm, PrivateKey key) throws Exception {
        return new JcaContentSignerBuilder(algorithm).setProvider("BC").build(key);
    }

    // ------------------------------------------------------------------ legacy verifiers

    /** PKIX with the JDK's default providers: no BouncyCastle and no extension checker. */
    private static Verdict jdkPkix(Scenario s) {
        try {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            PKIXParameters parameters = new PKIXParameters(Set.of(new TrustAnchor(s.root(), null)));
            parameters.setRevocationEnabled(false);
            CertPathValidator validator = CertPathValidator.getInstance("PKIX");
            validator.validate(factory.generateCertPath(List.of(s.leaf())), parameters);
            return new Verdict(true, "CertPathValidator(" + validator.getProvider().getName()
                    + ").validate: OK");
        } catch (Exception e) {
            return new Verdict(false, e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private Verdict opensslVerify(Scenario s) throws Exception {
        Path dir = Files.createTempDirectory("a9-openssl-");
        try {
            Path root = dir.resolve("root.pem");
            Path leaf = dir.resolve("leaf.pem");
            Files.writeString(root, exporter.exportCertificateToPEMString(s.root()), StandardCharsets.US_ASCII);
            Files.writeString(leaf, exporter.exportCertificateToPEMString(s.leaf()), StandardCharsets.US_ASCII);
            OpensslRunner.Result r = OpensslRunner.run("openssl", "verify", "-CAfile", root.toString(),
                    leaf.toString());
            String output = r.output().replace(dir.toString(), "<tmp>").strip();
            return new Verdict(r.ok(), "exit=" + r.exitCode() + "\n" + output);
        } finally {
            try (var files = Files.list(dir)) {
                for (Path p : (Iterable<Path>) files::iterator) {
                    Files.deleteIfExists(p);
                }
            }
            Files.deleteIfExists(dir);
        }
    }

    // ------------------------------------------------------------------ formatting

    private static String label(HybridChainValidationResult r) {
        return r.accepted() ? "accept" : "reject";
    }

    private static String reasons(HybridChainValidationResult r) {
        if (r.reasons().isEmpty()) {
            return "—";
        }
        return r.reasons().stream()
                .map(m -> m.code() + "@" + m.chainIndex())
                .collect(Collectors.joining(", "));
    }

    private static String table(List<String[]> rows) {
        String[] header = {"Scenario", "JDK PKIX", "openssl verify", "strict()",
                "REQUIRE_BOTH {65,87}", "CLASSICAL_ONLY", "Reason (REQUIRE_BOTH {65,87})"};
        int[] widths = new int[header.length];
        for (int i = 0; i < header.length; i++) {
            widths[i] = header[i].length();
            for (String[] r : rows) {
                widths[i] = Math.max(widths[i], r[i].length());
            }
        }
        StringBuilder sb = new StringBuilder();
        row(sb, header, widths);
        String[] separator = new String[header.length];
        for (int i = 0; i < separator.length; i++) {
            separator[i] = "-".repeat(widths[i]);
        }
        row(sb, separator, widths);
        for (String[] r : rows) {
            row(sb, r, widths);
        }
        return sb.toString();
    }

    private static void row(StringBuilder sb, String[] cells, int[] widths) {
        sb.append("| ");
        for (int i = 0; i < cells.length; i++) {
            sb.append(String.format("%-" + widths[i] + "s", cells[i])).append(" | ");
        }
        sb.setLength(sb.length() - 1);
        sb.append('\n');
    }
}
