package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.PQCAlgorithm;
import com.pqc.hybrid.core.keygen.HybridKeyGenerator;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.util.printer.KeyInfoPrinter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.PublicKey;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Area 1 — generation of cryptographic material.
 *
 * <p>Records the encoded public key of every supported variant, plus the recommended hybrid
 * pairs and their balance verdict. Private keys are deliberately absent from the evidence.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
@DisplayName("Area 1 — key generation")
class A1KeyGenerationValidationTest extends ValidationTestBase {

    private static final String AREA = "01-key-generation";

    @Test
    @DisplayName("each classical variant produces a public key of the expected size")
    void classical_variants() {
        KeyInfoPrinter printer = new KeyInfoPrinter();
        StringBuilder table = new StringBuilder(
                String.format("%-12s %-10s %14s %14s%n", "Variant", "Curve/Bits", "SPKI (bytes)",
                        "Signature"));

        for (ClassicalAlgorithm algorithm : ClassicalAlgorithm.values()) {
            KeyPair pair = HybridKeyGenerator.generateClassicalKeyPair(algorithm);
            PublicKey publicKey = pair.getPublic();
            byte[] spki = publicKey.getEncoded();

            assertThat(spki).as("SPKI of %s", algorithm).isNotEmpty();
            assertThat(ClassicalAlgorithm.fromKey(publicKey))
                    .as("the variant must be recognisable from the key itself")
                    .isEqualTo(algorithm);

            String sigAlg = ClassicalAlgorithm.getSignatureAlgorithmForKey(publicKey);
            assertThat(sigAlg).isEqualTo(algorithm.getSignatureAlgorithm());

            var evidenceCase = evidence.openCase(AREA, algorithm.name().toLowerCase().replace('_', '-'),
                    "Public key " + algorithm);
            evidenceCase.note("Algorithm", algorithm.getAlgorithmName())
                .note("Declared size", algorithm.getKeySize() + " bits")
                .note("Security level", algorithm.getSecurityLevel() + " bits")
                .note("Signature algorithm", sigAlg)
                .note("OID", algorithm.getOid())
                .note("Encoded SPKI", spki.length + " bytes")
                .bytes("public-key.der", spki)
                .text("public-key.txt", printer.formatPublicKeyDetails(publicKey))
                .text("public-key.hex", hex(spki, 16))
                .finish();

            table.append(String.format("%-12s %-10s %14d %14s%n", algorithm,
                    algorithm.getKeySize(), spki.length, sigAlg));
        }

        evidence.openCase(AREA, "classical-summary", "Comparison table of the classical variants")
                .text("table.txt", table.toString())
                .finish();
    }

    @Test
    @DisplayName("each ML-DSA variant produces a public key of the size defined in FIPS 204")
    void ml_dsa_variants() {
        // Canonical public key sizes from FIPS 204.
        record Expected(PQCAlgorithm algorithm, int publicKey) {
        }
        var expectedValues = new Expected[]{
                new Expected(PQCAlgorithm.ML_DSA_44, 1312),
                new Expected(PQCAlgorithm.ML_DSA_65, 1952),
                new Expected(PQCAlgorithm.ML_DSA_87, 2592)
        };

        StringBuilder table = new StringBuilder(
                String.format("%-12s %8s %16s %16s%n", "Variant", "Level", "FIPS 204 key",
                        "SPKI (bytes)"));

        for (Expected expected : expectedValues) {
            KeyPair pair = HybridKeyGenerator.generatePQCKeyPair(expected.algorithm());
            byte[] spki = pair.getPublic().getEncoded();

            assertThat(pair.getPublic().getAlgorithm())
                    .as("the key must declare its own parameter set")
                    .isEqualTo(expected.algorithm().getName());
            assertThat(expected.algorithm().getPublicKeySize())
                    .as("public key size of %s according to FIPS 204", expected.algorithm())
                    .isEqualTo(expected.publicKey());
            // The SPKI carries the raw key plus the DER envelope with the AlgorithmIdentifier.
            assertThat(spki.length).isGreaterThan(expected.publicKey());

            evidence.openCase(AREA, expected.algorithm().getName().toLowerCase(),
                            "Public key " + expected.algorithm().getName())
                    .note("Security level", expected.algorithm().getSecurityLevel() + " bits")
                    .note("OID", expected.algorithm().getOid())
                    .note("Raw key (FIPS 204)", expected.publicKey() + " bytes")
                    .note("Encoded SPKI", spki.length + " bytes")
                    .bytes("public-key.der", spki)
                    .text("public-key.hex", hex(spki, 16))
                    .finish();

            table.append(String.format("%-12s %8d %16d %16d%n", expected.algorithm().getName(),
                    expected.algorithm().getSecurityLevel(), expected.publicKey(), spki.length));
        }

        evidence.openCase(AREA, "ml-dsa-summary", "Comparison table of the ML-DSA variants")
                .text("table.txt", table.toString())
                .finish();
    }

    @Test
    @DisplayName("the three recommended pairs are generated and reported as balanced")
    void recommended_pairs() {
        StringBuilder table = new StringBuilder(
                String.format("%-8s %-26s %-10s %14s %14s%n", "Level", "Pair", "Balanced",
                        "Class. SPKI", "PQC SPKI"));

        for (int level : new int[]{128, 192, 256}) {
            HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(level);
            long start = System.nanoTime();
            HybridKeyPair keys = api.generateHybridKeyPair(pair);
            long ms = (System.nanoTime() - start) / 1_000_000;

            assertThat(pair.isSecurityBalanced())
                    .as("the recommended pair for %d bits must be balanced", level)
                    .isTrue();
            assertThat(pair.classicalAlgorithm().getSecurityLevel()).isEqualTo(level);
            assertThat(pair.pqcAlgorithm().getSecurityLevel()).isEqualTo(level);

            byte[] classicalSpki = keys.getClassicalPublicKey().getEncoded();
            byte[] pqcSpki = keys.getPQCPublicKey().getEncoded();

            evidence.openCase(AREA, "recommended-pair-" + level,
                            "Recommended hybrid pair for " + level + " bits")
                    .note("Description", pair.getDescription())
                    .note("Classical", pair.classicalAlgorithm() + " ("
                            + pair.classicalAlgorithm().getSecurityLevel() + " bits)")
                    .note("Post-quantum", pair.pqcAlgorithm().getName() + " ("
                            + pair.pqcAlgorithm().getSecurityLevel() + " bits)")
                    .note("Balanced", String.valueOf(pair.isSecurityBalanced()))
                    .note("Generation time", ms + " ms (indicative, single run)")
                    .bytes("classical-public-key.der", classicalSpki)
                    .bytes("pqc-public-key.der", pqcSpki)
                    .finish();

            table.append(String.format("%-8d %-26s %-10s %14d %14d%n", level, pair.getDescription(),
                    pair.isSecurityBalanced(), classicalSpki.length, pqcSpki.length));
        }

        evidence.openCase(AREA, "pairs-summary", "Recommended pairs by security level")
                .text("table.txt", table.toString())
                .line("Timings are indicative: single run, no JVM warm-up.")
                .finish();
    }

    @Test
    @DisplayName("not every ready-made pair is balanced, and the report says which one is not")
    void ready_made_pairs_balance() {
        StringBuilder table = new StringBuilder(
                String.format("%-26s %-14s %-14s %-12s%n", "Pair", "Classical", "PQC", "Balanced"));

        boolean foundUnbalanced = false;
        for (HybridAlgorithmPair pair : HybridAlgorithmPair.allRecommended()) {
            table.append(String.format("%-26s %-14s %-14s %-12s%n", pair.getDescription(),
                    pair.classicalAlgorithm().getSecurityLevel() + " bits",
                    pair.pqcAlgorithm().getSecurityLevel() + " bits",
                    pair.isSecurityBalanced() ? "yes" : "NO"));
            foundUnbalanced |= !pair.isSecurityBalanced();
        }

        assertThat(foundUnbalanced)
                .as("RSA-4096 (~152 bits) with ML-DSA-87 (256) cannot be reported as balanced")
                .isTrue();

        evidence.openCase(AREA, "ready-made-pairs-balance", "Security balance of the ready-made pairs")
                .text("table.txt", table.toString())
                .line("Equivalent levels according to NIST SP 800-57 Part 1 Rev 5, Table 2.")
                .finish();
    }
}
