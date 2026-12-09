package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.signature.HybridSignatureManager;
import com.pqc.hybrid.core.signature.HybridSignaturePair;
import com.pqc.hybrid.core.util.printer.SignaturePrinter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Area 5 — signing arbitrary data.
 *
 * <p>Records the hybrid envelope and its two halves, the AND-logic behaviour under tampering,
 * and the domain separation the FIPS 204 context string provides.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
@DisplayName("Area 5 — data signing")
class A5DataSigningValidationTest extends ValidationTestBase {

    private static final String AREA = "05-data-signing";
    private static final byte[] DATA =
            "Critical document that requires protection by two independent algorithms."
                    .getBytes(StandardCharsets.UTF_8);

    @Test
    @DisplayName("the hybrid envelope separates the two signatures with a length prefix")
    void hybrid_envelope() throws Exception {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);

        byte[] envelope = api.signData(DATA, keys);
        assertThat(api.verifySignature(DATA, envelope, keys)).isTrue();

        // Format: [4 BE bytes with the classical length][classical][PQC].
        ByteBuffer buffer = ByteBuffer.wrap(envelope);
        int classicalLength = buffer.getInt();
        byte[] classical = new byte[classicalLength];
        buffer.get(classical);
        byte[] pqc = new byte[envelope.length - Integer.BYTES - classicalLength];
        buffer.get(pqc);

        assertThat(classicalLength)
                .as("the ECDSA signature has variable length and needs the explicit prefix")
                .isBetween(64, 160);
        assertThat(pqc)
                .as("an ML-DSA-65 signature is 3309 bytes according to FIPS 204")
                .hasSize(3309);

        HybridSignaturePair signatures = HybridSignatureManager.sign(DATA, keys);
        SignaturePrinter printer = new SignaturePrinter();

        evidence.openCase(AREA, "hybrid-envelope", "Hybrid signature envelope")
                .note("Algorithm pair", pair.getDescription())
                .note("Signed data", DATA.length + " bytes")
                .note("Full envelope", envelope.length + " bytes")
                .note("Length prefix", Integer.BYTES + " bytes (big-endian)")
                .note("Classical signature", classicalLength + " bytes")
                .note("ML-DSA-65 signature", pqc.length + " bytes")
                .note("Overhead over the classical signature alone",
                        String.format("%.1fx", (double) envelope.length / classicalLength))
                .bytes("signed-data.bin", DATA)
                .bytes("envelope.bin", envelope)
                .bytes("classical-signature.bin", classical)
                .bytes("pqc-signature.bin", pqc)
                .text("envelope.hex", hex(envelope, 32))
                .text("signature-report.txt", printer.formatHybridSignature(signatures))
                .text("comparison.txt", printer.formatSignatureComparison(signatures))
                .text("statistics.txt", printer.formatSignatureStatistics(signatures))
                .finish();
    }

    @Test
    @DisplayName("the AND logic rejects tampering with the data and with either half")
    void and_logic_under_tampering() throws Exception {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);
        byte[] envelope = api.signData(DATA, keys);

        byte[] tamperedData = DATA.clone();
        tamperedData[0] ^= 0x01;

        ByteBuffer buffer = ByteBuffer.wrap(envelope);
        int classicalLength = buffer.getInt();

        byte[] corruptedClassical = envelope.clone();
        corruptedClassical[Integer.BYTES + classicalLength - 1] ^= 0x01;

        byte[] corruptedPqc = envelope.clone();
        corruptedPqc[envelope.length - 1] ^= 0x01;

        boolean original = api.verifySignature(DATA, envelope, keys);
        boolean withTamperedData = api.verifySignature(tamperedData, envelope, keys);
        boolean withCorruptedClassical = api.verifySignature(DATA, corruptedClassical, keys);
        boolean withCorruptedPqc = api.verifySignature(DATA, corruptedPqc, keys);

        assertThat(original).isTrue();
        assertThat(withTamperedData).as("a single flipped bit in the data invalidates the whole").isFalse();
        assertThat(withCorruptedClassical)
                .as("corrupting only the classical half already invalidates the whole").isFalse();
        assertThat(withCorruptedPqc)
                .as("corrupting only the post-quantum half already invalidates the whole").isFalse();

        evidence.openCase(AREA, "and-logic-tampering", "Verification under AND logic and tamper detection")
                .note("Intact signature", outcome(original))
                .note("Data with 1 flipped bit", outcome(withTamperedData))
                .note("Corrupted classical half", outcome(withCorruptedClassical))
                .note("Corrupted post-quantum half", outcome(withCorruptedPqc))
                .line("Verification requires both halves: compromising only one of them is not")
                .line("enough to produce a positive result. This is the property that underpins")
                .line("the defence in depth of the hybrid model.")
                .bytes("intact-envelope.bin", envelope)
                .bytes("envelope-corrupted-classical.bin", corruptedClassical)
                .bytes("envelope-corrupted-pqc.bin", corruptedPqc)
                .bytes("tampered-data.bin", tamperedData)
                .finish();
    }

    @Test
    @DisplayName("the FIPS 204 context separates usage domains of the same key")
    void context_separation() throws Exception {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);

        byte[] ctxBilling = "billing".getBytes(StandardCharsets.UTF_8);
        byte[] ctxAudit = "audit".getBytes(StandardCharsets.UTF_8);

        byte[] withContext = api.signData(DATA, keys, ctxBilling);
        byte[] withoutContext = api.signData(DATA, keys);

        boolean sameContext = api.verifySignature(DATA, withContext, keys, ctxBilling);
        boolean otherContext = api.verifySignature(DATA, withContext, keys, ctxAudit);
        boolean noContext = api.verifySignature(DATA, withContext, keys);
        boolean noCtxVerifiedWithCtx = api.verifySignature(DATA, withoutContext, keys, ctxBilling);

        assertThat(sameContext).isTrue();
        assertThat(otherContext).as("a different context must not verify").isFalse();
        assertThat(noContext).as("a missing context must not verify").isFalse();
        assertThat(noCtxVerifiedWithCtx).as("a signature without context does not verify under one").isFalse();

        evidence.openCase(AREA, "context-separation", "Domain separation by the FIPS 204 context")
                .note("Context used for signing", "\"billing\"")
                .note("Verifies with \"billing\"", outcome(sameContext))
                .note("Verifies with \"audit\"", outcome(otherContext))
                .note("Verifies without context", outcome(noContext))
                .note("Signature without context, verified with one", outcome(noCtxVerifiedWithCtx))
                .note("Context limit", "255 bytes, enforced by the provider")
                .line("The context is bound to the post-quantum half: RSA and ECDSA have no")
                .line("equivalent parameter. Since verification requires both halves, the pair")
                .line("as a whole is domain-separated.")
                .bytes("envelope-ctx-billing.bin", withContext)
                .bytes("envelope-without-context.bin", withoutContext)
                .bytes("context-billing.bin", ctxBilling)
                .finish();
    }

    @Test
    @DisplayName("the classical path alone remains verifiable for compatibility")
    void classical_only_verification() throws Exception {
        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
        HybridKeyPair keys = api.generateHybridKeyPair(pair);
        HybridSignaturePair signatures = HybridSignatureManager.sign(DATA, keys);

        boolean hybrid = HybridSignatureManager.verify(DATA, signatures, keys);
        boolean classicalOnly = HybridSignatureManager.verifyClassicalOnly(DATA, signatures, keys);

        assertThat(hybrid).isTrue();
        assertThat(classicalOnly).isTrue();

        evidence.openCase(AREA, "classical-only-verification",
                        "Standalone verification of the classical half")
                .note("Hybrid verification (AND)", outcome(hybrid))
                .note("Classical-only verification", outcome(classicalOnly))
                .note("Classical algorithm", signatures.getClassicalAlgorithm())
                .note("Post-quantum algorithm", signatures.getPQCAlgorithm())
                .line("verifyClassicalOnly exists to check compatibility with the classical")
                .line("path. Note that it does not inherit context separation, which is a")
                .line("property of the post-quantum half.")
                .bytes("classical-signature.bin", signatures.getClassicalSignature())
                .bytes("pqc-signature.bin", signatures.getPQCSignature())
                .finish();
    }

    private static String outcome(boolean valid) {
        return valid ? "VALID" : "INVALID";
    }
}
