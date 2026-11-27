package com.pqc.hybrid.examples;

import com.pqc.hybrid.core.api.PQCHybridCertificateAPI;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import com.pqc.hybrid.core.exception.PQCHybridException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.logging.LogManager;

/**
 * Example: Sign and Verify Data with Hybrid Signatures
 *
 * This example demonstrates how to:
 * 1. Generate a hybrid key pair
 * 2. Sign data with both classical and PQC algorithms
 * 3. Verify signatures (both must be valid)
 * 4. Handle tampered data detection
 *
 * <p>Pass {@code -v} / {@code --verbose} to keep the library's java.util.logging INFO lines.
 */
public class SignAndVerifyExample {

    public static void main(String[] args) {
        boolean verbose = args.length > 0 && (args[0].equals("-v") || args[0].equals("--verbose"));
        if (!verbose) {
            LogManager.getLogManager().reset();
        }

        System.out.println("╔════════════════════════════════════════════════════════════╗");
        System.out.println("║  PQC Hybrid Certificates - Sign & Verify Example            ║");
        System.out.println("╚════════════════════════════════════════════════════════════╝\n");

        try {
            System.out.println("Step 1: Initialize API and Generate Keys...");
            PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
            api.initialize();

            HybridKeyPair keyPair = api.generateHybridKeyPair(256);  // Maximum security
            System.out.println("   Generated key pair: " + keyPair.getLabel());
            System.out.println("   Classical Algorithm: " + keyPair.getClassicalAlgorithm());
            System.out.println("   PQC Algorithm: " + keyPair.getPQCAlgorithm());
            System.out.println();

            System.out.println("Step 2: Sign Important Data...");
            byte[] data = "This is a critical document that needs dual-algorithm protection".getBytes(StandardCharsets.UTF_8);
            System.out.println("   Data to sign: " + new String(data, StandardCharsets.UTF_8));
            System.out.println("   Data size: " + data.length + " bytes");

            long startTime = System.currentTimeMillis();
            byte[] signature = api.signData(data, keyPair);
            long endTime = System.currentTimeMillis();

            System.out.println("   Signature generated: " + signature.length + " bytes");
            System.out.println("      Signing time: " + (endTime - startTime) + " ms");
            System.out.println();

            // Display signature sample (Base64 encoded)
            System.out.println("   Signature (Base64, first 80 chars):");
            String sigB64 = Base64.getEncoder().encodeToString(signature);
            System.out.println("      " + sigB64.substring(0, Math.min(80, sigB64.length())) + "...");
            System.out.println();

            System.out.println("Step 3: Verify Valid Signature...");
            startTime = System.currentTimeMillis();
            boolean isValid = api.verifySignature(data, signature, keyPair);
            endTime = System.currentTimeMillis();

            System.out.println("   Verification result: " + (isValid ? "VALID" : "INVALID"));
            System.out.println("   Verification time: " + (endTime - startTime) + " ms");
            System.out.println("   NOTE: Both classical AND PQC signatures must be valid for success");
            System.out.println();

            System.out.println("Step 4: Detect Tampered Data...");
            byte[] tamperedData = "This is a FORGED document".getBytes(StandardCharsets.UTF_8);
            System.out.println("   Tampered data: " + new String(tamperedData, StandardCharsets.UTF_8));

            startTime = System.currentTimeMillis();
            boolean isTamperedValid = api.verifySignature(tamperedData, signature, keyPair);
            endTime = System.currentTimeMillis();

            System.out.println("   Verification result: " + (isTamperedValid ? "VALID" : "INVALID (TAMPERING DETECTED)"));
            System.out.println("   Verification time: " + (endTime - startTime) + " ms");
            System.out.println();

            System.out.println("Step 5: Detect Corrupted Signature...");
            byte[] corruptedSig = signature.clone();
            // Corrupt a byte inside the PQC signature payload (last byte) rather than the
            // 4-byte length-prefix framing, so verification rejects it gracefully (returns
            // false) instead of failing to parse the envelope.
            if (corruptedSig.length > 0) {
                corruptedSig[corruptedSig.length - 1] ^= 0xFF;
            }

            startTime = System.currentTimeMillis();
            boolean isCorruptedValid;
            try {
                isCorruptedValid = api.verifySignature(data, corruptedSig, keyPair);
            } catch (PQCHybridException e) {
                // A corrupted envelope may also fail to parse; that is equally a detection.
                isCorruptedValid = false;
                System.out.println("   (envelope rejected during parsing: " + e.getMessage() + ")");
            }
            endTime = System.currentTimeMillis();

            System.out.println("   Note: Modified last byte of signature");
            System.out.println("   Verification result: " + (isCorruptedValid ? "VALID" : "INVALID (CORRUPTION DETECTED)"));
            System.out.println("   Verification time: " + (endTime - startTime) + " ms");
            System.out.println();

            System.out.println("Summary:");
            System.out.println("   Original signature: " + (isValid ? "VALID" : "INVALID"));
            System.out.println("   Tampered data: " + (!isTamperedValid ? "DETECTED" : "MISSED"));
            System.out.println("   Corrupted signature: " + (!isCorruptedValid ? "DETECTED" : "MISSED"));
            System.out.println();
            System.out.println("Sign & Verify example completed successfully!");
            System.out.println();

        } catch (PQCHybridException e) {
            System.err.println("PQC Hybrid Error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        } catch (Exception e) {
            System.err.println("Unexpected Error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }
}
