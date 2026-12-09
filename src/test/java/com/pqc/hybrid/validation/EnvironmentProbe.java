package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.config.CryptographicProviderFactory;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Captures the environment a validation run happened in, so the evidence can be reproduced and
 * audited later. Without this, a directory of certificates says nothing about which JDK,
 * provider or commit produced it.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
final class EnvironmentProbe {

    private EnvironmentProbe() {
        throw new AssertionError("Cannot instantiate EnvironmentProbe");
    }

    /** @return a human-readable environment report for the given run start time. */
    static String describe(Instant startedAt) {
        StringBuilder sb = new StringBuilder();
        sb.append("Validation campaign runtime environment\n");
        sb.append("=".repeat(60)).append("\n\n");
        line(sb, "Start time", DateTimeFormatter.ISO_OFFSET_DATE_TIME
                .withZone(ZoneId.systemDefault()).format(startedAt));
        line(sb, "Java", System.getProperty("java.version")
                + " (" + System.getProperty("java.vendor") + ")");
        line(sb, "JVM", System.getProperty("java.vm.name")
                + " " + System.getProperty("java.vm.version"));
        line(sb, "Operating system", System.getProperty("os.name")
                + " " + System.getProperty("os.version")
                + " (" + System.getProperty("os.arch") + ")");
        line(sb, "Cryptographic provider", providerDescription());
        line(sb, "OpenSSL", OpensslRunner.version());
        line(sb, "Commit", gitCommit());
        line(sb, "Working tree", gitDirty());
        return sb.toString();
    }

    /** @return provider name and version, or the failure reason. */
    static String providerDescription() {
        try {
            CryptographicProviderFactory.initialize();
            return CryptographicProviderFactory.getProvider().getName()
                    + " " + CryptographicProviderFactory.getProviderVersion();
        } catch (Exception e) {
            return "unavailable (" + e.getMessage() + ")";
        }
    }

    private static String gitCommit() {
        try {
            OpensslRunner.Result result = OpensslRunner.run("git", "rev-parse", "HEAD");
            return result.ok() ? result.output().strip() : "unknown";
        } catch (Exception e) {
            return "unknown";
        }
    }

    private static String gitDirty() {
        try {
            // The campaign's own output is excluded: it is being rewritten while this runs, so
            // counting it would report every campaign as "dirty" and hide real source changes.
            OpensslRunner.Result result = OpensslRunner.run("git", "status", "--porcelain",
                    "--", ".", ":(exclude)evidence");
            if (!result.ok()) {
                return "unknown";
            }
            return result.output().isBlank()
                    ? "clean"
                    : "has uncommitted changes";
        } catch (Exception e) {
            return "unknown";
        }
    }

    private static void line(StringBuilder sb, String label, String value) {
        sb.append(String.format("%-24s %s%n", label + ':', value));
    }
}
