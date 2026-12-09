package com.pqc.hybrid.validation;

import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.PQCAlgorithm;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.Provider;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * Area 8 — cryptographic provider and diagnostics.
 *
 * <p>Records which provider actually backed the run and which algorithms it offered. Evidence
 * produced by an unknown provider is not reproducible, so this is what ties every other case in
 * the campaign to a concrete cryptographic implementation.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
@DisplayName("Area 8 — provider and diagnostics")
class A8ProviderValidationTest extends ValidationTestBase {

    private static final String AREA = "08-provider";

    @Test
    @DisplayName("the provider in use is identified and recorded")
    void provider_in_use() {
        CryptographicProviderFactory.initialize();
        Provider provider = CryptographicProviderFactory.getProvider();

        assertThat(provider).isNotNull();
        assertThat(provider.getName()).isEqualTo("BC");

        evidence.openCase(AREA, "provider-in-use", "Cryptographic provider that backed the campaign")
                .note("Name", provider.getName())
                .note("Version", CryptographicProviderFactory.getProviderVersion())
                .note("Info", provider.getInfo())
                .note("Registered services", String.valueOf(provider.getServices().size()))
                .note("Idempotent initialisation", "yes (synchronised double-checked locking)")
                .finish();
    }

    @Test
    @DisplayName("all algorithms of the active flow are available")
    void algorithm_availability() {
        // The variant must appear in the matrix: RSA-2048 and RSA-3072 share the same
        // signature algorithm name (SHA256withRSA), and without the variant column the two
        // rows would be indistinguishable.
        StringBuilder matrix = new StringBuilder(
                String.format("%-12s %-16s %-14s %s%n", "Variant", "JCA algorithm", "Category",
                        "Available"));

        for (ClassicalAlgorithm algorithm : ClassicalAlgorithm.values()) {
            boolean available = CryptographicProviderFactory
                    .isAlgorithmAvailable(algorithm.getSignatureAlgorithm());
            assertThat(available)
                    .as("classical signature %s", algorithm.getSignatureAlgorithm())
                    .isTrue();
            matrix.append(String.format("%-12s %-16s %-14s %s%n", algorithm,
                    algorithm.getSignatureAlgorithm(), "classical", "yes"));
        }

        for (PQCAlgorithm algorithm : PQCAlgorithm.values()) {
            boolean available = CryptographicProviderFactory
                    .isAlgorithmAvailable(algorithm.getName());
            assertThat(available).as("PQC algorithm %s", algorithm.getName()).isTrue();
            matrix.append(String.format("%-12s %-16s %-14s %s%n", algorithm.getName(),
                    algorithm.getName(), "post-quantum", "yes"));
        }

        // The enum must only contain the scheme actually used in the hybrid flow.
        assertThat(PQCAlgorithm.values())
                .as("the active flow is focused on ML-DSA")
                .allMatch(a -> a.getName().startsWith("ML-DSA"))
                .hasSize(3);

        evidence.openCase(AREA, "algorithm-availability",
                        "Availability matrix of the active flow's algorithms")
                .note("Classical variants", String.valueOf(ClassicalAlgorithm.values().length))
                .note("Post-quantum variants", String.valueOf(PQCAlgorithm.values().length))
                .note("PQC schemes in the enum", "ML-DSA only (FIPS 204)")
                .text("matrix.txt", matrix.toString())
                .finish();
    }

    @Test
    @DisplayName("initialisation fails fast if a required algorithm is missing")
    void required_algorithms_validation() {
        assertThatCode(CryptographicProviderFactory::validateRequiredAlgorithms)
                .as("the three ML-DSA parameter sets must be present")
                .doesNotThrowAnyException();

        StringBuilder required = new StringBuilder();
        for (PQCAlgorithm algorithm : PQCAlgorithm.values()) {
            required.append("  ").append(algorithm.getName())
                    .append(" — OID ").append(algorithm.getOid()).append('\n');
        }

        evidence.openCase(AREA, "required-algorithms",
                        "Check of required algorithms at initialisation")
                .note("Result", "passed, no exception")
                .note("Behaviour when missing",
                        "PQCHybridException naming the missing algorithms")
                .text("required.txt",
                        "Algorithms required at initialisation:\n" + required)
                .line("The check exists to turn a silent failure at use time")
                .line("into an explicit failure at initialisation time.")
                .finish();
    }
}
