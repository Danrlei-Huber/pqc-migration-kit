package com.pqc.hybrid.core.benchmark;

import com.pqc.hybrid.core.certificate.HybridCertificateAuthority;
import com.pqc.hybrid.core.certificate.HybridCertificateValidator;
import com.pqc.hybrid.core.certificate.HybridCertificateValidator.HybridChainValidationResult;
import com.pqc.hybrid.core.certificate.HybridX509CertificateBuilder;
import com.pqc.hybrid.core.certificate.ValidationPolicy;
import com.pqc.hybrid.core.config.ClassicalAlgorithm;
import com.pqc.hybrid.core.config.CryptographicProviderFactory;
import com.pqc.hybrid.core.config.HybridAlgorithmPair;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.keygen.HybridKeyGenerator;
import com.pqc.hybrid.core.keygen.HybridKeyPair;

import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

import java.security.KeyPair;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Cost of the hybrid operations against their classical-only baseline, for each recommended
 * security level (ECDSA P-256/P-384/P-521 paired with ML-DSA-44/65/87).
 *
 * <p>Each primitive is measured on its own (classical and ML-DSA key generation, signing and
 * verification over 1 KiB) and at certificate level: issuing a leaf from a CA and validating a
 * two-certificate chain, both with and without the Catalyst extensions. The classical-only
 * certificate rows are the baseline for the cost of hybridisation.
 *
 * <p>Run with {@code java -cp <test classpath> org.openjdk.jmh.Main HybridOperationsBenchmark}.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 5, time = 1)
@Measurement(iterations = 5, time = 2)
@Fork(value = 5, jvmArgs = {"-Xms512m", "-Xmx1024m"})
public class HybridOperationsBenchmark {

    @Param({"128", "192", "256"})
    public int securityLevel;

    private static final byte[] DATA = new byte[1024];

    /**
     * Message signed by the signing benchmarks, changed on every invocation. Bouncy Castle's
     * ML-DSA is deterministic and uses rejection sampling, so signing one fixed message with one
     * key repeats the same number of rejections: the benchmark would measure that key's luck,
     * not the average cost. Varying the message averages over the rejection loop.
     */
    private final byte[] message = new byte[1024];
    private long contador;

    private ClassicalAlgorithm classical;
    private String classicalSignatureAlgorithm;
    private String pqcAlgorithm;

    private KeyPair classicalKeyPair;
    private KeyPair pqcKeyPair;
    private byte[] classicalSignature;
    private byte[] pqcSignature;

    private HybridKeyPair caKeys;
    private HybridKeyPair leafKeys;
    private HybridCertificateAuthority hybridCa;
    private HybridCertificateAuthority classicalCa;
    private HybridCertificateConfig leafConfig;
    private List<X509Certificate> hybridChain;
    private List<X509Certificate> classicalChain;

    @Setup(Level.Trial)
    public void setUp() throws Exception {
        CryptographicProviderFactory.initialize();
        java.util.logging.Logger.getLogger("com.pqc.hybrid").setLevel(java.util.logging.Level.WARNING);
        new java.util.Random(42).nextBytes(DATA);
        System.arraycopy(DATA, 0, message, 0, DATA.length);

        HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(securityLevel);
        classical = pair.classicalAlgorithm();
        pqcAlgorithm = pair.pqcAlgorithm().getName();

        classicalKeyPair = HybridKeyGenerator.generateClassicalKeyPair(classical);
        pqcKeyPair = HybridKeyGenerator.generatePQCKeyPair(pair.pqcAlgorithm());
        classicalSignatureAlgorithm = ClassicalAlgorithm.getSignatureAlgorithmForKey(classicalKeyPair.getPublic());
        classicalSignature = sign(classicalSignatureAlgorithm, classicalKeyPair, DATA);
        pqcSignature = sign(pqcAlgorithm, pqcKeyPair, DATA);

        caKeys = HybridKeyGenerator.generate(pair);
        leafKeys = HybridKeyGenerator.generate(pair);
        String caDn = "CN=Benchmark Root CA,O=TCC,C=BR";
        HybridCertificateConfig caConfig = HybridCertificateConfig.builder()
                .withAlgorithmPair(pair).withSubjectDN(caDn).withIssuerDN(caDn)
                .withValidityDays(3650).asCertificateAuthority(true).build();
        leafConfig = HybridCertificateConfig.builder()
                .withAlgorithmPair(pair).withSubjectDN("CN=leaf.benchmark,O=TCC,C=BR").withIssuerDN(caDn)
                .withValidityDays(365).build();

        hybridCa = HybridCertificateAuthority.createRoot(caConfig, caKeys);
        X509Certificate classicalRoot = HybridX509CertificateBuilder.builder(caConfig, caKeys)
                .withPQCExtensions(false).build();
        classicalCa = new HybridCertificateAuthority(caKeys, classicalRoot);

        hybridChain = List.of(hybridCa.issueCertificate(leafConfig, leafKeys), hybridCa.getCertificate());
        classicalChain = List.of(issueClassical(), classicalRoot);

        // Sanity: a benchmark that measures a failing path would be meaningless.
        check(HybridCertificateValidator.validateHybridChain(hybridChain).accepted(), "hybrid chain");
        check(HybridCertificateValidator.validateHybridChain(classicalChain, ValidationPolicy.classicalOnly())
                .accepted(), "classical chain");
        check(verify(pqcAlgorithm, pqcKeyPair, DATA, pqcSignature), "ML-DSA signature");
        check(verify(classicalSignatureAlgorithm, classicalKeyPair, DATA, classicalSignature), "classical signature");
    }

    // ------------------------------------------------------------------ primitives

    @Benchmark
    public KeyPair classicalKeyGeneration() {
        return HybridKeyGenerator.generateClassicalKeyPair(classical);
    }

    @Benchmark
    public KeyPair mlDsaKeyGeneration() {
        return HybridKeyGenerator.generatePQCKeyPair(HybridAlgorithmPair.recommended(securityLevel).pqcAlgorithm());
    }

    @Benchmark
    public byte[] classicalSigning() throws Exception {
        return sign(classicalSignatureAlgorithm, classicalKeyPair, proximaMensagem());
    }

    @Benchmark
    public byte[] mlDsaSigning() throws Exception {
        return sign(pqcAlgorithm, pqcKeyPair, proximaMensagem());
    }

    @Benchmark
    public boolean classicalVerification() throws Exception {
        return verify(classicalSignatureAlgorithm, classicalKeyPair, DATA, classicalSignature);
    }

    @Benchmark
    public boolean mlDsaVerification() throws Exception {
        return verify(pqcAlgorithm, pqcKeyPair, DATA, pqcSignature);
    }

    // ------------------------------------------------------------------ certificates

    @Benchmark
    public X509Certificate hybridIssuance() throws Exception {
        return hybridCa.issueCertificate(leafConfig, leafKeys);
    }

    @Benchmark
    public X509Certificate classicalIssuance() throws Exception {
        return issueClassical();
    }

    @Benchmark
    public HybridChainValidationResult hybridChainValidation() {
        return HybridCertificateValidator.validateHybridChain(hybridChain);
    }

    @Benchmark
    public HybridChainValidationResult classicalChainValidation() {
        return HybridCertificateValidator.validateHybridChain(classicalChain, ValidationPolicy.classicalOnly());
    }

    // ------------------------------------------------------------------ helpers

    private byte[] proximaMensagem() {
        long c = contador++;
        for (int i = 0; i < 8; i++) {
            message[i] = (byte) (c >>> (8 * i));
        }
        return message;
    }

    private X509Certificate issueClassical() throws Exception {
        return HybridX509CertificateBuilder.builder(leafConfig, leafKeys)
                .withIssuer(caKeys, classicalCa.getCertificate())
                .withPQCExtensions(false)
                .build();
    }

    private static byte[] sign(String algorithm, KeyPair pair, byte[] data) throws Exception {
        Signature s = Signature.getInstance(algorithm, "BC");
        s.initSign(pair.getPrivate());
        s.update(data);
        return s.sign();
    }

    private static boolean verify(String algorithm, KeyPair pair, byte[] data, byte[] signature)
            throws Exception {
        Signature s = Signature.getInstance(algorithm, "BC");
        s.initVerify(pair.getPublic());
        s.update(data);
        return s.verify(signature);
    }

    private static void check(boolean condition, String what) {
        if (!condition) {
            throw new IllegalStateException("Benchmark setup invalid: " + what + " does not verify");
        }
    }
}
