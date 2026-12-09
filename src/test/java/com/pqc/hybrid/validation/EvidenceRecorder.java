package com.pqc.hybrid.validation;

import org.junit.jupiter.api.extension.ExtensionContext;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Collects the raw evidence produced by the module validation campaign and writes it, together
 * with a manifest, under the evidence root (by default {@code evidence/}, overridable with
 * {@code -Dvalidation.output=<path>}).
 *
 * <p>Only <b>public</b> material is ever recorded: certificates, CSRs, public keys and
 * signatures. Private keys are never written — the library does not export them, and the
 * repository's {@code .gitignore} keeps private-key extensions ignored as a second line of
 * defence.
 *
 * <p>The recorder is a per-session singleton stored as a {@link ExtensionContext.Store.CloseableResource}
 * in the <b>root</b> extension context. That is what guarantees exactly one flush per test
 * session: {@code @AfterAll} would fire once per class, producing a partial manifest.
 *
 * @author PQC Hybrid Team
 * @version 1.0.0-BETA
 */
public final class EvidenceRecorder implements ExtensionContext.Store.CloseableResource {

    private static final String OUTPUT_PROPERTY = "validation.output";
    private static final String DEFAULT_OUTPUT = "evidence";
    private static final ExtensionContext.Namespace NAMESPACE =
            ExtensionContext.Namespace.create(EvidenceRecorder.class);

    private final Path root;
    private final Instant startedAt = Instant.now();
    private final List<Artifact> artifacts = new ArrayList<>();
    private final List<CaseRecord> cases = new ArrayList<>();

    private EvidenceRecorder(Path root) {
        this.root = root;
    }

    /**
     * Returns the session-wide recorder, creating (and registering for flush) on first use.
     *
     * @param context any extension context; the root context is used for storage
     * @return the shared recorder
     */
    public static EvidenceRecorder forSession(ExtensionContext context) {
        return context.getRoot()
                .getStore(NAMESPACE)
                .getOrComputeIfAbsent(EvidenceRecorder.class,
                        key -> new EvidenceRecorder(resolveRoot()),
                        EvidenceRecorder.class);
    }

    private static Path resolveRoot() {
        String configured = System.getProperty(OUTPUT_PROPERTY);
        return Path.of(configured == null || configured.isBlank() ? DEFAULT_OUTPUT : configured)
                .toAbsolutePath()
                .normalize();
    }

    /** @return the evidence root directory. */
    public Path root() {
        return root;
    }

    /**
     * Opens a case: creates {@code <root>/<area>/<caseId>/} and returns a handle that writes
     * artifacts into it and accumulates notes for the case report.
     *
     * @param area   area directory, e.g. {@code "01-key-generation"}
     * @param caseId case directory, e.g. {@code "ecdsa-p384"}
     * @param title  human-readable title for the manifest
     * @return the case handle
     */
    public EvidenceCase openCase(String area, String caseId, String title) {
        Path dir = root.resolve(area).resolve(caseId);
        try {
            Files.createDirectories(dir);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to create evidence directory " + dir, e);
        }
        EvidenceCase handle = new EvidenceCase(this, area, caseId, title, dir);
        cases.add(handle.record);
        return handle;
    }

    /**
     * Records that a case could not run — typically because an external tool is absent. The
     * absence of evidence must appear in the manifest rather than silently vanish.
     */
    public void recordSkipped(String area, String caseId, String title, String reason) {
        CaseRecord record = new CaseRecord(area, caseId, title);
        record.skipped = reason;
        cases.add(record);
    }

    void register(Artifact artifact) {
        artifacts.add(artifact);
    }

    @Override
    public void close() throws IOException {
        Files.createDirectories(root);
        Files.writeString(root.resolve("environment.txt"), EnvironmentProbe.describe(startedAt),
                StandardCharsets.UTF_8);
        Files.writeString(root.resolve("manifest.json"), ManifestWriter.toJson(this),
                StandardCharsets.UTF_8);
        Files.writeString(root.resolve("MANIFEST.md"), ManifestWriter.toMarkdown(this),
                StandardCharsets.UTF_8);
        Files.writeString(root.resolve("SHA256SUMS"), ManifestWriter.toSha256Sums(this),
                StandardCharsets.UTF_8);
    }

    Instant startedAt() {
        return startedAt;
    }

    List<Artifact> artifacts() {
        return artifacts;
    }

    List<CaseRecord> cases() {
        return cases;
    }

    // ------------------------------------------------------------------ case handle

    /** Writes the artifacts of a single validation case and accumulates its report notes. */
    public static final class EvidenceCase {

        private final EvidenceRecorder recorder;
        private final Path dir;
        private final CaseRecord record;

        private EvidenceCase(EvidenceRecorder recorder, String area, String caseId, String title,
                             Path dir) {
            this.recorder = recorder;
            this.dir = dir;
            this.record = new CaseRecord(area, caseId, title);
        }

        /** @return the directory this case writes into. */
        public Path dir() {
            return dir;
        }

        /** Adds a {@code key: value} line to the case report. */
        public EvidenceCase note(String key, String value) {
            record.notes.put(key, value);
            return this;
        }

        /** Adds a free-form paragraph to the case report. */
        public EvidenceCase line(String line) {
            record.lines.add(line);
            return this;
        }

        /**
         * Writes raw bytes as an artifact and records its SHA-256.
         *
         * @param name file name inside the case directory
         * @param data the bytes to persist
         * @return this handle
         */
        public EvidenceCase bytes(String name, byte[] data) {
            requirePublicMaterial(name);
            Path file = dir.resolve(name);
            try {
                Files.write(file, data);
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to write artifact " + file, e);
            }
            recorder.register(new Artifact(relative(file), data.length, sha256(data),
                    record.area, record.caseId));
            record.artifacts.add(name);
            return this;
        }

        /** Writes UTF-8 text as an artifact and records its SHA-256. */
        public EvidenceCase text(String name, String content) {
            return bytes(name, content.getBytes(StandardCharsets.UTF_8));
        }

        /**
         * Finishes the case, writing {@code report.txt} from the accumulated notes.
         * Intended to be called once, at the end of the test method.
         */
        public void finish() {
            StringBuilder sb = new StringBuilder();
            sb.append(record.title).append('\n');
            sb.append("=".repeat(Math.min(record.title.length(), 78))).append("\n\n");
            record.notes.forEach((k, v) -> sb.append(String.format("%-38s %s%n", k + ':', v)));
            if (!record.lines.isEmpty()) {
                sb.append('\n');
                record.lines.forEach(line -> sb.append(line).append('\n'));
            }
            if (!record.artifacts.isEmpty()) {
                sb.append("\nArtifacts written by this case:\n");
                record.artifacts.forEach(a -> sb.append("  - ").append(a).append('\n'));
            }
            Path file = dir.resolve("report.txt");
            byte[] content = sb.toString().getBytes(StandardCharsets.UTF_8);
            try {
                Files.write(file, content);
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to write case report " + file, e);
            }
            // The report is evidence too: it goes into the manifest and SHA256SUMS, even though
            // it does not list itself among the case's artifacts.
            recorder.register(new Artifact(relative(file), content.length, sha256(content),
                    record.area, record.caseId));
        }

        private String relative(Path file) {
            return recorder.root.relativize(file).toString().replace('\\', '/');
        }

        /**
         * Refuses file names that would carry private key material. The campaign only ever
         * records public artifacts; this makes an accidental slip fail loudly instead of
         * writing a secret into a versioned directory.
         */
        private static void requirePublicMaterial(String name) {
            String lower = name.toLowerCase();
            if (lower.endsWith(".key") || lower.endsWith(".p12") || lower.endsWith(".pkcs8")
                    || lower.endsWith(".jks") || lower.contains("private")
                    || lower.contains("privada")) {   // Portuguese spelling, kept as a guard
                throw new IllegalArgumentException(
                        "The campaign records public material only; refused name: " + name);
            }
        }
    }

    // ------------------------------------------------------------------ records

    record Artifact(String path, long size, String sha256, String area, String caseId) {
    }

    static final class CaseRecord {
        final String area;
        final String caseId;
        final String title;
        final Map<String, String> notes = new LinkedHashMap<>();
        final List<String> lines = new ArrayList<>();
        final List<String> artifacts = new ArrayList<>();
        String skipped;

        CaseRecord(String area, String caseId, String title) {
            this.area = area;
            this.caseId = caseId;
            this.title = title;
        }
    }

    static String sha256(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
