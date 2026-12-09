package com.pqc.hybrid.core.certificate;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import com.pqc.hybrid.core.certificate.asn1.PQCExtensionsStructure;
import com.pqc.hybrid.core.common.oid.AlgorithmOIDRegistry;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

public final class X509ExtensionManager {

    private static final String ALT_SIGNATURE_ALGORITHM_OID = AlgorithmOIDRegistry.OID_ALT_SIGNATURE_ALGORITHM;
    private static final String ALT_SIGNATURE_VALUE_OID = AlgorithmOIDRegistry.OID_ALT_SIGNATURE_VALUE;
    private static final String SUBJECT_ALT_PUBKEY_INFO_OID = AlgorithmOIDRegistry.OID_SUBJECT_ALT_PUBLIC_KEY_INFO;

    private final Map<String, Extension> extensions = new HashMap<>();

    /**
     * Gets the Alternative Signature Algorithm extension OID.
     */
    public static String getAltSignatureAlgorithmOID() {
        return ALT_SIGNATURE_ALGORITHM_OID;
    }

    /**
     * Gets the Alternative Signature Value extension OID.
     */
    public static String getAltSignatureValueOID() {
        return ALT_SIGNATURE_VALUE_OID;
    }

    /**
     * Gets the Subject Alternative Public Key Info extension OID.
     */
    public static String getSubjectAltPubKeyInfoOID() {
        return SUBJECT_ALT_PUBKEY_INFO_OID;
    }

    /**
     * Adds a generic X.509 extension whose value is already DER-encoded.
     *
     * <p>Extensions managed here are emitted by the certificate/CSR builders through the
     * {@code withExtensionManager(...)} hooks. The three Catalyst extension OIDs
     * (2.5.29.72/73/74) are reserved: the builders generate them from the actual signers and
     * ignore caller-supplied values for those OIDs.
     *
     * @param oid the extension OID
     * @param critical whether the extension is critical
     * @param derEncodedValue the DER-encoded value placed in the extension's OCTET STRING
     */
    public void addExtension(String oid, boolean critical, byte[] derEncodedValue) {
        Objects.requireNonNull(oid, "Extension OID cannot be null");
        Objects.requireNonNull(derEncodedValue, "Extension value cannot be null");
        extensions.put(oid, new Extension(new ASN1ObjectIdentifier(oid), critical, derEncodedValue));
    }

    /**
     * Adds a generic X.509 extension, DER-encoding the supplied ASN.1 value.
     *
     * @param oid the extension OID
     * @param critical whether the extension is critical
     * @param value the ASN.1 value to encode
     */
    public void addExtension(String oid, boolean critical, ASN1Encodable value) {
        Objects.requireNonNull(value, "Extension value cannot be null");
        try {
            addExtension(oid, critical, value.toASN1Primitive().getEncoded(ASN1Encoding.DER));
        } catch (IOException e) {
            throw new IllegalArgumentException("Failed to DER-encode extension value for " + oid, e);
        }
    }

    /**
     * Adds the alternative signature algorithm extension.
     *
     * @param algorithmOID the OID of the alternative signature algorithm
     * @param critical whether the extension is critical
     */
    public void addAltSignatureAlgorithmExtension(String algorithmOID, boolean critical) {
        Objects.requireNonNull(algorithmOID, "Algorithm OID cannot be null");
        try {
            AlgorithmIdentifier algId = new AlgorithmIdentifier(new ASN1ObjectIdentifier(algorithmOID));
            Extension ext = new Extension(
                    new ASN1ObjectIdentifier(ALT_SIGNATURE_ALGORITHM_OID),
                    critical,
                    algId.getEncoded()
            );
            extensions.put(ALT_SIGNATURE_ALGORITHM_OID, ext);
        } catch (IOException e) {
            throw new RuntimeException("Failed to create alternative signature algorithm extension", e);
        }
    }

    public void addPQCExtensions(AlgorithmIdentifier pqcAlgorithm, byte[] pqcSignature, 
                                  byte[] pqcPublicKeyBytes, boolean critical) {
        Objects.requireNonNull(pqcAlgorithm, "PQC AlgorithmIdentifier cannot be null");
        Objects.requireNonNull(pqcSignature, "PQC signature bytes cannot be null");
        Objects.requireNonNull(pqcPublicKeyBytes, "PQC public key bytes cannot be null");

        try {
            byte[] algEncoded = pqcAlgorithm.getEncoded();
            Extension altSigAlgExt = new Extension(
                    new ASN1ObjectIdentifier(ALT_SIGNATURE_ALGORITHM_OID),
                    critical,
                    algEncoded
            );
            extensions.put(ALT_SIGNATURE_ALGORITHM_OID, altSigAlgExt);

            byte[] signatureEncoded = new DERBitString(pqcSignature).getEncoded();
            Extension altSigValExt = new Extension(
                    new ASN1ObjectIdentifier(ALT_SIGNATURE_VALUE_OID),
                    critical,
                    signatureEncoded
            );
            extensions.put(ALT_SIGNATURE_VALUE_OID, altSigValExt);

            // extnValue carries the DER SubjectPublicKeyInfo SEQUENCE itself (X.509 2019,
            // subjectAltPublicKeyInfo); Extension(oid, critical, byte[]) adds the one OCTET STRING
            // wrapper the extnValue field requires.
            SubjectPublicKeyInfo spki = new SubjectPublicKeyInfo(pqcAlgorithm, pqcPublicKeyBytes);
            byte[] spkiEncoded = spki.getEncoded();
            Extension altPubKeyExt = new Extension(
                    new ASN1ObjectIdentifier(SUBJECT_ALT_PUBKEY_INFO_OID),
                    critical,
                    spkiEncoded
            );
            extensions.put(SUBJECT_ALT_PUBKEY_INFO_OID, altPubKeyExt);

        } catch (IOException e) {
            throw new RuntimeException("Failed to create PQC extensions", e);
        }
    }

    public PQCExtensionsStructure buildPQCExtensionsStructure() throws IOException {
        Extension altSigAlg = extensions.get(ALT_SIGNATURE_ALGORITHM_OID);
        Extension altSigVal = extensions.get(ALT_SIGNATURE_VALUE_OID);
        Extension altPubKey = extensions.get(SUBJECT_ALT_PUBKEY_INFO_OID);

        if (altSigAlg == null || altSigVal == null || altPubKey == null) {
            return null;
        }

        // Same representation the producers above write: AlgorithmIdentifier, BIT STRING and
        // SubjectPublicKeyInfo directly inside extnValue.
        AlgorithmIdentifier algId = AlgorithmIdentifier.getInstance(altSigAlg.getParsedValue());
        byte[] sigBytes = ASN1BitString.getInstance(altSigVal.getParsedValue()).getOctets();
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(altPubKey.getParsedValue());

        return new PQCExtensionsStructure(algId, sigBytes, spki);
    }

    /**
     * Adds the alternative signature value extension.
     *
     * @param signatureBytes the PQC signature bytes
     * @param critical whether the extension is critical
     */
    public void addAltSignatureValueExtension(byte[] signatureBytes, boolean critical) {
        Objects.requireNonNull(signatureBytes, "Signature bytes cannot be null");
        try {
            // altSignatureValue is a BIT STRING, encoded exactly as addPQCExtensions does.
            Extension ext = new Extension(
                    new ASN1ObjectIdentifier(ALT_SIGNATURE_VALUE_OID),
                    critical,
                    new DERBitString(signatureBytes).getEncoded()
            );
            extensions.put(ALT_SIGNATURE_VALUE_OID, ext);
        } catch (IOException e) {
            throw new RuntimeException("Failed to create alternative signature value extension", e);
        }
    }

    /**
     * Adds the subject alternative public key info extension.
     *
     * @param publicKeyBytes the DER-encoded SubjectPublicKeyInfo of the PQC public key
     *                       (e.g. {@code PublicKey.getEncoded()}); it becomes the extnValue content
     * @param critical whether the extension is critical
     */
    public void addSubjectAltPublicKeyInfoExtension(byte[] publicKeyBytes, boolean critical) {
        Objects.requireNonNull(publicKeyBytes, "Public key bytes cannot be null");
        Extension ext = new Extension(
                new ASN1ObjectIdentifier(SUBJECT_ALT_PUBKEY_INFO_OID),
                critical,
                publicKeyBytes
        );
        extensions.put(SUBJECT_ALT_PUBKEY_INFO_OID, ext);
    }

    /**
     * Gets an extension by OID.
     */
    public Extension getExtension(String oid) {
        return extensions.get(oid);
    }

    /**
     * Gets all managed extensions.
     */
    public Map<String, Extension> getAllExtensions() {
        return new HashMap<>(extensions);
    }

    /**
     * Checks if a specific extension is present.
     */
    public boolean hasExtension(String oid) {
        return extensions.containsKey(oid);
    }

    /**
     * Removes an extension.
     */
    public void removeExtension(String oid) {
        extensions.remove(oid);
    }

    /**
     * Clears all extensions.
     */
    public void clearAllExtensions() {
        extensions.clear();
    }

    /**
     * Gets the number of managed extensions.
     */
    public int getExtensionCount() {
        return extensions.size();
    }
}
