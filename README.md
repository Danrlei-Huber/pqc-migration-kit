# pqc-migration-kit 

**Version**: 1.0.0-BETA\
**Date**: November 27, 2026\
**Language**: Java 21\
**Framework**: BouncyCastle 1.84\

---

## Overview

**Goal**: A safe, gradual migration to post-quantum cryptography without giving up compatibility with existing infrastructure.

**Module scope**: **hybrid** X.509v3 certificates with a dual signature — a **classical**
signature (RSA or ECDSA) for backward compatibility and a **post-quantum** signature with
**ML-DSA** (FIPS 204), the only supported PQC scheme. Both must be valid for the certificate
to be accepted (**AND** logic). Other PQC algorithms (ML-KEM, SLH-DSA, Falcon) are **not**
in scope.

---

## Key Features

| Feature | Description |
|---------|-------------|
| **Dual Security** | Both signatures (classical + PQC) must be valid |
| **NIST Standardized** | Algorithms finalized by NIST in 2024 |
| **RFC 5280 Compliant** | Standard X.509 v3 extensions |
| **Modular** | Architecture cleanly separated by concern |
| **Type-Safe** | Algorithm enums with compile-time validation |
| **Immutable** | Final classes and Java 21 records for safety |
| **Zero-Copy** | Automatic cloning of sensitive arrays |
| **Extensible** | Factory pattern for new algorithms |

---

## Library Architecture

```
src/main/java/com/pqc/hybrid/core/
│
├── api/                          [Entry Point]
│   ├── PQCHybridCertificateAPI   ← Start here!
│   └── HybridSignatureStrategy   ← Signature strategy interface
│
├── keygen/                       [Key Generation]
│   ├── HybridKeyGenerator        ← Generates classical + PQC pairs
│   └── HybridKeyPair             ← Pair holding both keys
│
├── signature/                    [Digital Signatures]
│   ├── HybridSignatureManager    ← Dual signing (classical + PQC)
│   ├── HybridSignaturePair       ← Pair holding both signatures
│   ├── DualSignatureStrategy     ← Catalyst strategy (production)
│   ├── DualSignatureValidator    ← Validates both signatures
│   └── ml_dsa/                   ← MLDSASigner / MLDSAVerifier (FIPS 204)
│
├── certificate/                  [X.509 Certificates]
│   ├── HybridX509CertificateBuilder     ← Builds hybrid certs
│   ├── HybridCertificateValidator       ← Validates certs (classical + PQC)
│   ├── HybridCertificateAuthority       ← CA: createRoot / issueCertificate
│   ├── CertificateSigningRequestBuilder ← Creates PKCS#10 CSRs
│   ├── HybridSigner                     ← ContentSigner pair (Layer 1)
│   ├── X509ExtensionManager             ← Manages extensions
│   └── asn1/PQCExtensionsStructure      ← ASN.1 structure of the extensions
│
├── config/                       [Configuration]
│   ├── ClassicalAlgorithm        ← Enum: RSA-2048, ECDSA-P256, etc
│   ├── PQCAlgorithm              ← Enum: ML-DSA-44, ML-DSA-65, ML-DSA-87
│   ├── HybridAlgorithmPair       ← record: combines classical + PQC
│   ├── HybridCertificateConfig   ← Config builder for certs
│   └── CryptographicProviderFactory ← Initializes BouncyCastle
│
├── common/oid/                   [OIDs]
│   └── AlgorithmOIDRegistry      ← Maps OIDs ↔ algorithms
│
├── model/                        [Data Models]
│   └── HybridCertificateInfo     ← Metadata extracted from the certificate
│
├── exception/                    [Exceptions]
│   ├── PQCHybridException        ← Base
│   ├── CertificateException      ← Certificate errors
│   ├── InvalidSignatureException ← Invalid signature
│   ├── InvalidKeyException       ← Invalid key
│   └── AlgorithmNotSupportedException ← Unsupported algorithm
│
└── util/                         [Tools]
    ├── printer/                  ← Pretty-printers and HybridCertificateInspector
    └── export/                   ← PEM/DER export
```

> **Note:** the production flow uses the **Catalyst** model (ITU-T X.509 alternative
> signature, extensions `2.5.29.72/73/74`) via `DualSignatureStrategy`. See
> [Scope and removed components](#scope-and-removed-components) for what is outside the active flow.

---

## Scope and removed components

The production flow is the **Catalyst** model (`DualSignatureStrategy`), with ML-DSA as the
only PQC scheme. The `MLDSASigner`/`MLDSAVerifier` wrappers (`signature.ml_dsa`) are low-level
and are used by `HybridSignatureManager` and `HybridCertificateValidator`; they are not exposed
as an alternative API by the facade. Both accept keys of all three parameter sets
(ML-DSA-44/65/87).

> The *composite* signature (`draft-ietf-lamps-pq-composite-sigs`) and the `migration`
> package (a skeleton with no implementation) were **removed** in this version: they were
> outside the Catalyst path and backed no API functionality.

---

## Quick Start

### 1. Add to Maven (`pom.xml`)

```xml
<dependency>
    <groupId>com.pqc.hybrid</groupId>
    <artifactId>pqc-hybrid-certificates</artifactId>
    <version>1.0.0-BETA</version>
</dependency>
```

### 2. Initialize the Library

```java
import com.pqc.hybrid.core.api.PQCHybridCertificateAPI;
import com.pqc.hybrid.core.exception.PQCHybridException;

public class Example {
    public static void main(String[] args) throws PQCHybridException {
        // Initialize the API
        PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
        api.initialize();  // Registers BouncyCastle PQC
        
        System.out.println("API version: " + api.getVersion());
    }
}
```

### 3. Generate Hybrid Key Pairs

```java
// Generate for a security level (128, 192, or 256 bits)
HybridKeyPair keyPair = api.generateHybridKeyPair(128);
// Result: ECDSA-P256 + ML-DSA-44

System.out.println("Key pair: " + keyPair.getLabel());
// Output: "ECDSA + ML-DSA-44"
```

### 4. Sign Data with Both Algorithms

```java
import com.pqc.hybrid.core.signature.HybridSignatureManager;
import com.pqc.hybrid.core.signature.HybridSignaturePair;

byte[] data = "Important message".getBytes();

// The facade returns the envelope: [4-byte length][classical][PQC]
byte[] envelope = api.signData(data, keyPair);
System.out.println("Envelope: " + envelope.length + " bytes");

// To inspect the two halves separately:
HybridSignaturePair signature = HybridSignatureManager.sign(data, keyPair);
System.out.println("Classical signature: " + signature.getClassicalSignatureSize() + " bytes");
System.out.println("PQC signature: " + signature.getPQCSignatureSize() + " bytes");
```

### 5. Verify Signatures

```java
// Both signatures must be valid
boolean isValid = api.verifySignature(data, envelope, keyPair);
System.out.println("Signature valid: " + isValid);

// The pair returned by HybridSignatureManager can be verified too
boolean pairValid = HybridSignatureManager.verify(data, signature, keyPair);
```

### 6. Generate a Hybrid X.509 Certificate

```java
import com.pqc.hybrid.core.config.HybridCertificateConfig;

HybridCertificateConfig config = HybridCertificateConfig.builder()
    .withSubjectDN("CN=example.com,O=Company,C=BR")
    .withIssuerDN("CN=Example CA,O=Company,C=BR")
    .withValidityDays(365)
    .build();

X509Certificate cert = api.generateHybridCertificate(config, keyPair);

System.out.println("Certificate issued to: " + cert.getSubjectX500Principal());
System.out.println("Valid until: " + cert.getNotAfter());
```

---

## API Reference - Main Modules

### 🔑 Module: Key Generation (`com.pqc.hybrid.core.keygen`)

#### `HybridKeyGenerator`

**Static** class for generating hybrid key pairs.

**Methods**:

```java
// Generate with the recommended algorithms for a security level
public static HybridKeyPair generate(HybridAlgorithmPair algorithmPair)
    throws PQCHybridException

// Generate only the classical key
private static KeyPair generateClassicalKeyPair(
    ClassicalAlgorithm algorithm, Provider provider)

// Generate only the PQC key
private static KeyPair generatePQCKeyPair(
    PQCAlgorithm algorithm, Provider provider)
```

**Example**:

```java
HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
HybridKeyPair hybridPair = HybridKeyGenerator.generate(pair);

PublicKey classicalPubKey = hybridPair.getClassicalPublicKey();
PublicKey pqcPubKey = hybridPair.getPQCPublicKey();
```

#### `HybridKeyPair` (immutable final class)

Holds both key pairs.

**Getters**:

```java
PublicKey getClassicalPublicKey()
PrivateKey getClassicalPrivateKey()
PublicKey getPQCPublicKey()
PrivateKey getPQCPrivateKey()
String getClassicalAlgorithm()
String getPQCAlgorithm()
long getGenerationTime()
String getLabel()  // "ECDSA + ML-DSA-65"
```

---

### Module: Digital Signatures (`com.pqc.hybrid.core.signature`)

#### `HybridSignatureManager`

**Static** class for signing and verification.

**Methods**:

```java
// Sign data with both algorithms
public static HybridSignaturePair sign(byte[] data, HybridKeyPair keyPair)
    throws PQCHybridException

// Sign with a FIPS 204 context (ctx, up to 255 bytes)
public static HybridSignaturePair sign(byte[] data, HybridKeyPair keyPair, byte[] context)
    throws PQCHybridException

// Verify a signature (both must be valid); there is an overload with byte[] context
public static boolean verify(byte[] data, HybridSignaturePair signature,
                            HybridKeyPair keyPair)
    throws InvalidSignatureException

// Verify only the classical half (compatibility check)
public static boolean verifyClassicalOnly(byte[] data, HybridSignaturePair signature,
                                         HybridKeyPair keyPair)
    throws InvalidSignatureException
```

**Example**:

```java
byte[] data = "Data".getBytes();
HybridKeyPair keyPair = /* ... */;

// Sign
HybridSignaturePair sig = HybridSignatureManager.sign(data, keyPair);

// Verify - returns true only if BOTH signatures are valid
boolean valid = HybridSignatureManager.verify(data, sig, keyPair);
```

#### `HybridSignaturePair` (immutable final class)

Holds both signatures over the same document.

**Getters**:

```java
byte[] getClassicalSignature()        // ~256-512 bytes (RSA/ECDSA)
byte[] getPQCSignature()           // ~2440+ bytes (ML-DSA)
String getClassicalAlgorithm()
String getPQCAlgorithm()
byte[] getMessageHash()
int getClassicalSignatureSize()
int getPQCSignatureSize()
long getSignatureTime()
int getTotalSize()
String getLabel()
```

---

### Module: X.509 Certificates (`com.pqc.hybrid.core.certificate`)

#### `HybridX509CertificateBuilder`

Builder for X.509 v3 certificates with dual signatures.

**Methods**:

```java
public HybridX509CertificateBuilder(
    HybridCertificateConfig config, 
    HybridKeyPair keyPair)

// Add/replace extensions (the Catalyst OIDs 2.5.29.72/73/74 are generated by the builder)
public HybridX509CertificateBuilder withExtensionManager(
    X509ExtensionManager manager)

// Issue a classical-only signature
public HybridX509CertificateBuilder withPQCExtensions(boolean include)

// Build the certificate
public X509Certificate build() throws CertificateException
```

**Example**:

```java
HybridCertificateConfig config = HybridCertificateConfig.builder()
    .withSubjectDN("CN=example.com,O=Example,C=US")
    .withIssuerDN("CN=Example CA,O=Example,C=US")
    .withValidityDays(365)
    .build();

HybridKeyPair keyPair = /* ... */;

X509Certificate cert = new HybridX509CertificateBuilder(config, keyPair)
    .build();
```

#### `HybridCertificateValidator`

**Static** class for validating hybrid certificates. Every credential is taken from the
certificates presented; the decision to accept belongs to a `ValidationPolicy`.

**Recommended methods**:

```java
// One certificate against its issuer (classical + alternative + name chaining)
public static ValidationResult validateAgainstIssuer(X509Certificate cert, X509Certificate issuer)
public static ValidationResult validateAgainstIssuer(X509Certificate cert, X509Certificate issuer,
                                                     ValidationPolicy policy)

// Full chain, leaf → … → root: PKIX (classical) + alternative signature link by link
public static HybridChainValidationResult validateHybridChain(List<X509Certificate> chain)
public static HybridChainValidationResult validateHybridChain(List<X509Certificate> chain,
                                                              ValidationPolicy policy)
```

Without an explicit policy, `ValidationPolicy.strict()` applies: `REQUIRE_BOTH` with ML-DSA-44/65/87.

| Policy | Decided by | Use |
|--------|-----------|-----|
| `ValidationPolicy.strict()` | classical **and** alternative (default) | relying party that requires the PQ component |
| `ValidationPolicy.requireBoth(Set<PQCAlgorithm>)` | same, restricting the alternative algorithm | e.g. only ML-DSA-65/87 |
| `ValidationPolicy.classicalOnly()` | classical only (PQ reported, does not decide) | early migration phase; control |

The result carries `classicalValid()`/`pqcValid()` as **diagnostics**, `accepted()` as the
**verdict**, and `reasons()` — a list of `ValidationReason(code, chainIndex, detail)` that is
empty exactly when accepted. Codes: `CLASSICAL_PATH_INVALID`, `ALT_EXTENSIONS_MISSING`,
`ALT_SIGNATURE_INVALID`, `ALT_ALGORITHM_NOT_ALLOWED`, `ISSUER_ALT_KEY_MISSING`,
`ISSUER_NAME_MISMATCH`.

**Deprecated** (`@Deprecated`): `validateComprehensive` and `validatePQCSignature` (they check
the alternative signature with the *subject's* key, which is only correct for self-signed
certificates) and, on the facade, `validateCertificate` and `generateCompleteHybridCertificate`
(a demo shortcut; use `createRootCA` + `issueCertificate`).

**Example**:

```java
HybridChainValidationResult r = HybridCertificateValidator.validateHybridChain(
        List.of(leaf, subCa, root),
        ValidationPolicy.requireBoth(EnumSet.of(PQCAlgorithm.ML_DSA_65, PQCAlgorithm.ML_DSA_87)));

if (!r.accepted()) {
    r.reasons().forEach(m -> System.err.println(m.code() + " at link " + m.chainIndex()));
}
```

**Alternative signature verification** (`verifyAltSignature(cert, issuerAltPublicKey)`):
the algorithm is read from the certificate itself (`altSignatureAlgorithm`, `2.5.29.73`), so
it is checked before it reaches the provider. It is accepted only if it is ML-DSA-44,
ML-DSA-65 or ML-DSA-87, with absent parameters (RFC 9881), and the **same parameter set** as
the issuer's alternative key. Any other case — for example an ECDSA "alternative signature",
or ML-DSA-65 verified with an ML-DSA-44 key — throws `InvalidSignatureException`. In chain
validation such a link never counts as PQC-valid: an algorithm outside ML-DSA-44/65/87 shows
up as `ALT_ALGORITHM_NOT_ALLOWED`; the other cases as `ALT_SIGNATURE_INVALID`.

**Validity period**: `validateValidityPeriod(cert)` uses the RFC 5280 **inclusive** interval
(the exact instants of `notBefore` and `notAfter` are valid). The overload
`validateValidityPeriod(cert, Date)` evaluates at a given instant, useful for tests with a
fixed clock.

**Deprecated methods**: in `validateComprehensive`, `pqcSignatureValid` is `true` only when an
alternative signature was actually verified; a certificate without the PQC extensions reports
`false`.

> Validation does **not** check revocation (CRL/OCSP); that belongs to the lifecycle
> management layer.

#### `CertificateSigningRequestBuilder`

Builder for PKCS#10 CSRs (Certificate Signing Requests).

**Methods**:

```java
public CertificateSigningRequestBuilder(String subjectDN, HybridKeyPair keyPair)

// Non-Catalyst extensions go into the PKCS#10 extensionRequest attribute
public CertificateSigningRequestBuilder withExtensionManager(X509ExtensionManager manager)

public PKCS10CertificationRequest build() throws CertificateException
```

**Example**:

```java
String subjectDN = "CN=test.example.com,O=Example,C=US";
HybridKeyPair keyPair = /* ... */;

PKCS10CertificationRequest csr = new CertificateSigningRequestBuilder(subjectDN, keyPair)
    .build();

// Send the CSR to a CA
byte[] csrEncoded = csr.getEncoded();
```

#### `X509ExtensionManager`

Builds and reads, in memory, the three alternative-signature extensions. Certificates issued
by the production flow get these extensions from BouncyCastle's native builder; this class is
for callers that assemble the extensions by hand.

**Methods**:

```java
// Add all three extensions at once
public void addPQCExtensions(AlgorithmIdentifier pqcAlgorithm, byte[] pqcSignature,
                             byte[] pqcPublicKeyBytes, boolean critical)

// Read the three extensions back (null if any is missing)
public PQCExtensionsStructure buildPQCExtensionsStructure() throws IOException

// Add a generic extension (value already DER, or an ASN.1 value)
public void addExtension(String oid, boolean critical, byte[] derEncodedValue)
public void addExtension(String oid, boolean critical, ASN1Encodable value)

// Add the alternative algorithm extension
public void addAltSignatureAlgorithmExtension(String algorithmOID, boolean critical)

// Add the alternative signature value extension (raw signature bytes)
public void addAltSignatureValueExtension(byte[] signatureBytes, boolean critical)

// Add the alternative public key extension:
// publicKeyBytes is the DER SubjectPublicKeyInfo, e.g. PublicKey.getEncoded()
public void addSubjectAltPublicKeyInfoExtension(byte[] publicKeyBytes, boolean critical)

// Get an extension by OID
public Extension getExtension(String oid)

// Get all extensions
public Map<String, Extension> getAllExtensions()

// Check whether an extension exists
public boolean hasExtension(String oid)

// Remove an extension
public void removeExtension(String oid)

// Clear all
public void clearAllExtensions()
```

**Hybrid Extension OIDs**:

```java
public static final String OID_ALT_SIGNATURE_ALGORITHM = "2.5.29.73"
public static final String OID_ALT_SIGNATURE_VALUE = "2.5.29.74"
public static final String OID_SUBJECT_ALT_PUBLIC_KEY_INFO = "2.5.29.72"
```

**`extnValue` encoding** (the same one `HybridCertificateValidator` reads):

| Extension | `extnValue` content |
|-----------|---------------------|
| `altSignatureAlgorithm` (`2.5.29.73`) | `AlgorithmIdentifier` |
| `altSignatureValue` (`2.5.29.74`) | `BIT STRING` holding the signature |
| `subjectAltPublicKeyInfo` (`2.5.29.72`) | `SubjectPublicKeyInfo` (`SEQUENCE`), with no extra `OCTET STRING` |

#### `HybridCertificateInspector` (`util.printer`)

Diagnostic report for a certificate. It reports a **hybrid signature** only when the
certificate actually carries the `altSignatureValue` extension; the subject key's algorithm
does not count (an ML-DSA-signed certificate whose subject key is EC has a single signature).
Certificates with no critical extensions, or with no extensions at all, are inspected
normally.

```java
HybridCertificateInspector inspector = new HybridCertificateInspector();
boolean hybrid = inspector.isHybridCertificate(cert);   // looks for 2.5.29.72 / 2.5.29.74
String report = inspector.inspectCertificateToString(cert);
```

---

### Module: Configuration (`com.pqc.hybrid.core.config`)

#### `ClassicalAlgorithm` (Enum)

Supported classical algorithms with metadata.

**Values**:

```java
RSA_2048("RSA", 2048, "1.2.840.113549.1.1.1", 128 bits)
RSA_3072("RSA", 3072, "1.2.840.113549.1.1.1", 128 bits)
RSA_4096("RSA", 4096, "1.2.840.113549.1.1.1", 256 bits)

ECDSA_P256("ECDSA", 256, "1.2.840.10045.2.1", 128 bits)
ECDSA_P384("ECDSA", 384, "1.2.840.10045.2.1", 192 bits)
ECDSA_P521("ECDSA", 521, "1.2.840.10045.2.1", 256 bits)
```

**Methods**:

```java
String getAlgorithmName()
int getKeySize()
String getOid()
String getSignatureAlgorithm()
int getSecurityLevel()
```

#### `PQCAlgorithm` (Enum)

Supported post-quantum algorithms.

**Values**:

```java
// Signature Algorithms (ML-DSA — the module's only PQC scheme)
ML_DSA_44("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 128 bits)
ML_DSA_65("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 192 bits)
ML_DSA_87("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 256 bits)
```

**Methods**:

```java
String getName()
String getOid()
int getSecurityLevel()
int getPublicKeySize()
AlgorithmCategory getCategory()  // currently SIGNATURE
```

#### `HybridAlgorithmPair` (Record)

Combines a classical algorithm with a PQC one.

**Factory Methods**:

```java
// Get recommended pair for security level
public static HybridAlgorithmPair recommended(int securityLevel)
// 128 bits → ECDSA-P256 + ML-DSA-44
// 192 bits → ECDSA-P384 + ML-DSA-65
// 256 bits → ECDSA-P521 + ML-DSA-87

public ClassicalAlgorithm classicalAlgorithm()
public PQCAlgorithm pqcAlgorithm()
public String getDescription()  // "ECDSA-P256 + ML-DSA-65"
public boolean isSecurityBalanced()
public boolean areNistStandardized()
```

**Example**:

```java
// Get recommended
HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(256);

// Custom pair
HybridAlgorithmPair custom = new HybridAlgorithmPair(
    ClassicalAlgorithm.RSA_4096,
    PQCAlgorithm.ML_DSA_87
);
```

#### `HybridCertificateConfig.Builder`

Builder for certificate configuration.

**Methods**:

```java
public Builder withAlgorithmPair(HybridAlgorithmPair pair)
public Builder withSubjectDN(String dn)
public Builder withIssuerDN(String dn)
public Builder withValidityDays(long days)
public Builder withSerialNumber(BigInteger serial)
public Builder withSubjectAltNames(List<String> names)
public Builder asCertificateAuthority(boolean isCA)
public Builder withPathLenConstraint(int pathLen)
public Builder withIncludePrimarySignature(boolean include)
public Builder withIncludeAlternativeSignature(boolean include)
public Builder withAltSignatureExtensionsCritical(boolean critical)
public HybridCertificateConfig build()
```

**Example**:

```java
HybridCertificateConfig config = HybridCertificateConfig.builder()
    .withAlgorithmPair(HybridAlgorithmPair.recommended(192))
    .withSubjectDN("CN=secure.example.com,O=SecureOrg,C=US")
    .withIssuerDN("CN=Root CA,O=SecureOrg,C=US")
    .withValidityDays(730)  // 2 years
    .withSerialNumber(java.math.BigInteger.valueOf(1001))
    .build();
```

> `withIncludeAlternativeSignature(false)` issues a classical-only certificate (no `2.5.29.72/73/74`).
> `withIncludePrimarySignature(false)` is rejected by the certificate builder: X.509 always
> requires the primary signature. By default extensions `73/74` are **non-critical**;
> `withAltSignatureExtensionsCritical(true)` turns on strict mode.

---

### Module: OID Registry (`com.pqc.hybrid.core.common.oid`)

#### `AlgorithmOIDRegistry`

Central OID registry for all algorithms.

**OID Constants**:

```java
// ML-DSA OIDs
String OID_ML_DSA_44 = "2.16.840.1.101.3.4.3.17"
String OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
String OID_ML_DSA_87 = "2.16.840.1.101.3.4.3.19"

// X.509 Hybrid Extensions (ITU-T X.509 (2019) alternative-signature OIDs)
String OID_ALT_SIGNATURE_ALGORITHM = "2.5.29.73"
String OID_ALT_SIGNATURE_VALUE = "2.5.29.74"
String OID_SUBJECT_ALT_PUBLIC_KEY_INFO = "2.5.29.72"
```

**Lookup Methods**:

```java
// Get algorithm name from OID
public static String getAlgorithmName(String oid)
// Example: getAlgorithmName("2.16.840.1.101.3.4.3.18") → "ML-DSA-65"

// Get OID from algorithm name
public static String getOID(String algorithmName)
// Example: getOID("ML-DSA-65") → "2.16.840.1.101.3.4.3.18"

// Get algorithm type
public static AlgorithmType getAlgorithmType(String oid)

// Check if PQC
public static boolean isPQC(String oid)

// Check if classical
public static boolean isClassical(String oid)

// Check if hybrid extension
public static boolean isHybridExtension(String oid)

// Dump all OIDs
public static String dumpRegistry()
```

**Example**:

```java
// Resolve OID to algorithm name
String algName = AlgorithmOIDRegistry.getAlgorithmName("2.16.840.1.101.3.4.3.18");
System.out.println(algName);  // "ML-DSA-65"

// Verify it's PQC
boolean isPQC = AlgorithmOIDRegistry.isPQC("2.16.840.1.101.3.4.3.18");

// Get the reverse mapping
String oid = AlgorithmOIDRegistry.getOID("ML-DSA-65");
```

---

### Module: Exceptions (`com.pqc.hybrid.core.exception`)

Exception hierarchy:

```
RuntimeException
  └── PQCHybridException (base)
      ├── CertificateException
      ├── InvalidSignatureException
      ├── InvalidKeyException
      └── AlgorithmNotSupportedException
```

**Handling**:

```java
try {
    HybridKeyPair keyPair = api.generateHybridKeyPair(128);
} catch (PQCHybridException e) {
    System.err.println("Library error: " + e.getMessage());
    e.printStackTrace();
}
```

---

## 🛠️ Compiling and Building

### Build with Maven

```bash
# Compile
mvn clean compile

# Run tests
mvn test

# Create JAR
mvn package

# Generate JavaDoc
mvn javadoc:javadoc

# Install to local repository
mvn install
```

### Build with Script

```bash
# Make executable
chmod +x build.sh

# Available options
./build.sh clean      # Clean artifacts
./build.sh compile    # Compile
./build.sh test       # Run tests
./build.sh package    # Create JAR (default)
./build.sh install    # Install locally
./build.sh javadoc    # Generate documentation
```

---

## 📊 Algorithm Sizes (Reference)

| Algorithm | Type | Public Key | Private Key | Signature |
|-----------|------|------------|-------------|-----------|
| ECDSA-P256 | Classical | 91 B | 138 B | 70 B |
| RSA-2048 | Classical | 294 B | 1704 B | 256 B |
| ML-DSA-44 | PQC Sig | 1312 B | 2560 B | 2420 B |
| ML-DSA-65 | PQC Sig | 1952 B | 4032 B | 3309 B |
| ML-DSA-87 | PQC Sig | 2592 B | 4896 B | 4627 B |

---

## 🔒 Security Best Practices

### 1. Initialize Before Use
```java
PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
api.initialize();  // ALWAYS call this
```

### 2. Verify Both Signatures
```java
// Both must be valid
if (signature.getClassicalSignature() != null &&
    signature.getPQCSignature() != null &&
    verifyBoth(signature)) {
    // OK
}
```

### 3. Store Private Keys Securely
```java
// Private keys are cloned automatically,
// but do not keep them in memory indefinitely
PrivateKey privKey = keyPair.getClassicalPrivateKey();
// Use it, then discard it
```

### 4. Validate Certificates Completely
```java
// Validate the whole chain and decide by the policy's verdict, not by individual flags:
// a verifier that only looks at the classical part accepts certificates with a forged PQ part.
boolean accepted = HybridCertificateValidator
        .validateHybridChain(List.of(cert, issuerCert, rootCert))   // strict() by default
        .accepted();
```

### 5. Use Appropriate Security Levels
```java
// For critical applications:
HybridKeyPair keyPair = api.generateHybridKeyPair(256);  // maximum security

// For typical applications:
HybridKeyPair keyPair = api.generateHybridKeyPair(192);  // good balance

// For compatibility:
HybridKeyPair keyPair = api.generateHybridKeyPair(128);  // minimum
```

---

## Complete Examples

### Example 1: Generate a Complete Certificate

```java
import com.pqc.hybrid.core.api.PQCHybridCertificateAPI;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import java.security.cert.X509Certificate;

public class GenerateCertificateExample {
    public static void main(String[] args) throws Exception {
        // 1. Initialize
        PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
        api.initialize();
        
        // 2. Generate keys
        HybridKeyPair keyPair = api.generateHybridKeyPair(192);
        System.out.println("Key pair: " + keyPair.getLabel());
        
        // 3. Configure the certificate
        HybridCertificateConfig config = HybridCertificateConfig.builder()
            .withSubjectDN("CN=secure.example.com,O=Example,C=BR")
            .withIssuerDN("CN=Example CA,O=Example,C=BR")
            .withValidityDays(365)
            .build();
        
        // 4. Generate the certificate
        X509Certificate cert = api.generateHybridCertificate(config, keyPair);
        System.out.println("Certificate for: " + cert.getSubjectX500Principal());
        System.out.println("Valid until: " + cert.getNotAfter());
    }
}
```

### Example 2: Sign and Verify

```java
import com.pqc.hybrid.core.api.PQCHybridCertificateAPI;

public class SignAndVerifyExample {
    public static void main(String[] args) throws Exception {
        PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
        api.initialize();
        
        // Generate keys
        var keyPair = api.generateHybridKeyPair(256);
        
        // Data to sign
        byte[] data = "Important message".getBytes();
        
        // Sign (byte[] envelope)
        byte[] envelope = api.signData(data, keyPair);
        System.out.println("Envelope: " + envelope.length + " B");
        
        // Verify
        boolean valid = api.verifySignature(data, envelope, keyPair);
        System.out.println("Signature valid: " + valid);
        
        // Try with tampered data
        byte[] tamperedData = "Tampered message".getBytes();
        boolean validTampered = api.verifySignature(tamperedData, envelope, keyPair);
        System.out.println("Tampering detected: " + !validTampered);
    }
}
```

### Example 3: Validate a Certificate

```java
import com.pqc.hybrid.core.certificate.HybridCertificateValidator;
import java.security.cert.X509Certificate;

public class ValidateCertificateExample {
    public static void main(String[] args) throws Exception {
        X509Certificate cert = // ... load the certificate
        X509Certificate issuer = // ... load the issuer certificate
        
        // Individual checks
        System.out.println("Not expired: " + 
            HybridCertificateValidator.validateNotExpired(cert));
        
        System.out.println("DNs valid: " + 
            HybridCertificateValidator.validateDNs(cert));
        
        System.out.println("Within validity period: " + 
            HybridCertificateValidator.validateValidityPeriod(cert));
        
        // Full validation against the issuer (classical and alternative signature)
        var result = HybridCertificateValidator.validateAgainstIssuer(cert, issuer);
        System.out.println("Accepted: " + result.isAccepted()
            + " reasons: " + result.getReasons());
    }
}
```

---

## Tests

The library includes unit tests with JUnit 5 and integration tests with Failsafe. The default
build (`mvn verify`) runs the unit and integration tests and enforces the 75% JaCoCo gate. The
evidence campaign is outside the default build: 28 tests with `mvn test -Pvalidation`.

```bash
# Full build (unit + integration + JaCoCo)
mvn -B clean verify

# Unit tests only
mvn test

# Run a specific test
mvn test -Dtest=HybridKeyGeneratorTest

# Evidence campaign without writing into the repository
mvn test -Pvalidation -Dvalidation.output=/tmp/pqc-validation
```

Test locations:
```
src/test/java/com/pqc/hybrid/core/
├── keygen/
├── signature/
├── certificate/
├── config/
├── common/
├── validation/       ← -Pvalidation campaign
└── benchmark/        ← JMH (-Pbenchmark)
```

Security regression tests, in `certificate/`:

| Class | Covers |
|-------|--------|
| `AltSignatureAlgorithmHardeningTest` | `verifyAltSignature` rejects an alternative algorithm that is not ML-DSA, has parameters, or differs from the issuer key's parameter set |
| `ReportedFindingsRegressionTest` | inspector classification, null extension sets, validity-period boundaries, `pqcSignatureValid` without extensions |

The end-to-end validation tests (`src/test/java/com/pqc/hybrid/validation/`, tag
`validation`) are excluded from the default `mvn test` because they write evidence to
`evidence/`. To run them: `mvn test -Pvalidation`.

---

## Related Documentation

- [RFC 5280: X.509 Digital Certificates](https://tools.ietf.org/html/rfc5280)
- [NIST PQC Standardization](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization)
- [BouncyCastle Documentation](https://downloads.bouncycastle.org/java/docs/PQC-Almanac.pdf)
