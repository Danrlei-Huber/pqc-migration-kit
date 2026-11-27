# pqc-migration-kit 

**Versão**: 1.0.0-BETA\
**Data**: November 27, 2026\
**Linguagem**: Java 21\
**Framework**: BouncyCastle 1.84\

---

## Visão Geral

**Objetivo**: Migração segura e gradual para criptografia pós-quântica sem abandonar compatibilidade com infraestrutura existente.

**Escopo do módulo**: certificados X.509v3 **híbridos** com assinatura dupla — uma assinatura
**clássica** (RSA ou ECDSA) para compatibilidade retroativa e uma assinatura **pós-quântica**
com **ML-DSA** (FIPS 204), o único esquema PQC suportado. Ambas precisam ser válidas para o
certificado ser aceito (lógica **E**). Outros algoritmos PQC (ML-KEM, SLH-DSA, Falcon) **não**
fazem parte do escopo.

---

## Características Principais

| Feature | Descrição |
|---------|-----------|
| **Segurança Dual** | Ambas assinaturas (clássica + PQC) devem ser válidas |
| **NIST Padronizado** | Algoritmos finalizados pelo NIST em 2024 |
| **RFC 5280 Compliant** | Extensões X.509 v3 padrão |
| **Modular** | Arquitetura bem-separada por concerns |
| **Type-Safe** | Enums para algoritmos com validação em tempo de compilação |
| **Imutável** | Classes finais e records Java 21 para segurança |
| **Zero-Copy** | Clonagem automática de arrays sensíveis |
| **Extensível** | Factory pattern para novos algoritmos |

---

## Arquitetura da Biblioteca

```
src/main/java/com/pqc/hybrid/core/
│
├── api/                          [Ponto de Entrada]
│   ├── PQCHybridCertificateAPI   ← Start here!
│   └── HybridSignatureStrategy   ← Interface de estratégia de assinatura
│
├── keygen/                       [Geração de Chaves]
│   ├── HybridKeyGenerator        ← Gera pares clássicos + PQC
│   └── HybridKeyPair             ← Par com ambas as chaves
│
├── signature/                    [Assinatura Digital]
│   ├── HybridSignatureManager    ← Assina dual (clássico + PQC)
│   ├── HybridSignaturePair       ← Par com ambas as assinaturas
│   ├── DualSignatureStrategy     ← Estratégia Catalyst (produção)
│   └── DualSignatureValidator    ← Valida ambas as assinaturas
│
├── certificate/                  [Certificados X.509]
│   ├── HybridX509CertificateBuilder     ← Constrói certs híbridos
│   ├── HybridCertificateValidator       ← Valida certs (clássico + PQC)
│   ├── HybridCertificateAuthority       ← CA: createRoot / issueCertificate
│   ├── CertificateSigningRequestBuilder ← Cria PKCS#10 CSRs
│   ├── HybridSigner                     ← Par de ContentSigner (Layer 1)
│   ├── X509ExtensionManager             ← Gerencia extensões
│   └── asn1/PQCExtensionsStructure      ← Estrutura ASN.1 das extensões
│
├── config/                       [Configuração]
│   ├── ClassicalAlgorithm        ← Enum: RSA-2048, ECDSA-P256, etc
│   ├── PQCAlgorithm              ← Enum: ML-DSA-44, ML-DSA-65, ML-DSA-87
│   ├── HybridAlgorithmPair       ← record: combina clássico + PQC
│   ├── HybridCertificateConfig   ← Config builder para certs
│   └── CryptographicProviderFactory ← Inicializa BouncyCastle
│
├── common/oid/                   [OIDs]
│   └── AlgorithmOIDRegistry      ← Mapeia OIDs ↔ algoritmos
│
├── model/                        [Modelos de Dados]
│   └── HybridCertificateInfo     ← Metadados extraídos do certificado
│
├── exception/                    [Exceções]
│   ├── PQCHybridException        ← Base
│   ├── CertificateException      ← Erros de certificado
│   ├── InvalidSignatureException ← Assinatura inválida
│   ├── InvalidKeyException       ← Chave inválida
│   └── AlgorithmNotSupportedException ← Algoritmo não suportado
│
└── util/                         [Ferramentas]
    ├── printer/                  ← Pretty-printers (cert/chave/assinatura)
    └── export/                   ← Exportação PEM/DER
```

> **Nota:** o fluxo de produção usa o modelo **Catalyst** (assinatura alternativa
> ITU-T X.509, extensões `2.5.29.72/73/74`) via `DualSignatureStrategy`. Veja
> [Escopo e componentes removidos](#escopo-e-componentes-removidos) para o que está fora do fluxo ativo.

---

## Escopo e componentes removidos

O fluxo de produção é o modelo **Catalyst** (`DualSignatureStrategy`), com ML-DSA como único
esquema PQC. Os wrappers `MLDSASigner`/`MLDSAVerifier` (`signature.ml_dsa`) são de baixo nível e
são usados por `HybridSignatureManager` e `HybridCertificateValidator`; não são expostos como
uma API alternativa pela fachada.

> A assinatura *composite* (`draft-ietf-lamps-pq-composite-sigs`) e o pacote `migration`
> (esqueleto sem implementação) foram **removidos** nesta versão: estavam fora do caminho
> Catalyst e não sustentavam nenhuma funcionalidade da API.

---

## Quick Start

### 1. Adicione ao Maven (`pom.xml`)

```xml
<dependency>
    <groupId>com.pqc.hybrid</groupId>
    <artifactId>pqc-hybrid-certificates</artifactId>
    <version>1.0.0-BETA</version>
</dependency>
```

### 2. Inicialize a Biblioteca

```java
import com.pqc.hybrid.core.api.PQCHybridCertificateAPI;
import com.pqc.hybrid.core.exception.PQCHybridException;

public class Example {
    public static void main(String[] args) throws PQCHybridException {
        // Inicializar API
        PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
        api.initialize();  // Registra BouncyCastle PQC
        
        System.out.println("API versão: " + api.getVersion());
    }
}
```

### 3. Gere Pares de Chaves Híbridas

```java
// Gerar com nível de segurança (128, 192, ou 256 bits)
HybridKeyPair keyPair = api.generateHybridKeyPair(128);
// Resultado: ECDSA-P256 + ML-DSA-44

System.out.println("Par de chaves: " + keyPair.getLabel());
// Output: "ECDSA + ML-DSA-44"
```

### 4. Assine Dados com Ambos Algoritmos

```java
import com.pqc.hybrid.core.signature.HybridSignatureManager;
import com.pqc.hybrid.core.signature.HybridSignaturePair;

byte[] data = "Mensagem importante".getBytes();

// A fachada retorna o envelope: [4 bytes de tamanho][clássica][PQC]
byte[] envelope = api.signData(data, keyPair);
System.out.println("Envelope: " + envelope.length + " bytes");

// Para inspecionar as duas metades separadamente:
HybridSignaturePair signature = HybridSignatureManager.sign(data, keyPair);
System.out.println("Assinatura clássica: " + signature.getClassicalSignatureSize() + " bytes");
System.out.println("Assinatura PQC: " + signature.getPQCSignatureSize() + " bytes");
```

### 5. Verifique Assinaturas

```java
// Ambas assinaturas devem ser válidas
boolean isValid = api.verifySignature(data, envelope, keyPair);
System.out.println("Assinatura válida: " + isValid);

// Também é possível verificar o par retornado por HybridSignatureManager
boolean pairValid = HybridSignatureManager.verify(data, signature, keyPair);
```

### 6. Gere Certificado X.509 Híbrido

```java
import com.pqc.hybrid.core.config.HybridCertificateConfig;

HybridCertificateConfig config = HybridCertificateConfig.builder()
    .withSubjectDN("CN=example.com,O=Empresa,C=BR")
    .withIssuerDN("CN=Example CA,O=Empresa,C=BR")
    .withValidityDays(365)
    .build();

X509Certificate cert = api.generateHybridCertificate(config, keyPair);

System.out.println("Certificado gerado para: " + cert.getSubjectX500Principal());
System.out.println("Válido até: " + cert.getNotAfter());
```

---

## API Reference - Módulos Principais

### 🔑 Módulo: Geração de Chaves (`com.pqc.hybrid.core.keygen`)

#### `HybridKeyGenerator`

Classe **estática** para gerar pares de chaves híbridas.

**Métodos**:

```java
// Gerar com algoritmos recomendados para nível de segurança
public static HybridKeyPair generate(HybridAlgorithmPair algorithmPair)
    throws PQCHybridException

// Gerar apenas chave clássica
private static KeyPair generateClassicalKeyPair(
    ClassicalAlgorithm algorithm, Provider provider)

// Gerar apenas chave PQC
private static KeyPair generatePQCKeyPair(
    PQCAlgorithm algorithm, Provider provider)
```

**Exemplo**:

```java
HybridAlgorithmPair pair = HybridAlgorithmPair.recommended(192);
HybridKeyPair hybridPair = HybridKeyGenerator.generate(pair);

PublicKey classicalPubKey = hybridPair.getClassicalPublicKey();
PublicKey pqcPubKey = hybridPair.getPQCPublicKey();
```

#### `HybridKeyPair` (classe final imutável)

Imutável, contém ambos pares de chaves.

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

### Módulo: Assinatura Digital (`com.pqc.hybrid.core.signature`)

#### `HybridSignatureManager`

Classe **estática** para operações de assinatura e verificação.

**Métodos**:

```java
// Assinar dados com ambos algoritmos
public static HybridSignaturePair sign(byte[] data, HybridKeyPair keyPair)
    throws PQCHybridException

// Assinar com contexto FIPS 204 (ctx, até 255 bytes)
public static HybridSignaturePair sign(byte[] data, HybridKeyPair keyPair, byte[] context)
    throws PQCHybridException

// Verificar assinatura (ambas devem ser válidas); há sobrecarga com byte[] context
public static boolean verify(byte[] data, HybridSignaturePair signature,
                            HybridKeyPair keyPair)
    throws InvalidSignatureException

// Verificar apenas a metade clássica (checagem de compatibilidade)
public static boolean verifyClassicalOnly(byte[] data, HybridSignaturePair signature,
                                         HybridKeyPair keyPair)
    throws InvalidSignatureException
```

**Exemplo**:

```java
byte[] data = "Dados".getBytes();
HybridKeyPair keyPair = /* ... */;

// Assinar
HybridSignaturePair sig = HybridSignatureManager.sign(data, keyPair);

// Verificar - retorna true se AMBAS assinaturas forem válidas
boolean valid = HybridSignatureManager.verify(data, sig, keyPair);
```

#### `HybridSignaturePair` (classe final imutável)

Contém ambas assinaturas para o mesmo documento.

**Getters**:

```java
byte[] getClassicalSignature()        // ~256-512 bytes (RSA/ECDSA)
byte[] getPQCSignature()           // ~2440+ bytes (ML-DSA)
String getClassicalAlgorithm()
String getPQCAlgorithm()
byte[] getMessageHash()
int getClassicalSignatureSize()
int getPQCSignatureSize()
int getTotalSize()
long getSignatureTime()
String getLabel()
```

---

### Módulo: Certificados X.509 (`com.pqc.hybrid.core.certificate`)

#### `HybridX509CertificateBuilder`

Builder para construir certificados X.509 v3 com assinaturas dual.

**Métodos**:

```java
public HybridX509CertificateBuilder(
    HybridCertificateConfig config, 
    HybridKeyPair keyPair)

// Adicionar/substituir extensões (OIDs Catalyst 2.5.29.72/73/74 são gerados pelo builder)
public HybridX509CertificateBuilder withExtensionManager(
    X509ExtensionManager manager)

// Emitir somente assinatura clássica
public HybridX509CertificateBuilder withPQCExtensions(boolean include)

// Construir certificado
public X509Certificate build() throws CertificateException
```

**Exemplo**:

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

Classe **estática** para validar certificados híbridos. Toda credencial é tirada dos
certificados apresentados; a decisão de aceitar é de uma `ValidationPolicy`.

**Métodos recomendados**:

```java
// Um certificado contra o emissor (clássica + alternativa + encadeamento de nomes)
public static ValidationResult validateAgainstIssuer(X509Certificate cert, X509Certificate issuer)
public static ValidationResult validateAgainstIssuer(X509Certificate cert, X509Certificate issuer,
                                                     ValidationPolicy policy)

// Cadeia completa, folha → … → raiz: PKIX (clássica) + assinatura alternativa elo a elo
public static HybridChainValidationResult validateHybridChain(List<X509Certificate> chain)
public static HybridChainValidationResult validateHybridChain(List<X509Certificate> chain,
                                                              ValidationPolicy policy)
```

Sem política explícita vale `ValidationPolicy.strict()`: `REQUIRE_BOTH` com ML-DSA-44/65/87.

| Política | Decide por | Uso |
|----------|-----------|-----|
| `ValidationPolicy.strict()` | clássica **e** alternativa (padrão) | parte confiante que exige a componente PQ |
| `ValidationPolicy.requireBoth(Set<PQCAlgorithm>)` | idem, restringindo o algoritmo alternativo | ex.: só ML-DSA-65/87 |
| `ValidationPolicy.classicalOnly()` | só a clássica (PQ reportada, não decide) | fase inicial da migração; controle |

O resultado traz `classicalValid()`/`pqcValid()` como **diagnóstico**, `accepted()` como
**veredito** e `reasons()` — uma lista de `ValidationReason(code, chainIndex, detail)`, vazia
exatamente quando aceito. Códigos: `CLASSICAL_PATH_INVALID`, `ALT_EXTENSIONS_MISSING`,
`ALT_SIGNATURE_INVALID`, `ALT_ALGORITHM_NOT_ALLOWED`, `ISSUER_ALT_KEY_MISSING`,
`ISSUER_NAME_MISMATCH`.

**Obsoletos** (`@Deprecated`): `validateComprehensive` e `validatePQCSignature` (verificam a
assinatura alternativa com a chave do *sujeito*, correto só para autoassinados) e, na fachada,
`validateCertificate` e `generateCompleteHybridCertificate` (atalho de demonstração; use
`createRootCA` + `issueCertificate`).

**Exemplo**:

```java
HybridChainValidationResult r = HybridCertificateValidator.validateHybridChain(
        List.of(folha, subCa, raiz),
        ValidationPolicy.requireBoth(EnumSet.of(PQCAlgorithm.ML_DSA_65, PQCAlgorithm.ML_DSA_87)));

if (!r.accepted()) {
    r.reasons().forEach(m -> System.err.println(m.code() + " no elo " + m.chainIndex()));
}
```

> A validação **não** consulta revogação (CRL/OCSP); isso fica para a camada de gestão do
> ciclo de vida.

#### `CertificateSigningRequestBuilder`

Builder para PKCS#10 CSRs (Certificate Signing Requests).

**Métodos**:

```java
public CertificateSigningRequestBuilder(String subjectDN, HybridKeyPair keyPair)

// Extensões não-Catalyst vão no atributo PKCS#10 extensionRequest
public CertificateSigningRequestBuilder withExtensionManager(X509ExtensionManager manager)

public PKCS10CertificationRequest build() throws CertificateException
```

**Exemplo**:

```java
String subjectDN = "CN=test.example.com,O=Example,C=US";
HybridKeyPair keyPair = /* ... */;

PKCS10CertificationRequest csr = new CertificateSigningRequestBuilder(subjectDN, keyPair)
    .build();

// Enviar CSR para uma CA
byte[] csrEncoded = csr.getEncoded();
```

#### `X509ExtensionManager`

Gerencia extensões customizadas de certificados.

**Métodos**:

```java
// Adicionar extensão genérica (valor já DER ou valor ASN.1)
public void addExtension(String oid, boolean critical, byte[] derEncodedValue)
public void addExtension(String oid, boolean critical, ASN1Encodable value)

// Adicionar extensão de algoritmo alternativo
public void addAltSignatureAlgorithmExtension(String algorithmOID, boolean critical)

// Adicionar extensão de valor de assinatura alternativa
public void addAltSignatureValueExtension(byte[] signatureBytes, boolean critical)

// Adicionar extensão de chave pública alternativa
public void addSubjectAltPublicKeyInfoExtension(byte[] publicKeyBytes, boolean critical)

// Obter extensão por OID
public Extension getExtension(String oid)

// Obter todas extensões
public Map<String, Extension> getAllExtensions()

// Verificar se existe extensão
public boolean hasExtension(String oid)

// Remover extensão
public void removeExtension(String oid)

// Limpar todas
public void clearAllExtensions()
```

**OIDs de Extensões Híbridas**:

```java
public static final String OID_ALT_SIGNATURE_ALGORITHM = "2.5.29.73"
public static final String OID_ALT_SIGNATURE_VALUE = "2.5.29.74"
public static final String OID_SUBJECT_ALT_PUBLIC_KEY_INFO = "2.5.29.72"
```

---

### Módulo: Configuração (`com.pqc.hybrid.core.config`)

#### `ClassicalAlgorithm` (Enum)

Algoritmos clássicos suportados com metadados.

**Valores**:

```java
RSA_2048("RSA", 2048, "1.2.840.113549.1.1.1", 128 bits)
RSA_3072("RSA", 3072, "1.2.840.113549.1.1.1", 128 bits)
RSA_4096("RSA", 4096, "1.2.840.113549.1.1.1", 256 bits)

ECDSA_P256("ECDSA", 256, "1.2.840.10045.2.1", 128 bits)
ECDSA_P384("ECDSA", 384, "1.2.840.10045.2.1", 192 bits)
ECDSA_P521("ECDSA", 521, "1.2.840.10045.2.1", 256 bits)
```

**Métodos**:

```java
String getAlgorithmName()
int getKeySize()
String getOid()
String getSignatureAlgorithm()
int getSecurityLevel()
```

#### `PQCAlgorithm` (Enum)

Algoritmos pós-quânticos suportados.

**Valores**:

```java
// Signature Algorithms (ML-DSA — único esquema PQC do módulo)
ML_DSA_44("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 128 bits)
ML_DSA_65("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 192 bits)
ML_DSA_87("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 256 bits)
```

**Métodos**:

```java
String getName()
String getOid()
int getSecurityLevel()
int getPublicKeySize()
AlgorithmCategory getCategory()  // atualmente SIGNATURE
```

#### `HybridAlgorithmPair` (Record)

Combina um algoritmo clássico com um PQC.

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

**Exemplo**:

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

Builder para configuração de certificados.

**Métodos**:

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

**Exemplo**:

```java
HybridCertificateConfig config = HybridCertificateConfig.builder()
    .withAlgorithmPair(HybridAlgorithmPair.recommended(192))
    .withSubjectDN("CN=secure.example.com,O=SecureOrg,C=US")
    .withIssuerDN("CN=Root CA,O=SecureOrg,C=US")
    .withValidityDays(730)  // 2 years
    .withSerialNumber(java.math.BigInteger.valueOf(1001))
    .build();
```

> `withIncludeAlternativeSignature(false)` emite certificado apenas clássico (sem `2.5.29.72/73/74`).
> `withIncludePrimarySignature(false)` é rejeitado pelo construtor de certificado: o formato X.509
> sempre exige a assinatura primária. Por padrão as extensões `73/74` são **não críticas**;
> `withAltSignatureExtensionsCritical(true)` liga o modo estrito.

---

### Módulo: Registry de OIDs (`com.pqc.hybrid.core.common.oid`)

#### `AlgorithmOIDRegistry`

Registro central de OIDs para todos algoritmos.

**Constantes de OID**:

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

**Métodos de Lookup**:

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

**Exemplo**:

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

### Módulo: Exceções (`com.pqc.hybrid.core.exception`)

Hierarquia de exceções:

```
RuntimeException
  └── PQCHybridException (base)
      ├── CertificateException
      ├── InvalidSignatureException
      ├── InvalidKeyException
      └── AlgorithmNotSupportedException
```

**Tratamento**:

```java
try {
    HybridKeyPair keyPair = api.generateHybridKeyPair(128);
} catch (PQCHybridException e) {
    System.err.println("Erro na biblioteca: " + e.getMessage());
    e.printStackTrace();
}
```

---

## 🛠️ Compilação e Build

### Build com Maven

```bash
# Compilar
mvn clean compile

# Executar testes
mvn test

# Criar JAR
mvn package

# Gerar JavaDoc
mvn javadoc:javadoc

# Instalar em repositório local
mvn install
```

### Build com Script

```bash
# Make executable
chmod +x build.sh

# Opções disponíveis
./build.sh clean      # Limpar artifacts
./build.sh compile    # Compilar
./build.sh test       # Rodar testes
./build.sh package    # Criar JAR (default)
./build.sh install    # Instalar localmente
./build.sh javadoc    # Gerar documentação
```

---

## 📊 Tamanhos de Algoritmos (Referência)

| Algoritmo | Tipo | Chave Pública | Chave Privada | Assinatura |
|-----------|------|---------------|---------------|-----------|
| ECDSA-P256 | Classical | 91 B | 138 B | 70 B |
| RSA-2048 | Classical | 294 B | 1704 B | 256 B |
| ML-DSA-44 | PQC Sig | 1312 B | 2560 B | 2420 B |
| ML-DSA-65 | PQC Sig | 1952 B | 4032 B | 3309 B |
| ML-DSA-87 | PQC Sig | 2592 B | 4896 B | 4627 B |

---

## 🔒 Boas Práticas de Segurança

### 1. Inicializar Antes de Usar
```java
PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
api.initialize();  // SEMPRE chamar
```

### 2. Verificar Ambas Assinaturas
```java
// Ambas devem ser válidas
if (signature.getClassicalSignature() != null &&
    signature.getPQCSignature() != null &&
    verifyBoth(signature)) {
    // OK
}
```

### 3. Armazenar Chaves Privadas Seguramente
```java
// As chaves privadas são clonadas automaticamente
// Mas não deixe em memória por tempo indeterminado
PrivateKey privKey = keyPair.getClassicalPrivateKey();
// Use e limpe
```

### 4. Validar Certificados Completamente
```java
// Valide a cadeia inteira e decida pelo veredito da política, não por flags soltas:
// um verificador que olha só a parte clássica aceita certificados com a parte PQ forjada.
boolean aceito = HybridCertificateValidator
        .validateHybridChain(List.of(cert, issuerCert, rootCert))   // strict() por padrão
        .accepted();
```

### 5. Usar Níveis de Segurança Apropriados
```java
// Para aplicações críticas:
HybridKeyPair keyPair = api.generateHybridKeyPair(256);  // máxima segurança

// Para aplicações normais:
HybridKeyPair keyPair = api.generateHybridKeyPair(192);  // bom balanço

// Para compatibilidade:
HybridKeyPair keyPair = api.generateHybridKeyPair(128);  // mínimo
```

---

## Exemplos Completos

### Exemplo 1: Gerar Certificado Completo

```java
import com.pqc.hybrid.core.api.PQCHybridCertificateAPI;
import com.pqc.hybrid.core.config.HybridCertificateConfig;
import com.pqc.hybrid.core.keygen.HybridKeyPair;
import java.security.cert.X509Certificate;

public class GenerateCertificateExample {
    public static void main(String[] args) throws Exception {
        // 1. Inicializar
        PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
        api.initialize();
        
        // 2. Gerar chaves
        HybridKeyPair keyPair = api.generateHybridKeyPair(192);
        System.out.println("Par de chaves: " + keyPair.getLabel());
        
        // 3. Configurar certificado
        HybridCertificateConfig config = HybridCertificateConfig.builder()
            .withSubjectDN("CN=secure.example.com,O=Example,C=BR")
            .withIssuerDN("CN=Example CA,O=Example,C=BR")
            .withValidityDays(365)
            .build();
        
        // 4. Gerar certificado
        X509Certificate cert = api.generateHybridCertificate(config, keyPair);
        System.out.println("Certificado para: " + cert.getSubjectX500Principal());
        System.out.println("Válido até: " + cert.getNotAfter());
    }
}
```

### Exemplo 2: Assinar e Verificar

```java
import com.pqc.hybrid.core.api.PQCHybridCertificateAPI;

public class SignAndVerifyExample {
    public static void main(String[] args) throws Exception {
        PQCHybridCertificateAPI api = new PQCHybridCertificateAPI();
        api.initialize();
        
        // Gerar chaves
        var keyPair = api.generateHybridKeyPair(256);
        
        // Dados para assinar
        byte[] data = "Mensagem importante".getBytes();
        
        // Assinar (envelope byte[])
        byte[] envelope = api.signData(data, keyPair);
        System.out.println("Envelope: " + envelope.length + " B");
        
        // Verificar
        boolean valid = api.verifySignature(data, envelope, keyPair);
        System.out.println("Assinatura válida: " + valid);
        
        // Tentar com dados alterados
        byte[] tamperedData = "Mensagem alterada".getBytes();
        boolean validTampered = api.verifySignature(tamperedData, envelope, keyPair);
        System.out.println("Dados alterados detectados: " + !validTampered);
    }
}
```

### Exemplo 3: Validar Certificado

```java
import com.pqc.hybrid.core.certificate.HybridCertificateValidator;
import java.security.cert.X509Certificate;

public class ValidateCertificateExample {
    public static void main(String[] args) throws Exception {
        X509Certificate cert = // ... carregar certificado
        X509Certificate issuer = // ... carregar certificado do emissor
        
        // Validações individuais
        System.out.println("Não expirado: " + 
            HybridCertificateValidator.validateNotExpired(cert));
        
        System.out.println("DNs válidas: " + 
            HybridCertificateValidator.validateDNs(cert));
        
        System.out.println("Período válido: " + 
            HybridCertificateValidator.validateValidityPeriod(cert));
        
        // Validação completa contra o emissor (assinatura clássica e alternativa)
        var resultado = HybridCertificateValidator.validateAgainstIssuer(cert, issuer);
        System.out.println("Aceito: " + resultado.isAccepted()
            + " motivos: " + resultado.getReasons());
    }
}
```

---

## Testes

A biblioteca inclui testes unitários com JUnit 5 e testes de integração com Failsafe. O build
padrão (`mvn verify`) executa **214 testes unitários + 12 de integração**, todos verdes, e aplica
o gate JaCoCo de 75%. A campanha de evidências fica fora do build padrão: 28 testes com
`mvn test -Pvalidacao` (52 casos, 214 artefatos em `evidencias/`).

```bash
# Build completo (unitários + integração + JaCoCo)
mvn -B clean verify

# Rodar teste específico
mvn test -Dtest=HybridKeyGeneratorTest

# Campanha de evidências sem sobrescrever os artefatos versionados
mvn test -Pvalidacao -Dvalidacao.saida=/tmp/opencode/pqc-validacao
```

Localizações de testes:
```
src/test/java/com/pqc/hybrid/core/
├── keygen/
├── signature/
├── certificate/
├── config/
├── common/
├── validation/       ← campanha -Pvalidacao
└── benchmark/        ← JMH (-Pbenchmark)
```

---

## Documentação Relacionada

- [RFC 5280: X.509 Digital Certificates](https://tools.ietf.org/html/rfc5280)
- [NIST PQC Standardization](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization)
- [BouncyCastle Documentation](https://downloads.bouncycastle.org/java/docs/PQC-Almanac.pdf)
