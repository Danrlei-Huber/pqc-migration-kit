# PQC Hybrid Certificates Library — Documentação do Módulo

**Versão**: `1.0.0-BETA` | **Java**: 21 | **Runtime**: BouncyCastle 1.84

---

## Índice

- [Visão Geral](#visão-geral)
- [Pacotes](#pacotes)
- [API de Entrada — `PQCHybridCertificateAPI`](#api-de-entrada--pqchybridcertificateapi)
- [Configuração — `config`](#configuração--config)
- [Geração de Chaves — `keygen`](#geração-de-chaves--keygen)
- [Assinatura Digital — `signature`](#assinatura-digital--signature)
- [Certificados Digitais — `certificate`](#certificados-digitais--certificate)
- [Registro de OIDs — `common.oid`](#registro-de-oids--commonoid)
- [Modelos de Dados — `model`](#modelos-de-dados--model)
- [Exceções — `exception`](#exceções--exception)
- [Utilitários — `util`](#utilitários--util)
- [Exemplos — `examples`](#exemplos--examples)
- [Testes](#testes)

---

## Visão Geral

Biblioteca para emissão e validação de certificados X.509v3 com **assinatura dupla**: uma
assinatura **clássica** (RSA/ECDSA) para compatibilidade retroativa e uma assinatura **PQC**
(**ML-DSA**, FIPS 204) para resistência quântica. Ambas precisam ser válidas para o certificado
ser aceito (lógica **E**). ML-DSA é o único esquema PQC do módulo; ML-KEM, SLH-DSA, Falcon e
o esquema *composite* estão fora do escopo.

O fluxo de produção segue o modelo **Catalyst** de assinatura alternativa da ITU-T X.509 (2019),
com as extensões `2.5.29.72` (`subjectAltPublicKeyInfo`), `2.5.29.73`
(`altSignatureAlgorithm`) e `2.5.29.74` (`altSignatureValue`). Por padrão `73/74` são
**não críticas**, para que verificadores legados ignorem as extensões e aceitem o certificado
pela assinatura clássica. O modo estrito é opcional.

```
┌────────────────────────────────────────────────────────┐
│                   PQCHybridCertificateAPI              │
│                      (Facade)                          │
├──────────┬──────────┬──────────────┬───────────────────┤
│ keygen   │signature │ certificate  │ config            │
│ Chaves   │Dupla     │ X.509v3      │ Algoritmos,       │
│ híbridas │assinatura│ Catalyst/CSR │ períodos, OIDs    │
└──────────┴──────────┴──────────────┴───────────────────┘
```

---

## Pacotes

| Pacote | Descrição |
|--------|-----------|
| `com.pqc.hybrid.core.api` | Fachada única de entrada e estratégia de assinatura |
| `com.pqc.hybrid.core.config` | Enums de algoritmos, par híbrido, config de certificado, provider BC |
| `com.pqc.hybrid.core.keygen` | Geração de pares de chave híbridos (clássica + PQC) |
| `com.pqc.hybrid.core.signature` | Assinatura/verificação dupla e validação estrutural |
| `com.pqc.hybrid.core.signature.ml_dsa` | Wrappers de baixo nível para ML-DSA |
| `com.pqc.hybrid.core.certificate` | Certificados X.509v3, CSR, CA e validação |
| `com.pqc.hybrid.core.certificate.asn1` | Estrutura ASN.1 das extensões PQC |
| `com.pqc.hybrid.core.common.oid` | Registro centralizado de OIDs |
| `com.pqc.hybrid.core.model` | Modelos de dados (info do certificado, resultados de validação) |
| `com.pqc.hybrid.core.exception` | Hierarquia de exceções |
| `com.pqc.hybrid.core.util.printer` | Pretty-printers para certificados, chaves e assinaturas |
| `com.pqc.hybrid.core.util.export` | Exportação de certificados para PEM/DER |
| `com.pqc.hybrid.examples` | Exemplos executáveis |

---

## API de Entrada — `PQCHybridCertificateAPI`

Instanciar e chamar `initialize()` antes das operações (o método é idempotente).

### Geração e assinatura

- `generateHybridKeyPair(int)` — níveis 128/192/256 com pares recomendados.
- `generateHybridKeyPair(HybridAlgorithmPair)` — escolha explícita de algoritmos.
- `generateHybridKeyPairWithStrategy(int)` — usa a estratégia configurada.
- `signData(byte[], HybridKeyPair)` e `signData(byte[], HybridKeyPair, byte[] ctx)` — retornam
  o **envelope** `byte[]`: `[4 bytes big-endian com o tamanho da assinatura clássica][clássica][PQC]`.
  O `ctx` é o parâmetro FIPS 204 e só altera a metade PQC.
- `verifySignature(byte[], byte[], HybridKeyPair)` (e sobrecarga com `ctx`) — verifica o envelope.
- Para obter um `HybridSignaturePair` com as duas assinaturas separadas, use
  `HybridSignatureManager.sign(...)`. A sobrecarga `verifySignature(data, HybridSignaturePair, keyPair)`
  da fachada existe apenas para compatibilidade e está `@Deprecated`.

### Certificados

- `generateHybridCertificate(config, keyPair)` — certificado Catalyst (camada 2).
- `generateHybridCertificate(config, publicKeys, signer, issuer)` — camada 1, *signer-agnostic*.
- `generateHybridCertificateWithPQCExtensions(config, keyPair, include)` — liga/desliga as extensões.
- `createRootCA(config, keyPair)` / `issueCertificate(ca, config, keyPair)` — emissão via CA.
- `generateCertificateSigningRequest(subjectDN, keyPair)` — PKCS#10 híbrido.
- `generateCompleteHybridCertificate(...)` — atalho de demonstração.
- `getCertificateInfo(cert, keyPair)` — metadados extraídos do certificado.
- `validatePQCExtensions(cert)` / `validatePQCSignature(cert, keyPair)` — verificações pontuais.

`validateCertificate`, `validateComprehensive` legado e `validatePQCSignature` com a chave do
sujeito são `@Deprecated`: a validação de emissor deve usar `HybridCertificateValidator.validateAgainstIssuer`
e a de cadeia, `validateHybridChain`.

---

## Configuração — `config`

### `ClassicalAlgorithm` / `PQCAlgorithm`

- Clássicos: `RSA_2048`, `RSA_3072`, `RSA_4096`, `ECDSA_P256`, `ECDSA_P384`, `ECDSA_P521`.
- PQC: `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87` (FIPS 204).
- Métodos: `getAlgorithmName()`, `getKeySize()`, `getOid()`, `getSignatureAlgorithm()`,
  `getSecurityLevel()`, `getName()`, `getPublicKeySize()`.

### `HybridAlgorithmPair` (record)

Par imutável clássico + PQC. Métodos: `recommended(128|192|256)`, `allRecommended()`,
`isSecurityBalanced()`, `areNistStandardized()`, `getDescription()`.

### `HybridCertificateConfig`

Construtor via `builder()`:

- `withAlgorithmPair(pair)` — metadado descritivo (os signadores carregam os algoritmos reais).
- `withSubjectDN(dn)` / `withIssuerDN(dn)` — DNs; se o emissor for omitido, o certificado é autoemitido.
- `withValidityDays(days)`, `withSerialNumber(BigInteger)`, `withSubjectAltNames(List<String>)`.
- `asCertificateAuthority(boolean)`, `withPathLenConstraint(int)`.
- `withIncludePrimarySignature(boolean)` — a assinatura primária é obrigatória no X.509;
  `false` é rejeitado pelo construtor de certificado em vez de silenciosamente ignorado.
- `withIncludeAlternativeSignature(boolean)` — `false` emite certificado apenas clássico, sem
  as extensões Catalyst.
- `withAltSignatureExtensionsCritical(boolean)` — `false` por padrão (compatibilidade);
  `true` liga o modo estrito.

### `CryptographicProviderFactory`

Inicialização idempotente/*thread-safe* do provider BC:
`initialize()`, `getProvider()`, `isAlgorithmAvailable(name)`, `validateRequiredAlgorithms()`.

---

## Geração de Chaves — `keygen`

`HybridKeyGenerator.generate(HybridAlgorithmPair)` retorna `HybridKeyPair`, classe final imutável
com as quatro chaves, rótulo (`"ECDSA + ML-DSA-65"`), tempo de geração e `destroy()` para
limpeza *best-effort* do material privado. Há também `generateClassicalKeyPair`,
`generatePQCKeyPair` e `validate`.

---

## Assinatura Digital — `signature`

### `HybridSignatureManager`

API estática: `sign(data, keyPair)`, `sign(data, keyPair, ctx)`, `verify(...)` (com e sem
contexto) e `verifyClassicalOnly(...)`. A verificação exige as duas metades, exceto na última.

### `HybridSignaturePair`

Classe final imutável: `getClassicalSignature()`, `getPQCSignature()`, `getMessageHash()`,
`getClassicalSignatureSize()`, `getPQCSignatureSize()`, `getTotalSize()`, `getSignatureTime()`,
`getLabel()` e `wipeSignatures()`.

### `DualSignatureStrategy` / `DualSignatureValidator`

Estratégia de produção (envelope com prefixo de tamanho) e validador estrutural
(presença, tamanhos, consistência do hash e compatibilidade de algoritmos).

### `signature.ml_dsa.MLDSASigner` / `MLDSAVerifier`

Wrappers de baixo nível usados pelo próprio módulo para operações ML-DSA isoladas e para a
verificação da assinatura alternativa.

---

## Certificados Digitais — `certificate`

### `HybridX509CertificateBuilder`

Duas camadas:

- **Layer 1 (signer-agnostic)**: `build(config, subjectKeys, HybridSigner, issuerCertificate)`
  aceita `ContentSigner`s externos (HSM/KMS/token), sem exigir chaves privadas na JVM. Há
  sobrecarga com `X509ExtensionManager` para extensões adicionais.
- **Layer 2 (conveniência)**: `new HybridX509CertificateBuilder(config, keyPair).build()`
  constrói os assinadores em memória. `withIssuer(...)` emite via CA; `withPQCExtensions(false)`
  emite certificado clássico; `withExtensionManager(...)` adiciona/substitui extensões — os OIDs
  Catalyst são sempre gerados a partir dos signadores e não podem ser sobrescritos.

A assinatura PQC é calculada sobre o **pre-TBS** pelo BouncyCastle, que também emite `73/74`;
a assinatura clássica cobre o TBS final. A criticidade vem de `isAltSignatureExtensionsCritical()`.

### `CertificateSigningRequestBuilder`

PKCS#10 híbrido: chave clássica no campo convencional, chave PQC e assinatura alternativa como
atributos, nas mesmas duas camadas. `withExtensionManager(...)` emite extensões não-Catalyst no
atributo `extensionRequest`.

### `HybridCertificateAuthority`

`createRoot(...)` e `issueCertificate(...)` para raiz autoassinada e sub-CAs/folhas.

### `HybridCertificateValidator`

- Verificações pontuais: `validateNotExpired`, `validateDNs`, `validateIssuerLinkage`,
  `validateValidityPeriod`, `validatePublicKey`, `validateSignature`, `validatePQCExtensions`.
- Extração: `extractPQCExtensions`, `extractPQCAlgorithmOID`, `extractPQCSignature`,
  `extractPQCPublicKey`, `extractAltPublicKey`, `extractCertificateInfo`.
- Decisão: `validateAgainstIssuer(cert, issuerCert, ValidationPolicy)` e
  `validateHybridChain(chain, policy)` retornam resultado com veredito e `ValidationReason`s.
  `ValidationPolicy.strict()` (padrão) exige as duas dimensões;
  `CLASSICAL_ONLY` e listas de ML-DSA aceitos estão disponíveis.
- A cadeia é avaliada em duas dimensões: PKIX clássico (JDK) e assinatura alternativa PQC.

### `X509ExtensionManager` / `certificate.asn1.PQCExtensionsStructure`

O gerenciador aceita extensões genéricas (`addExtension`) e as três extensões Catalyst, com
consultas `getExtension`, `getAllExtensions`, `hasExtension`, `removeExtension`,
`clearAllExtensions`. A estrutura ASN.1 serializa `AlgorithmIdentifier`, assinatura e SPKI.

---

## Registro de OIDs — `common.oid`

`AlgorithmOIDRegistry` centraliza ML-DSA (`2.16.840.1.101.3.4.3.17/18/19`) e as extensões
Catalyst (`2.5.29.72/73/74`). Métodos: `getOID(name)`, `getAlgorithmName(oid)`,
`getAlgorithmType(oid)`, `isPQC(oid)`, `isClassical(oid)`, `isHybridExtension(oid)`,
`dumpRegistry()`.

---

## Modelos de Dados — `model`

`HybridCertificateInfo` expõe certificado, algoritmos/OIDs, assinaturas, chaves públicas,
`PQCExtensionsStructure` e os sinalizadores `hasPQCExtensions()` / `hasPQCSignature()`.
`ValidationResult` e `HybridChainValidationResult` carregam veredito, motivos e política.

---

## Exceções — `exception`

Hierarquia derivada de `RuntimeException`: `PQCHybridException` (base), `CertificateException`,
`InvalidSignatureException`, `InvalidKeyException`, `AlgorithmNotSupportedException`.

---

## Utilitários — `util`

- `util.printer.CertificatePrinter`, `HybridCertificateInspector`, `SignaturePrinter`, `KeyInfoPrinter`.
- `util.export.CertificateExporter`: PEM/DER em arquivo ou memória; **sem exportação de chave privada**.

---

## Exemplos — `examples`

| Classe | Demonstra |
|--------|-----------|
| `LibraryFlowWalkthroughExample` | Walkthrough ponta a ponta (recomendado; `-v` mantém logs) |
| `GenerateCertificateExample` | Configuração e emissão de certificado |
| `HybridCertificateGenerationExample` | Geração básica de chaves |
| `HybridCertificateHelper` | CLI `generate`, `inspect`, `export`, `help` |
| `SignAndVerifyExample` | Assinatura, verificação e detecção de adulteração |
| `AlgorithmExplorerExample` | Algoritmos, pares recomendados e tempos indicativos |

Use `./run-examples.sh` para listar/executar (`flow`, `cert`, `sign`, `algorithms`, `generation`, `helper`).

---

## Testes

- `mvn -B clean verify`: 214 unitários + 12 de integração, gate JaCoCo de 75%.
- `mvn test -Pvalidacao`: 28 testes de evidência, 52 casos e 214 artefatos em `evidencias/`.
  Use `-Dvalidacao.saida=<dir>` para não sobrescrever a campanha versionada.
- `mvn -Pbenchmark`: JMH (5 aquecimentos, 5 medições, 5 forks); campanha registrada em `desempenho/`.
