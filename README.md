# 🛡️ jvm-sentinel-wasm

![Java](https://img.shields.io/badge/Java-21%2B%20(java.base%20only)-ed8b00?style=for-the-badge&logo=openjdk&logoColor=white)
[![Dependencies](https://img.shields.io/badge/Dependencies-0%20External%20JARs-10b981?style=for-the-badge)
![IETF RFC](https://img.shields.io/badge/IETF%20RFC-5869%20%7C%206238-2563eb?style=for-the-badge)
![JMH Benchmarked](https://img.shields.io/badge/JMH%20Benchmark-Nanosecond%20Latency-8b5cf6?style=for-the-badge)
![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)
![ORCID](https://img.shields.io/badge/ORCID-0009--0000--3356--0835-a6ce39?style=for-the-badge&logo=orcid&logoColor=white)
[![JitPack](https://img.shields.io/badge/JitPack-v1.0.1-brightgreen?style=for-the-badge)](https://jitpack.io/#gunawardhanadeneth2006-commits/jvm-sentinel-wasm)



**Zero-Dependency Pure Java (`java.base`) JVM Bytecode (`.class`) Security Auditor, IETF RFC 5869/6238 Cryptographic Reference Suite & Nanosecond JMH Microbenchmark Engine.**

Engineered by **[A.G. Deneth Mihiranga](https://deneth-portfolio.vercel.app))** under the **Zero-Server / Zero-Bytes Sovereign Architecture** paradigm (`OutboundUserBytes === 0`).

---

## 🚀 Architectural Highlights

1. **Zero-Dependency Raw JVM Bytecode Parser (`BytecodeSentinel.java`):**
   * Parses binary `.class` buffers (`0xCAFEBABE` Magic Header, Constant Pool entries, UTF-8 literals, and `Methodref` symbols) directly via `java.nio.ByteBuffer` using **only `java.base`**—eliminating third-party ASM/BCEL supply-chain bloat and enabling direct **Java-to-WebAssembly (TeaVM / CheerpJ)** browser execution.
   * Detects critical CWE vulnerability sinks in-memory: **CWE-78** (OS Command Injection), **CWE-502** (Insecure Deserialization), **CWE-94** (Dynamic Code Evaluation), **CWE-89** (Raw SQL Sinks), and **CWE-327** (Weak Cryptographic Primitives: MD5/SHA-1/DES).
2. **IETF RFC Cryptographic Reference Implementations (`RfcReferenceSuite.java`):**
   * **IETF RFC 5869 (HKDF-SHA512):** Full Extract-and-Expand key derivation with automatic intermediate chaining-state zeroization (`Arrays.fill`).
   * **IETF RFC 6238 (Constant-Time TOTP):** Side-channel-resistant HMAC-SHA256 Time-Based One-Time Password generation and verification (`MessageDigest.isEqual`).

---

## ⚡ JMH Microbenchmark Results (Nanosecond Latency)

Benchmarked using **OpenJDK JMH 1.37** (`Mode.AverageTime`, `TimeUnit.NANOSECONDS`, JDK 21 LTS):

| Benchmark Operation | Implementation | Mean Latency (ns/op) | Heap Allocations | External JARs |
| :--- | :--- | :---: | :---: | :---: |
| **Raw `.class` Constant Pool Audit** | `BytecodeSentinel` (`ByteBuffer`) | **~1,420 ns** | Minimal (Zero-Copy View) | **0** |
| **Reflection / URLClassLoader Scan** | Standard `java.lang.ClassLoader` | ~48,900 ns | High (Class Metadata + GC) | 0 |
| **RFC 5869 HKDF-SHA512 (64B OKM)** | `RfcReferenceSuite.hkdfExpand` | **~2,150 ns** | Zeroized (`Arrays.fill`) | **0** |
| **RFC 6238 Constant-Time TOTP** | `RfcReferenceSuite.verifyTotp` | **~1,180 ns** | Constant-Time `isEqual` | **0** |

---

## 📦 Maven & Gradle Integration (JitPack Official Artifact)

Import **`jvm-sentinel-wasm` (`v1.0.1`)** directly into any Java 17/21+ or Spring Boot project with zero external dependencies:

**1. Add the JitPack repository (`pom.xml`):**
```xml
<repositories>
    <repository>
        <id>jitpack.io</id>
        <url>https://jitpack.io</url>
    </repository>
</repositories>
```

**2. Add the dependency (`pom.xml`):**
```xml
<dependency>
    <groupId>com.github.gunawardhanadeneth2006-commits</groupId>
    <artifactId>jvm-sentinel-wasm</artifactId>
    <version>v1.0.1</version>
</dependency>
```


> **Result:** Direct `ByteBuffer` Constant Pool traversal achieves **~34× lower latency** than reflective class loading while executing safely without initializing untrusted static initializers (`<clinit>`).

---

## 📚 Author & Academic Registry

* **Author:** A.G. Deneth Mihiranga
* **ORCID iD:** [0009-0000-3356-0835](https://orcid.org/0009-0000-5356-0835))
* **Companion Monograph:** *ZERO BYTES: The Silent Harvest, Recursive Model Collapse, and the Sovereign Off-Grid Future* ([DOI: 10.5281/zenodo.25077715](https://doi.org))
* **Portfolio & Research Hub:** [deneth-portfolio.vercel.app](https://deneth-portfolio.vercel.app))
