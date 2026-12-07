# CBSL Vulnerability, Dependency & Docker Config Assessment (Trivy)

- **Control:** `CBSL-VUL-01` (CBSL 5.8.1(ii)(c)-(d), 5.8.2)
- **Targets Scanned:** `fineract-image`, `postgres-image`
- **Generated (UTC):** `2026-12-07T02:01:28Z`
- **CI Gate Status (Critical/High):** **FINDINGS DETECTED (2 Critical, 47 High)**
- **Severity Breakdown:** Total: 122 | Critical: 2 | High: 47 | Medium: 48 | Low: 25

| Target | Severity | ID | Package / Resource | Version / Type | Title (Top 75 of 122) |
|---|---|---|---|---|---|
| `fineract-image` | **CRITICAL** | `DS-0031` | `apache/fineract@sha256:427aa242c504bfcd8ed034ee6e753c1ca1896a55f1394d61a723a289cbce244a` | `config/misconfig` | Secrets passed via `build-args` or envs or copied secret files |
| `postgres-image` | **CRITICAL** | `CVE-2025-68121` | `stdlib` | `v1.24.6 -> 1.24.13, 1.25.7, 1.26.0-rc.3` | crypto/tls: crypto/tls: Incorrect certificate validation during TLS session resumption |
| `fineract-image` | **HIGH** | `CVE-2026-107494` | `libcrypto3` | `3.5.9-r1 -> 3.5.10-r0` | openssl: OpenSSL: Denial of Service via unbounded QUIC frame queueing |
| `fineract-image` | **HIGH** | `CVE-2026-107494` | `libssl3` | `3.5.9-r1 -> 3.5.10-r0` | openssl: OpenSSL: Denial of Service via unbounded QUIC frame queueing |
| `fineract-image` | **HIGH** | `CVE-2026-124709` | `libcrypto3` | `3.5.9-r1 -> 3.5.9-r2` | openssl: openssl: Denial of Service via memory leak in QUIC stream handling |
| `fineract-image` | **HIGH** | `CVE-2026-124709` | `libssl3` | `3.5.9-r1 -> 3.5.9-r2` | openssl: openssl: Denial of Service via memory leak in QUIC stream handling |
| `fineract-image` | **HIGH** | `CVE-2026-140044` | `busybox` | `1.37.0-r31 -> 1.37.0-r32` | busybox: BusyBox: Information disclosure via unconfigured HTTP daemon document root |
| `fineract-image` | **HIGH** | `CVE-2026-140044` | `busybox-binsh` | `1.37.0-r31 -> 1.37.0-r32` | busybox: BusyBox: Information disclosure via unconfigured HTTP daemon document root |
| `fineract-image` | **HIGH** | `CVE-2026-140044` | `ssl_client` | `1.37.0-r31 -> 1.37.0-r32` | busybox: BusyBox: Information disclosure via unconfigured HTTP daemon document root |
| `postgres-image` | **HIGH** | `CVE-2025-61726` | `stdlib` | `v1.24.6 -> 1.24.12, 1.25.6` | golang: net/url: Memory exhaustion in query parameter parsing in net/url |
| `postgres-image` | **HIGH** | `CVE-2025-61729` | `stdlib` | `v1.24.6 -> 1.24.11, 1.25.5` | crypto/x509: golang: Denial of Service due to excessive resource consumption via crafted certificate |
| `postgres-image` | **HIGH** | `CVE-2026-107494` | `libcrypto3` | `3.5.9-r0 -> 3.5.10-r0` | openssl: OpenSSL: Denial of Service via unbounded QUIC frame queueing |
| `postgres-image` | **HIGH** | `CVE-2026-107494` | `libssl3` | `3.5.9-r0 -> 3.5.10-r0` | openssl: OpenSSL: Denial of Service via unbounded QUIC frame queueing |
| `postgres-image` | **HIGH** | `CVE-2026-111943` | `stdlib` | `v1.24.6 -> 1.26.10, 1.27.3` | crypto/x509: golang: crypto/x509: Man-in-the-middle attacks via untrusted intermediate certificates |
| `postgres-image` | **HIGH** | `CVE-2026-11979` | `libxml2` | `2.13.9-r2 -> 2.13.9-r5` | libxml2: libxml2: Arbitrary code execution in xmlcatalog utility via buffer overflow |
| `postgres-image` | **HIGH** | `CVE-2026-124709` | `libcrypto3` | `3.5.9-r0 -> 3.5.9-r2` | openssl: openssl: Denial of Service via memory leak in QUIC stream handling |
| `postgres-image` | **HIGH** | `CVE-2026-124709` | `libssl3` | `3.5.9-r0 -> 3.5.9-r2` | openssl: openssl: Denial of Service via memory leak in QUIC stream handling |
| `postgres-image` | **HIGH** | `CVE-2026-140044` | `busybox` | `1.37.0-r31 -> 1.37.0-r32` | busybox: BusyBox: Information disclosure via unconfigured HTTP daemon document root |
| `postgres-image` | **HIGH** | `CVE-2026-140044` | `busybox-binsh` | `1.37.0-r31 -> 1.37.0-r32` | busybox: BusyBox: Information disclosure via unconfigured HTTP daemon document root |
| `postgres-image` | **HIGH** | `CVE-2026-140044` | `ssl_client` | `1.37.0-r31 -> 1.37.0-r32` | busybox: BusyBox: Information disclosure via unconfigured HTTP daemon document root |
| `postgres-image` | **HIGH** | `CVE-2026-25679` | `stdlib` | `v1.24.6 -> 1.25.8, 1.26.1` | net/url: Incorrect parsing of IPv6 host literals in net/url |
| `postgres-image` | **HIGH** | `CVE-2026-27145` | `stdlib` | `v1.24.6 -> 1.25.11, 1.26.4` | crypto/x509: golang: golang crypto/x509: Denial of Service via excessive processing of DNS SAN entries |
| `postgres-image` | **HIGH** | `CVE-2026-32280` | `stdlib` | `v1.24.6 -> 1.25.9, 1.26.2` | crypto/x509: crypto/tls: golang: Go: Denial of Service vulnerability in certificate chain building |
| `postgres-image` | **HIGH** | `CVE-2026-32281` | `stdlib` | `v1.24.6 -> 1.25.9, 1.26.2` | crypto/x509: golang: Go crypto/x509: Denial of Service via inefficient certificate chain validation |
| `postgres-image` | **HIGH** | `CVE-2026-32283` | `stdlib` | `v1.24.6 -> 1.25.9, 1.26.2` | crypto/tls: golang: Go crypto/tls: Denial of Service via multiple TLS 1.3 key update messages |
| `postgres-image` | **HIGH** | `CVE-2026-33811` | `stdlib` | `v1.24.6 -> 1.25.10, 1.26.3` | net: golang: Go net package: Denial of Service via long CNAME response in LookupCNAME |
| `postgres-image` | **HIGH** | `CVE-2026-33814` | `stdlib` | `v1.24.6 -> 1.25.10, 1.26.3` | net/http/internal/http2: golang: golang.org/x/net: Go HTTP/2: Denial of Service via malformed SETTINGS_MAX_FRA |
| `postgres-image` | **HIGH** | `CVE-2026-33818` | `stdlib` | `v1.24.6 -> 1.25.13, 1.26.6, 1.27.0-rc.3` | encoding/asn1: golang: Go encoding/asn1: Denial of Service via excessive recursion in Unmarshal |
| `postgres-image` | **HIGH** | `CVE-2026-39820` | `stdlib` | `v1.24.6 -> 1.25.10, 1.26.3` | net/mail: golang: Go net/mail: Denial of Service via crafted email inputs |
| `postgres-image` | **HIGH** | `CVE-2026-39821` | `stdlib` | `v1.24.6 -> 1.25.13, 1.26.6, 1.27.0-rc.3` | golang.org/x/net/idna: golang: net/http: golang.org/x/net/idna: Privilege escalation via incorrect Punycode la |
| `postgres-image` | **HIGH** | `CVE-2026-39822` | `stdlib` | `v1.24.6 -> 1.25.12, 1.26.5, 1.27.0-rc.2` | golang: Go os.Root: Symlink following vulnerability allows directory traversal |
| `postgres-image` | **HIGH** | `CVE-2026-39836` | `stdlib` | `v1.24.6 -> 1.25.10, 1.26.3` | net: golang: Go net package: Denial of Service via NUL byte in Dial and LookupPort on Windows |
| `postgres-image` | **HIGH** | `CVE-2026-42499` | `stdlib` | `v1.24.6 -> 1.25.10, 1.26.3` | net/mail: golang: net/mail: Denial of Service via pathological email address parsing |
| `postgres-image` | **HIGH** | `CVE-2026-42504` | `stdlib` | `v1.24.6 -> 1.25.11, 1.26.4` | mime: golang: Golang MIME: Denial of Service via maliciously-crafted MIME header |
| `postgres-image` | **HIGH** | `CVE-2026-56853` | `stdlib` | `v1.24.6 -> 1.25.13, 1.26.6, 1.27.0-rc.3` | net/http: golang: Go net/http: Unencrypted HTTP/2 connections vulnerable to Denial of Service |
| `postgres-image` | **HIGH** | `CVE-2026-56858` | `stdlib` | `v1.24.6 -> 1.25.13, 1.26.6, 1.27.0-rc.3` | html/template: golang: Go html/template: Cross-Site Scripting via pathological input |
| `postgres-image` | **HIGH** | `CVE-2026-56859` | `stdlib` | `v1.24.6 -> 1.25.13, 1.26.6, 1.27.0-rc.3` | encoding/xml: golang: Go: Denial of Service via XML decoding recursion depth issue |
| `postgres-image` | **HIGH** | `CVE-2026-56860` | `stdlib` | `v1.24.6 -> 1.25.13, 1.26.6, 1.27.0-rc.3` | net/url: golang: golang net/url: Denial of Service from quadratic complexity in path resolution |
| `postgres-image` | **HIGH** | `CVE-2026-56862` | `stdlib` | `v1.24.6 -> 1.25.13, 1.26.6, 1.27.0-rc.3` | crypto/tls: golang: Golang crypto/tls: Denial of Service via indefinite KeyUpdate messages |
| `postgres-image` | **HIGH** | `CVE-2026-78667` | `stdlib` | `v1.24.6 -> 1.26.9, 1.27.2` | net/http: golang: golang: Denial of Service via crafted HTTP Range headers |
| `postgres-image` | **HIGH** | `CVE-2026-78669` | `stdlib` | `v1.24.6 -> 1.26.9, 1.27.2` | net/http: net/http/internal/http2: golang.org/x/net/http2: net/http: Denial of Service via excessive HTTP/2 SE |
| `postgres-image` | **HIGH** | `CVE-2026-86138` | `libxml2` | `2.13.9-r2 -> 2.13.9-r4` | libxml2: libxml2: Arbitrary code execution via heap-based buffer overflow |
| `postgres-image` | **HIGH** | `CVE-2026-86139` | `libxml2` | `2.13.9-r2 -> 2.13.9-r4` | libxml2: libxml2: Integer overflow in xmlURIEscapeStr may lead to arbitrary code execution |
| `postgres-image` | **HIGH** | `CVE-2026-86140` | `libxml2` | `2.13.9-r2 -> 2.13.9-r4` | libxml2: libxml2: Arbitrary code execution via stack-based buffer overflow in xmlSnprintfElements |
| `postgres-image` | **HIGH** | `CVE-2026-86142` | `libxml2` | `2.13.9-r2 -> 2.13.9-r4` | libxml2: libxml2: Heap-based buffer overflow in xmlXPtrEval due to xpointer length saturation |
| `postgres-image` | **HIGH** | `CVE-2026-86143` | `libxml2` | `2.13.9-r2 -> 2.13.9-r4` | libxml2: libxml2: Data integrity issues due to integer overflow in write callbacks |
| `postgres-image` | **HIGH** | `CVE-2026-86144` | `libxml2` | `2.13.9-r2 -> 2.13.9-r3` | libxml2: libxml2: Information disclosure, SSRF, or denial of service due to improper parseFlags propagation. |
| `postgres-image` | **HIGH** | `CVE-2026-97031` | `stdlib` | `v1.24.6 -> 1.26.9, 1.27.2` | crypto/tls: golang: crypto/tls: Denial of Service via multiple ECH outer extension references |
| `postgres-image` | **HIGH** | `DS-0002` | `postgres:16-alpine` | `config/misconfig` | Image user should not be 'root' |
| `fineract-image` | **MEDIUM** | `CVE-2026-121482` | `libcrypto3` | `3.5.9-r1 -> 3.5.10-r0` | openssl: openssl: Denial of Service via crafted CMS or PKCS#7 SignedData message |
| `fineract-image` | **MEDIUM** | `CVE-2026-121482` | `libssl3` | `3.5.9-r1 -> 3.5.10-r0` | openssl: openssl: Denial of Service via crafted CMS or PKCS#7 SignedData message |
| `fineract-image` | **MEDIUM** | `CVE-2026-84786` | `libcrypto3` | `3.5.9-r1 -> 3.5.10-r0` | openssl: OpenSSL: Denial of Service via NULL pointer dereference during DANE TLSA record processing |
| `fineract-image` | **MEDIUM** | `CVE-2026-84786` | `libssl3` | `3.5.9-r1 -> 3.5.10-r0` | openssl: OpenSSL: Denial of Service via NULL pointer dereference during DANE TLSA record processing |
| `postgres-image` | **MEDIUM** | `CVE-2025-47912` | `stdlib` | `v1.24.6 -> 1.24.8, 1.25.2` | net/url: Insufficient validation of bracketed IPv6 hostnames in net/url |
| `postgres-image` | **MEDIUM** | `CVE-2025-58183` | `stdlib` | `v1.24.6 -> 1.24.8, 1.25.2` | golang: archive/tar: Unbounded allocation when parsing GNU sparse map |
| `postgres-image` | **MEDIUM** | `CVE-2025-58185` | `stdlib` | `v1.24.6 -> 1.24.8, 1.25.2` | encoding/asn1: Parsing DER payload can cause memory exhaustion in encoding/asn1 |
| `postgres-image` | **MEDIUM** | `CVE-2025-58187` | `stdlib` | `v1.24.6 -> 1.24.9, 1.25.3` | crypto/x509: Quadratic complexity when checking name constraints in crypto/x509 |
| `postgres-image` | **MEDIUM** | `CVE-2025-58188` | `stdlib` | `v1.24.6 -> 1.24.8, 1.25.2` | crypto/x509: golang: Panic when validating certificates with DSA public keys in crypto/x509 |
| `postgres-image` | **MEDIUM** | `CVE-2025-58189` | `stdlib` | `v1.24.6 -> 1.24.8, 1.25.2` | crypto/tls: go crypto/tls ALPN negotiation error contains attacker controlled information |
| `postgres-image` | **MEDIUM** | `CVE-2025-61723` | `stdlib` | `v1.24.6 -> 1.24.8, 1.25.2` | encoding/pem: Quadratic complexity when parsing some invalid inputs in encoding/pem |
| `postgres-image` | **MEDIUM** | `CVE-2025-61724` | `stdlib` | `v1.24.6 -> 1.24.8, 1.25.2` | net/textproto: Excessive CPU consumption in Reader.ReadResponse in net/textproto |
| `postgres-image` | **MEDIUM** | `CVE-2025-61725` | `stdlib` | `v1.24.6 -> 1.24.8, 1.25.2` | net/mail: Excessive CPU consumption in ParseAddress in net/mail |
| `postgres-image` | **MEDIUM** | `CVE-2025-61727` | `stdlib` | `v1.24.6 -> 1.24.11, 1.25.5` | golang: crypto/x509: excluded subdomain constraint does not restrict wildcard SANs |
| `postgres-image` | **MEDIUM** | `CVE-2025-61728` | `stdlib` | `v1.24.6 -> 1.24.12, 1.25.6` | golang: archive/zip: Excessive CPU consumption when building archive index in archive/zip |
| `postgres-image` | **MEDIUM** | `CVE-2025-61730` | `stdlib` | `v1.24.6 -> 1.24.12, 1.25.6` | crypto/tls: Handshake messages may be processed at the incorrect encryption level in crypto/tls |
| `postgres-image` | **MEDIUM** | `CVE-2026-0990` | `libxml2` | `2.13.9-r2 -> 2.13.9-r4` | libxml2: libxml2: Denial of Service via uncontrolled recursion in XML catalog processing |
| `postgres-image` | **MEDIUM** | `CVE-2026-107496` | `libcrypto3` | `3.5.9-r0 -> 3.5.9-r1` | openssl: openssl: Denial of Service via crafted EC certificate in CMS encryption |
| `postgres-image` | **MEDIUM** | `CVE-2026-107496` | `libssl3` | `3.5.9-r0 -> 3.5.9-r1` | openssl: openssl: Denial of Service via crafted EC certificate in CMS encryption |
| `postgres-image` | **MEDIUM** | `CVE-2026-121482` | `libcrypto3` | `3.5.9-r0 -> 3.5.10-r0` | openssl: openssl: Denial of Service via crafted CMS or PKCS#7 SignedData message |
| `postgres-image` | **MEDIUM** | `CVE-2026-121482` | `libssl3` | `3.5.9-r0 -> 3.5.10-r0` | openssl: openssl: Denial of Service via crafted CMS or PKCS#7 SignedData message |
| `postgres-image` | **MEDIUM** | `CVE-2026-1757` | `libxml2` | `2.13.9-r2 -> 2.13.9-r5` | libxml2: Memory Leak Leading to Local Denial of Service in xmllint Interactive Shell |
| `postgres-image` | **MEDIUM** | `CVE-2026-27142` | `stdlib` | `v1.24.6 -> 1.25.8, 1.26.1` | html/template: URLs in meta content attribute actions are not escaped in html/template |
| `postgres-image` | **MEDIUM** | `CVE-2026-32282` | `stdlib` | `v1.24.6 -> 1.25.9, 1.26.2` | golang: internal/syscall/unix: Root.Chmod can follow symlinks out of the root |
| `postgres-image` | **MEDIUM** | `CVE-2026-32288` | `stdlib` | `v1.24.6 -> 1.25.9, 1.26.2` | archive/tar: golang: Go's archive/tar package: Denial of Service via maliciously-crafted archive |
| `postgres-image` | **MEDIUM** | `CVE-2026-32289` | `stdlib` | `v1.24.6 -> 1.25.9, 1.26.2` | html/template: golang: html/template: Cross-Site Scripting (XSS) via improper context and brace depth tracking |
