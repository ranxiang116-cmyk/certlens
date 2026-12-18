# CertLens — 100% Offline SSL/TLS X.509 Certificate, Chain & CSR Auditor

Live Web App (Zero Uploads): https://ranxiang116-cmyk.github.io/certlens/

Inspect production PEM certificates, fullchains, and CSRs strictly inside your browser or via a zero-dependency Node.js CLI — no bytes ever leave your machine.

## Features
- **Zero-Dependency ASN.1 DER/PEM Decoder**: Parses X.509 v1/v2/v3 certificates, multi-cert fullchains, and PKCS#10 CSRs locally.
- **Expiry Countdown & Security Audit**: Flags expired certs, 7-day critical / 30-day renewal alerts, SHA-1/MD5 signatures, RSA < 2048-bit keys, missing SANs, and >398-day validity spans.
- **Chain Order Validation**: Detects valid `leaf → issuer` chains, reversed chains, and broken intermediate links.
- **Offline Private Key Matching**: Locally compares RSA (PKCS#1 / PKCS#8) modulus or EC public-key SHA-256 hashes against the leaf certificate or CSR using WebCrypto.
- **CI-Ready Zero-Dependency CLI**:
  ```bash
  node cli.mjs ./fullchain.pem --key ./privkey.pem
  node cli.mjs ./certs/ --warn-days 30 --fail-on-error
  node cli.mjs ./server.csr --json
  ```

## Test
```bash
node test.mjs
```

## License
MIT
