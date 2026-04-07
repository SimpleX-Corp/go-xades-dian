# CLAUDE.md - Development Guidelines for go-xades-dian

## Project Overview

**go-xades-dian** is a Go library for XAdES-EPES digital signatures specific to DIAN Colombia electronic invoicing.

### Key Requirements

| Requirement | Value |
|-------------|-------|
| Signature Profile | XAdES-EPES |
| Digest Algorithm | SHA-384 (DIAN default) |
| Signature Algorithm | RSA with SHA-256/384/512 |
| Policy | politicadefirmav2.pdf |
| Certificate Format | PKCS#12 (.p12/.pfx) |

### Project Structure

```
go-xades-dian/
├── doc.go              # Package documentation
├── certificate.go      # Certificate loading and management
├── signer.go           # Main signing logic
├── canonicalize.go     # XML canonicalization (C14N)
├── errors.go           # Error definitions
├── verify.go           # Signature verification (TODO)
└── *_test.go           # Tests
```

## Architecture Decisions

### Why Not Use Existing Libraries?

- **goxmldsig**: Only XMLDSig, no XAdES support
- **go-sign-xml**: Similar limitation
- **XAdESDIAN (SOENAC)**: Good reference but not in Go

### Signature Structure (DIAN)

```
ds:Signature
├── ds:SignedInfo
│   ├── ds:CanonicalizationMethod (C14N)
│   ├── ds:SignatureMethod (RSA-SHA256/384)
│   └── ds:Reference (3 references)
│       ├── Document reference (URI="")
│       ├── KeyInfo reference
│       └── SignedProperties reference
├── ds:SignatureValue
├── ds:KeyInfo
│   └── ds:X509Data
│       └── ds:X509Certificate
└── ds:Object
    └── xades:QualifyingProperties
        └── xades:SignedProperties
            └── xades:SignedSignatureProperties
                ├── xades:SigningTime
                ├── xades:SigningCertificate
                ├── xades:SignaturePolicyIdentifier
                └── xades:SignerRole
```

## Coding Standards

### Certificate Handling

```go
// Good: Check validity before signing
if !cert.IsValid() {
    return nil, ErrCertificateExpired
}

// Good: Support multiple formats
cert, err := LoadP12("cert.p12", "pass")
cert, err := LoadPEM("cert.pem", "key.pem", "pass")
```

### Canonicalization

Must implement W3C Canonical XML 1.0:
- Sort namespace declarations first
- Sort attributes lexicographically
- Normalize whitespace in attributes
- Remove comments and DOCTYPE

### Error Handling

Use typed errors from errors.go:

```go
// Good
return nil, ErrCertificateExpired

// Avoid
return nil, errors.New("certificate expired")
```

## Testing Requirements

- Unit tests for canonicalization
- Tests with sample DIAN XML documents
- Certificate loading tests (use test certificates)
- Integration tests with go-ubl21 output

## Integration with go-ubl21

The XML from go-ubl21 includes a signature placeholder:

```xml
<ext:UBLExtension>
  <ext:ExtensionContent>
    <!-- SIGNATURE PLACEHOLDER -->
  </ext:ExtensionContent>
</ext:UBLExtension>
```

This library must:
1. Find the placeholder
2. Replace it with the actual ds:Signature
3. Preserve all namespaces

## References

- DIAN Technical Annex v1.9
- ETSI TS 101 903 (XAdES specification)
- W3C XML Signature Syntax and Processing
- RFC 3161 (Timestamps - future)
