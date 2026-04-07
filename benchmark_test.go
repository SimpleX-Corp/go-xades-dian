package xades

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"testing"
	"time"
)

// generateTestCertificate creates a test certificate for benchmarking.
func generateTestCertificate(b *testing.B) *Certificate {
	b.Helper()

	// Generate RSA key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatalf("failed to generate key: %v", err)
	}

	// Create certificate template
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Test Certificate",
			Organization: []string{"Test Org"},
			Country:      []string{"CO"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	// Self-sign
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		b.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		b.Fatalf("failed to parse certificate: %v", err)
	}

	return &Certificate{
		PrivateKey:  privateKey,
		Certificate: cert,
	}
}

// Sample XML document for benchmarking.
var sampleXML = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
         xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
         xmlns:sts="dian:gov:co:facturaelectronica:Structures-2-1">
  <ext:UBLExtensions>
    <ext:UBLExtension>
      <ext:ExtensionContent>
        <sts:DianExtensions>
          <sts:InvoiceControl>
            <sts:InvoiceAuthorization>123456</sts:InvoiceAuthorization>
          </sts:InvoiceControl>
        </sts:DianExtensions>
      </ext:ExtensionContent>
    </ext:UBLExtension>
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <cbc:ID>FE-001</cbc:ID>
  <cbc:IssueDate>2024-01-15</cbc:IssueDate>
  <cbc:IssueTime>10:30:00</cbc:IssueTime>
  <cac:AccountingSupplierParty>
    <cac:Party>
      <cac:PartyName><cbc:Name>Empresa de Prueba S.A.S.</cbc:Name></cac:PartyName>
    </cac:Party>
  </cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty>
    <cac:Party>
      <cac:PartyName><cbc:Name>Cliente de Prueba</cbc:Name></cac:PartyName>
    </cac:Party>
  </cac:AccountingCustomerParty>
  <cac:LegalMonetaryTotal>
    <cbc:PayableAmount currencyID="COP">1000000.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
</Invoice>`)

func BenchmarkCanonicalize(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Canonicalize(sampleXML)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCanonicalizeExcluding(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := CanonicalizeExcluding(sampleXML, "Signature")
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkComputeDigestSHA384(b *testing.B) {
	data := make([]byte, 4096)
	rand.Read(data)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := computeDigest(data, SHA384)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEscapeCharData(b *testing.B) {
	data := []byte("This is a test string with special chars: <tag> & \"quotes\" \n\r\t")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = escapeCharData(data)
	}
}

func BenchmarkEscapeCharDataNoEscape(b *testing.B) {
	data := []byte("This is a test string without any special characters to escape")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = escapeCharData(data)
	}
}

func BenchmarkEscapeAttrValue(b *testing.B) {
	s := "This is a test string with special chars: <tag> & \"quotes\" \n\r\t"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = escapeAttrValue(s)
	}
}

func BenchmarkEscapeAttrValueNoEscape(b *testing.B) {
	s := "This is a test string without any special characters to escape"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = escapeAttrValue(s)
	}
}

func BenchmarkInsertSignature(b *testing.B) {
	sig := []byte(`<ds:Signature>dummy signature content</ds:Signature>`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := insertSignature(sampleXML, sig)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSign(b *testing.B) {
	cert := generateTestCertificate(b)
	defer cert.Clear()

	opts := Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
		SignatureID: "bench-sig-id",
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Sign(sampleXML, cert, opts)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignParallel(b *testing.B) {
	cert := generateTestCertificate(b)
	defer cert.Clear()

	opts := Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := Sign(sampleXML, cert, opts)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkBase64Encode(b *testing.B) {
	data := make([]byte, 1024)
	rand.Read(data)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = base64Encode(data)
	}
}

// BenchmarkSignLargeDocument tests signing performance with a larger XML document.
func BenchmarkSignLargeDocument(b *testing.B) {
	cert := generateTestCertificate(b)
	defer cert.Clear()

	// Generate a larger XML document (~50KB)
	largeXML := generateLargeXML(50)

	opts := Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
		SignatureID: "large-doc-sig",
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(largeXML)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Sign(largeXML, cert, opts)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSignHighConcurrency tests signing with many concurrent goroutines.
func BenchmarkSignHighConcurrency(b *testing.B) {
	cert := generateTestCertificate(b)
	defer cert.Clear()

	opts := Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.SetParallelism(100) // 100 goroutines per CPU
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := Sign(sampleXML, cert, opts)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkCanonicalizeLargeDocument tests canonicalization on large documents.
func BenchmarkCanonicalizeLargeDocument(b *testing.B) {
	largeXML := generateLargeXML(100) // 100KB document
	b.ReportAllocs()
	b.SetBytes(int64(len(largeXML)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Canonicalize(largeXML)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkBuildSignedInfo benchmarks the SignedInfo construction.
func BenchmarkBuildSignedInfo(b *testing.B) {
	cert := generateTestCertificate(b)
	defer cert.Clear()

	builder := newSignatureBuilder(cert, Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
	})

	docDigest := make([]byte, 48)
	keyInfoDigest := make([]byte, 48)
	signedPropsDigest := make([]byte, 48)
	rand.Read(docDigest)
	rand.Read(keyInfoDigest)
	rand.Read(signedPropsDigest)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = builder.buildSignedInfo(docDigest, keyInfoDigest, signedPropsDigest)
	}
}

// generateLargeXML creates a test XML document of approximately sizeKB kilobytes.
func generateLargeXML(sizeKB int) []byte {
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
         xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
         xmlns:sts="dian:gov:co:facturaelectronica:Structures-2-1">
  <ext:UBLExtensions>
    <ext:UBLExtension>
      <ext:ExtensionContent>
        <sts:DianExtensions>
          <sts:InvoiceControl>
            <sts:InvoiceAuthorization>123456</sts:InvoiceAuthorization>
          </sts:InvoiceControl>
        </sts:DianExtensions>
      </ext:ExtensionContent>
    </ext:UBLExtension>
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <cbc:ID>FE-001</cbc:ID>
  <cbc:IssueDate>2024-01-15</cbc:IssueDate>
`)

	// Add invoice lines to reach target size
	lineTemplate := `  <cac:InvoiceLine>
    <cbc:ID>%d</cbc:ID>
    <cbc:InvoicedQuantity unitCode="EA">1</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="COP">100000.00</cbc:LineExtensionAmount>
    <cac:Item>
      <cbc:Description>Test Product %d with a longer description to increase document size</cbc:Description>
      <cac:SellersItemIdentification><cbc:ID>SKU-%d</cbc:ID></cac:SellersItemIdentification>
    </cac:Item>
    <cac:Price><cbc:PriceAmount currencyID="COP">100000.00</cbc:PriceAmount></cac:Price>
  </cac:InvoiceLine>
`
	targetSize := sizeKB * 1024
	lineNum := 1
	for buf.Len() < targetSize {
		fmt.Fprintf(&buf, lineTemplate, lineNum, lineNum, lineNum)
		lineNum++
	}

	buf.WriteString(`</Invoice>`)
	return buf.Bytes()
}
