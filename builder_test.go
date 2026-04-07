package xades

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// createTestCertificate creates a self-signed certificate for testing.
func createTestCertificate() (*Certificate, error) {
	// Generate RSA key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}

	// Create certificate template
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Country:            []string{"CO"},
			Organization:       []string{"Test Organization"},
			OrganizationalUnit: []string{"Test Unit"},
			CommonName:         "Test Certificate",
			Locality:           []string{"Bogota"},
		},
		Issuer: pkix.Name{
			Country:            []string{"CO"},
			Organization:       []string{"Test CA"},
			CommonName:         "Test CA Certificate",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
	}

	// Self-sign the certificate
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	return &Certificate{
		PrivateKey:  privateKey,
		Certificate: cert,
	}, nil
}

func TestSignatureBuilder(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	opts := DefaultOptions()
	opts.SignatureID = "test-sig-id"

	builder := newSignatureBuilder(cert, opts)

	if builder.signatureID != "Signature-test-sig-id" {
		t.Errorf("expected signature ID 'Signature-test-sig-id', got %s", builder.signatureID)
	}

	if builder.keyInfoID != "Signature-test-sig-id-KeyInfo" {
		t.Errorf("expected key info ID 'Signature-test-sig-id-KeyInfo', got %s", builder.keyInfoID)
	}
}

func TestSignatureBuilderBuild(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	testXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
	<cbc:ID>TEST-001</cbc:ID>
	<cbc:IssueDate>2024-01-01</cbc:IssueDate>
</Invoice>`)

	builder := newSignatureBuilder(cert, DefaultOptions())
	signature, err := builder.Build(testXML)
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	if len(signature) == 0 {
		t.Error("expected non-empty signature")
	}

	// Check that signature contains expected elements
	sigStr := string(signature)

	expectedElements := []string{
		"ds:Signature",
		"ds:SignedInfo",
		"ds:SignatureValue",
		"ds:KeyInfo",
		"ds:X509Certificate",
		"xades:QualifyingProperties",
		"xades:SignedProperties",
		"xades:SigningTime",
		"xades:SigningCertificate",
		"xades:SignaturePolicyIdentifier",
	}

	for _, elem := range expectedElements {
		if !contains(sigStr, elem) {
			t.Errorf("signature should contain %s", elem)
		}
	}
}

func TestSignatureBuilderDigestAlgorithms(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	tests := []struct {
		digest      DigestAlgorithm
		expectedURI string
	}{
		{SHA256, AlgorithmSHA256},
		{SHA384, AlgorithmSHA384},
		{SHA512, AlgorithmSHA512},
	}

	for _, tt := range tests {
		t.Run(string(tt.digest), func(t *testing.T) {
			opts := DefaultOptions()
			opts.Digest = tt.digest

			builder := newSignatureBuilder(cert, opts)
			uri := builder.digestAlgorithmURI()

			if uri != tt.expectedURI {
				t.Errorf("expected %s, got %s", tt.expectedURI, uri)
			}
		})
	}
}

func TestInsertSignature(t *testing.T) {
	tests := []struct {
		name      string
		xml       string
		signature string
		wantErr   bool
	}{
		{
			name:      "with placeholder comment",
			xml:       `<root><!-- SIGNATURE PLACEHOLDER --></root>`,
			signature: `<sig>test</sig>`,
			wantErr:   false,
		},
		{
			name:      "with empty extension content",
			xml:       `<root><ext:ExtensionContent></ext:ExtensionContent></root>`,
			signature: `<sig>test</sig>`,
			wantErr:   false,
		},
		{
			name:      "no placeholder",
			xml:       `<root><data>content</data></root>`,
			signature: `<sig>test</sig>`,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := insertSignature([]byte(tt.xml), []byte(tt.signature))

			if tt.wantErr {
				if err == nil {
					t.Error("expected error, got none")
				}
			} else {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
				if !contains(string(result), tt.signature) {
					t.Error("result should contain signature")
				}
			}
		})
	}
}

func TestFullSigningProcess(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create test certificate: %v", err)
	}

	testXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
	<ext:UBLExtensions>
		<ext:UBLExtension>
			<ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
		</ext:UBLExtension>
	</ext:UBLExtensions>
	<cbc:ID>TEST-001</cbc:ID>
</Invoice>`)

	signer := NewSigner(cert)
	signedXML, err := signer.Sign(testXML)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Verify signed XML contains signature
	if !contains(string(signedXML), "ds:Signature") {
		t.Error("signed XML should contain ds:Signature")
	}

	// Verify original content is preserved
	if !contains(string(signedXML), "TEST-001") {
		t.Error("signed XML should preserve original content")
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsSubstr(s, substr))
}

func containsSubstr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
