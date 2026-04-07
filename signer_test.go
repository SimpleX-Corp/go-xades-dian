package xades

import (
	"testing"
	"time"
)

func TestDefaultOptions(t *testing.T) {
	opts := DefaultOptions()

	if opts.SignerRole != RoleSupplier {
		t.Errorf("expected SignerRole %s, got %s", RoleSupplier, opts.SignerRole)
	}

	if opts.Digest != SHA384 {
		t.Errorf("expected Digest %s, got %s", SHA384, opts.Digest)
	}

	if opts.SigningTime.IsZero() {
		t.Error("expected SigningTime to be set")
	}
}

func TestComputeDigest(t *testing.T) {
	testData := []byte("test data for hashing")

	tests := []struct {
		name    string
		alg     DigestAlgorithm
		wantLen int
	}{
		{"SHA256", SHA256, 32},
		{"SHA384", SHA384, 48},
		{"SHA512", SHA512, 64},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			digest, err := computeDigest(testData, tt.alg)
			if err != nil {
				t.Fatalf("computeDigest error: %v", err)
			}
			if len(digest) != tt.wantLen {
				t.Errorf("expected digest length %d, got %d", tt.wantLen, len(digest))
			}
		})
	}
}

func TestComputeDigestInvalidAlgorithm(t *testing.T) {
	_, err := computeDigest([]byte("test"), "invalid")
	if err == nil {
		t.Error("expected error for invalid algorithm")
	}
}

func TestBase64Encode(t *testing.T) {
	data := []byte("Hello, World!")
	encoded := base64Encode(data)
	expected := "SGVsbG8sIFdvcmxkIQ=="

	if encoded != expected {
		t.Errorf("expected %s, got %s", expected, encoded)
	}
}

func TestNewSigner(t *testing.T) {
	// Test with nil certificate
	signer := NewSigner(nil)
	if signer == nil {
		t.Fatal("expected signer to be created")
	}

	_, err := signer.Sign([]byte("<test/>"))
	if err == nil {
		t.Error("expected error when signing with nil certificate")
	}
}

func TestSignerWithOptions(t *testing.T) {
	signer := NewSigner(nil)

	customOpts := Options{
		SignerRole:  RoleThirdParty,
		Digest:      SHA512,
		SigningTime: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureID: "custom-sig-id",
	}

	signer = signer.WithOptions(customOpts)

	if signer.options.SignerRole != RoleThirdParty {
		t.Errorf("expected SignerRole %s, got %s", RoleThirdParty, signer.options.SignerRole)
	}
	if signer.options.Digest != SHA512 {
		t.Errorf("expected Digest %s, got %s", SHA512, signer.options.Digest)
	}
	if signer.options.SignatureID != "custom-sig-id" {
		t.Errorf("expected SignatureID 'custom-sig-id', got %s", signer.options.SignatureID)
	}
}

func TestConstants(t *testing.T) {
	// Verify DIAN policy constants
	if PolicyIdentifierV2 != "https://facturaelectronica.dian.gov.co/politicadefirma/v2/politicadefirmav2.pdf" {
		t.Error("PolicyIdentifierV2 has wrong value")
	}

	if PolicyDigestV2 != "dMoMvtcG5aIzgYo0tIsSQeVJBDnUnfSOfBpxXrmor0Y=" {
		t.Error("PolicyDigestV2 has wrong value")
	}

	// Verify namespace constants
	if NSDS != "http://www.w3.org/2000/09/xmldsig#" {
		t.Error("NSDS has wrong value")
	}

	if NSXAdES != "http://uri.etsi.org/01903/v1.3.2#" {
		t.Error("NSXAdES has wrong value")
	}
}

func TestSignerRoles(t *testing.T) {
	if RoleSupplier != "supplier" {
		t.Errorf("expected RoleSupplier 'supplier', got %s", RoleSupplier)
	}

	if RoleThirdParty != "third party" {
		t.Errorf("expected RoleThirdParty 'third party', got %s", RoleThirdParty)
	}
}
