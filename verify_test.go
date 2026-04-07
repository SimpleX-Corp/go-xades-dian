package xades

import (
	"strings"
	"testing"
	"time"
)

// TestSignAndVerifyRoundTrip tests that a signed document can be verified.
func TestSignAndVerifyRoundTrip(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	defer cert.Clear()

	testXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <ext:UBLExtensions>
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <cbc:ID>FE-001</cbc:ID>
  <cbc:IssueDate>2024-01-15</cbc:IssueDate>
  <cbc:Note>Test invoice for signature verification</cbc:Note>
</Invoice>`)

	// Sign the document
	opts := Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
		SignatureID: "test-roundtrip",
	}

	signedXML, err := Sign(testXML, cert, opts)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Verify the signature
	result, err := VerifyWithCertificate(signedXML, cert.Certificate)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if !result.Valid {
		t.Errorf("signature should be valid, errors: %v", result.Errors)
	}

	if len(result.Errors) > 0 {
		t.Errorf("unexpected errors: %v", result.Errors)
	}
}

// TestSignAndVerifyAllDigestAlgorithms tests all supported digest algorithms.
func TestSignAndVerifyAllDigestAlgorithms(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	defer cert.Clear()

	testXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
  <ext:UBLExtensions xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2">
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <ID>TEST-001</ID>
</Invoice>`)

	algorithms := []DigestAlgorithm{SHA256, SHA384, SHA512}

	for _, alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			opts := Options{
				SignerRole:  RoleSupplier,
				Digest:      alg,
				SigningTime: time.Now(),
			}

			signedXML, err := Sign(testXML, cert, opts)
			if err != nil {
				t.Fatalf("Sign with %s failed: %v", alg, err)
			}

			result, err := VerifyWithCertificate(signedXML, cert.Certificate)
			if err != nil {
				t.Fatalf("Verify with %s failed: %v", alg, err)
			}

			if !result.Valid {
				t.Errorf("signature with %s should be valid, errors: %v", alg, result.Errors)
			}
		})
	}
}

// TestValidateStructure tests structure validation.
func TestValidateStructure(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	defer cert.Clear()

	testXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
  <ext:UBLExtensions xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2">
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <ID>TEST-001</ID>
</Invoice>`)

	signedXML, err := Sign(testXML, cert, DefaultOptions())
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	result, err := ValidateStructure(signedXML)
	if err != nil {
		t.Fatalf("ValidateStructure failed: %v", err)
	}

	if !result.Valid {
		t.Errorf("structure should be valid, errors: %v", result.Errors)
	}

	// Check that XAdES properties are extracted
	if result.SigningTime == "" {
		t.Error("SigningTime should be extracted")
	}

	if result.PolicyIdentifier != PolicyIdentifierV2 {
		t.Errorf("expected DIAN policy, got %s", result.PolicyIdentifier)
	}

	if result.SignerRole != string(RoleSupplier) {
		t.Errorf("expected SignerRole 'supplier', got %s", result.SignerRole)
	}
}

// TestVerifyTamperedDocument tests that tampered documents are detected.
func TestVerifyTamperedDocument(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	defer cert.Clear()

	testXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
  <ext:UBLExtensions xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2">
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <ID>ORIGINAL-001</ID>
  <Amount>1000.00</Amount>
</Invoice>`)

	signedXML, err := Sign(testXML, cert, DefaultOptions())
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Tamper with the document
	tamperedXML := strings.Replace(string(signedXML), "ORIGINAL-001", "TAMPERED-001", 1)

	result, err := VerifyWithCertificate([]byte(tamperedXML), cert.Certificate)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if result.Valid {
		t.Error("tampered document should not be valid")
	}

	// Should have document digest mismatch error
	hasDigestError := false
	for _, e := range result.Errors {
		if strings.Contains(e, "digest mismatch") || strings.Contains(e, "document") {
			hasDigestError = true
			break
		}
	}

	if !hasDigestError {
		t.Errorf("expected digest mismatch error, got: %v", result.Errors)
	}
}

// TestDIANCompliance tests that signatures meet DIAN requirements.
func TestDIANCompliance(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	defer cert.Clear()

	// DIAN-style invoice structure
	dianXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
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
            <sts:InvoiceAuthorization>18760000001</sts:InvoiceAuthorization>
            <sts:AuthorizationPeriod>
              <cbc:StartDate>2019-01-01</cbc:StartDate>
              <cbc:EndDate>2030-12-31</cbc:EndDate>
            </sts:AuthorizationPeriod>
            <sts:AuthorizedInvoices>
              <sts:Prefix>SETP</sts:Prefix>
              <sts:From>990000000</sts:From>
              <sts:To>995000000</sts:To>
            </sts:AuthorizedInvoices>
          </sts:InvoiceControl>
        </sts:DianExtensions>
      </ext:ExtensionContent>
    </ext:UBLExtension>
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <cbc:UBLVersionID>UBL 2.1</cbc:UBLVersionID>
  <cbc:CustomizationID>10</cbc:CustomizationID>
  <cbc:ProfileID>DIAN 2.1</cbc:ProfileID>
  <cbc:ProfileExecutionID>2</cbc:ProfileExecutionID>
  <cbc:ID>SETP990000001</cbc:ID>
  <cbc:IssueDate>2024-01-15</cbc:IssueDate>
  <cbc:IssueTime>10:30:00-05:00</cbc:IssueTime>
  <cbc:InvoiceTypeCode>01</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>COP</cbc:DocumentCurrencyCode>
  <cac:AccountingSupplierParty>
    <cac:Party>
      <cac:PartyTaxScheme>
        <cbc:RegistrationName>EMPRESA EJEMPLO S.A.S.</cbc:RegistrationName>
        <cbc:CompanyID schemeID="31" schemeName="NIT">900123456</cbc:CompanyID>
      </cac:PartyTaxScheme>
    </cac:Party>
  </cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty>
    <cac:Party>
      <cac:PartyTaxScheme>
        <cbc:RegistrationName>CLIENTE EJEMPLO</cbc:RegistrationName>
        <cbc:CompanyID schemeID="13" schemeName="CC">12345678</cbc:CompanyID>
      </cac:PartyTaxScheme>
    </cac:Party>
  </cac:AccountingCustomerParty>
  <cac:LegalMonetaryTotal>
    <cbc:LineExtensionAmount currencyID="COP">1000000.00</cbc:LineExtensionAmount>
    <cbc:TaxExclusiveAmount currencyID="COP">1000000.00</cbc:TaxExclusiveAmount>
    <cbc:TaxInclusiveAmount currencyID="COP">1190000.00</cbc:TaxInclusiveAmount>
    <cbc:PayableAmount currencyID="COP">1190000.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
</Invoice>`)

	// Sign with DIAN-compliant options (SHA-384 is DIAN default)
	opts := Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
	}

	signedXML, err := Sign(dianXML, cert, opts)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Validate structure
	result, err := ValidateStructure(signedXML)
	if err != nil {
		t.Fatalf("ValidateStructure failed: %v", err)
	}

	// Check DIAN-specific requirements
	t.Run("PolicyIdentifier", func(t *testing.T) {
		if result.PolicyIdentifier != PolicyIdentifierV2 {
			t.Errorf("expected DIAN policy V2, got %s", result.PolicyIdentifier)
		}
	})

	t.Run("DigestAlgorithm", func(t *testing.T) {
		if !strings.Contains(result.DigestAlgorithm, "sha384") {
			t.Errorf("expected SHA-384 digest algorithm for DIAN, got %s", result.DigestAlgorithm)
		}
	})

	t.Run("SignerRole", func(t *testing.T) {
		if result.SignerRole != "supplier" {
			t.Errorf("expected SignerRole 'supplier', got %s", result.SignerRole)
		}
	})

	t.Run("StructureValid", func(t *testing.T) {
		if !result.Valid {
			t.Errorf("structure should be valid, errors: %v", result.Errors)
		}
	})

	// Verify cryptographically
	verifyResult, err := VerifyWithCertificate(signedXML, cert.Certificate)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	t.Run("CryptographicValidity", func(t *testing.T) {
		if !verifyResult.Valid {
			t.Errorf("signature should be cryptographically valid, errors: %v", verifyResult.Errors)
		}
	})

	// Check XML structure contains required elements
	signedStr := string(signedXML)

	requiredElements := []string{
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
		"xades:SignerRole",
		"xades:ClaimedRole",
	}

	for _, elem := range requiredElements {
		t.Run("Contains_"+elem, func(t *testing.T) {
			if !strings.Contains(signedStr, elem) {
				t.Errorf("signed XML should contain %s", elem)
			}
		})
	}

	// Verify policy digest is correct
	t.Run("PolicyDigest", func(t *testing.T) {
		if !strings.Contains(signedStr, PolicyDigestV2) {
			t.Error("signed XML should contain DIAN policy digest V2")
		}
	})
}

// TestSignerRoleOptions tests both signer roles.
func TestSignerRoleOptions(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	defer cert.Clear()

	testXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
  <ext:UBLExtensions xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2">
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <ID>TEST-001</ID>
</Invoice>`)

	roles := []struct {
		role     SignerRole
		expected string
	}{
		{RoleSupplier, "supplier"},
		{RoleThirdParty, "third party"},
	}

	for _, tc := range roles {
		t.Run(string(tc.role), func(t *testing.T) {
			opts := Options{
				SignerRole:  tc.role,
				Digest:      SHA384,
				SigningTime: time.Now(),
			}

			signedXML, err := Sign(testXML, cert, opts)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			result, err := ValidateStructure(signedXML)
			if err != nil {
				t.Fatalf("ValidateStructure failed: %v", err)
			}

			if result.SignerRole != tc.expected {
				t.Errorf("expected SignerRole %s, got %s", tc.expected, result.SignerRole)
			}
		})
	}
}

// TestConcurrentSigning tests that signing is safe for concurrent use.
func TestConcurrentSigning(t *testing.T) {
	cert, err := createTestCertificate()
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	defer cert.Clear()

	testXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
  <ext:UBLExtensions xmlns:ext="urn:oasis:names:specification:ubl:schema:xsd:CommonExtensionComponents-2">
    <ext:UBLExtension>
      <ext:ExtensionContent><!-- SIGNATURE PLACEHOLDER --></ext:ExtensionContent>
    </ext:UBLExtension>
  </ext:UBLExtensions>
  <ID>CONCURRENT-TEST</ID>
</Invoice>`)

	opts := DefaultOptions()
	signer := NewSigner(cert).WithOptions(opts)

	// Run multiple signings concurrently
	const numGoroutines = 50
	errors := make(chan error, numGoroutines)
	results := make(chan []byte, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			signedXML, err := signer.Sign(testXML)
			if err != nil {
				errors <- err
				return
			}
			results <- signedXML
			errors <- nil
		}()
	}

	// Collect results
	for i := 0; i < numGoroutines; i++ {
		if err := <-errors; err != nil {
			t.Errorf("concurrent signing failed: %v", err)
		}
	}

	// Verify at least one result
	select {
	case signedXML := <-results:
		result, err := VerifyWithCertificate(signedXML, cert.Certificate)
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if !result.Valid {
			t.Errorf("concurrent signed document should be valid, errors: %v", result.Errors)
		}
	default:
		t.Error("no results received")
	}
}

// TestVerifyNoSignature tests verification of unsigned document.
func TestVerifyNoSignature(t *testing.T) {
	unsignedXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
  <ID>UNSIGNED-001</ID>
</Invoice>`)

	_, err := Verify(unsignedXML)
	if err == nil {
		t.Error("expected error for unsigned document")
	}

	if !strings.Contains(err.Error(), "no signature") {
		t.Errorf("expected 'no signature' error, got: %v", err)
	}
}

// TestExtractSignatureMalformed tests handling of malformed signatures.
func TestExtractSignatureMalformed(t *testing.T) {
	malformedXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Invoice>
  <ds:Signature>
    <ds:SignedInfo>incomplete
</Invoice>`)

	_, err := ValidateStructure(malformedXML)
	if err == nil {
		t.Error("expected error for malformed signature")
	}
}
