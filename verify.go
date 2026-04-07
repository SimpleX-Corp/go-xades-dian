package xades

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
)

// VerificationResult contains the result of signature verification.
type VerificationResult struct {
	// Valid indicates if the signature is cryptographically valid.
	Valid bool

	// SignerCertificate is the certificate used to sign the document.
	SignerCertificate *x509.Certificate

	// SigningTime is the claimed signing time from the signature.
	SigningTime string

	// SignerRole is the claimed role of the signer.
	SignerRole string

	// PolicyIdentifier is the signature policy used.
	PolicyIdentifier string

	// DigestAlgorithm is the digest algorithm used.
	DigestAlgorithm string

	// Errors contains any validation errors encountered.
	Errors []string

	// Warnings contains non-fatal issues found.
	Warnings []string
}

// IsValid returns true if the signature is valid and has no errors.
func (r *VerificationResult) IsValid() bool {
	return r.Valid && len(r.Errors) == 0
}

// Verify verifies an XAdES signature in the given XML document.
// It checks cryptographic validity and XAdES structure.
func Verify(xmlData []byte) (*VerificationResult, error) {
	result := &VerificationResult{
		Errors:   make([]string, 0),
		Warnings: make([]string, 0),
	}

	// Parse the signature from the XML
	sig, err := extractSignature(xmlData)
	if err != nil {
		return nil, fmt.Errorf("extract signature: %w", err)
	}

	// Extract and parse the certificate
	cert, err := extractCertificate(sig)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("certificate extraction failed: %v", err))
		return result, nil
	}
	result.SignerCertificate = cert

	// Extract XAdES properties
	extractXAdESProperties(sig, result)

	// Verify the SignedInfo digest
	if err := verifySignedInfoDigest(xmlData, sig, cert); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("signature verification failed: %v", err))
		return result, nil
	}

	// Verify document reference digest
	if err := verifyDocumentDigest(xmlData, sig); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("document digest verification failed: %v", err))
		return result, nil
	}

	result.Valid = true
	return result, nil
}

// VerifyWithCertificate verifies the signature using a specific certificate.
func VerifyWithCertificate(xmlData []byte, cert *x509.Certificate) (*VerificationResult, error) {
	result := &VerificationResult{
		Errors:           make([]string, 0),
		Warnings:         make([]string, 0),
		SignerCertificate: cert,
	}

	sig, err := extractSignature(xmlData)
	if err != nil {
		return nil, fmt.Errorf("extract signature: %w", err)
	}

	extractXAdESProperties(sig, result)

	if err := verifySignedInfoDigest(xmlData, sig, cert); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("signature verification failed: %v", err))
		return result, nil
	}

	if err := verifyDocumentDigest(xmlData, sig); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("document digest verification failed: %v", err))
		return result, nil
	}

	result.Valid = true
	return result, nil
}

// signatureEnvelope represents the parsed ds:Signature element.
type signatureEnvelope struct {
	XMLName        xml.Name `xml:"Signature"`
	ID             string   `xml:"Id,attr"`
	SignedInfo     signedInfoEnvelope
	SignatureValue string `xml:"SignatureValue"`
	KeyInfo        keyInfoEnvelope
	Object         objectEnvelope
}

type signedInfoEnvelope struct {
	XMLName                xml.Name `xml:"SignedInfo"`
	CanonicalizationMethod struct {
		Algorithm string `xml:"Algorithm,attr"`
	} `xml:"CanonicalizationMethod"`
	SignatureMethod struct {
		Algorithm string `xml:"Algorithm,attr"`
	} `xml:"SignatureMethod"`
	References []referenceEnvelope `xml:"Reference"`
}

type referenceEnvelope struct {
	ID         string `xml:"Id,attr"`
	URI        string `xml:"URI,attr"`
	Type       string `xml:"Type,attr"`
	Transforms *struct {
		Transform []struct {
			Algorithm string `xml:"Algorithm,attr"`
		} `xml:"Transform"`
	} `xml:"Transforms"`
	DigestMethod struct {
		Algorithm string `xml:"Algorithm,attr"`
	} `xml:"DigestMethod"`
	DigestValue string `xml:"DigestValue"`
}

type keyInfoEnvelope struct {
	XMLName xml.Name `xml:"KeyInfo"`
	X509Data struct {
		X509Certificate string `xml:"X509Certificate"`
	} `xml:"X509Data"`
}

type objectEnvelope struct {
	QualifyingProperties struct {
		SignedProperties struct {
			SignedSignatureProperties struct {
				SigningTime               string `xml:"SigningTime"`
				SignaturePolicyIdentifier struct {
					SignaturePolicyId struct {
						SigPolicyId struct {
							Identifier string `xml:"Identifier"`
						} `xml:"SigPolicyId"`
					} `xml:"SignaturePolicyId"`
				} `xml:"SignaturePolicyIdentifier"`
				SignerRole *struct {
					ClaimedRoles struct {
						ClaimedRole []string `xml:"ClaimedRole"`
					} `xml:"ClaimedRoles"`
				} `xml:"SignerRole"`
			} `xml:"SignedSignatureProperties"`
		} `xml:"SignedProperties"`
	} `xml:"QualifyingProperties"`
}

func extractSignature(xmlData []byte) (*signatureEnvelope, error) {
	// Find the Signature element
	sigStart := bytes.Index(xmlData, []byte("<ds:Signature"))
	if sigStart < 0 {
		sigStart = bytes.Index(xmlData, []byte("<Signature"))
	}
	if sigStart < 0 {
		return nil, errors.New("no signature found in document")
	}

	sigEnd := bytes.Index(xmlData[sigStart:], []byte("</ds:Signature>"))
	if sigEnd < 0 {
		sigEnd = bytes.Index(xmlData[sigStart:], []byte("</Signature>"))
	}
	if sigEnd < 0 {
		return nil, errors.New("malformed signature: no closing tag")
	}

	sigEnd += sigStart + len("</ds:Signature>")
	sigXML := xmlData[sigStart:sigEnd]

	// Remove namespace prefixes for easier parsing
	sigXML = bytes.ReplaceAll(sigXML, []byte("ds:"), []byte(""))
	sigXML = bytes.ReplaceAll(sigXML, []byte("xades:"), []byte(""))

	var sig signatureEnvelope
	if err := xml.Unmarshal(sigXML, &sig); err != nil {
		return nil, fmt.Errorf("parse signature: %w", err)
	}

	return &sig, nil
}

func extractCertificate(sig *signatureEnvelope) (*x509.Certificate, error) {
	certB64 := sig.KeyInfo.X509Data.X509Certificate
	if certB64 == "" {
		return nil, errors.New("no certificate found in signature")
	}

	// Remove whitespace from base64
	certB64 = strings.ReplaceAll(certB64, " ", "")
	certB64 = strings.ReplaceAll(certB64, "\n", "")
	certB64 = strings.ReplaceAll(certB64, "\r", "")
	certB64 = strings.ReplaceAll(certB64, "\t", "")

	certDER, err := base64.StdEncoding.DecodeString(certB64)
	if err != nil {
		return nil, fmt.Errorf("decode certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}

	return cert, nil
}

func extractXAdESProperties(sig *signatureEnvelope, result *VerificationResult) {
	props := sig.Object.QualifyingProperties.SignedProperties.SignedSignatureProperties

	result.SigningTime = props.SigningTime
	result.PolicyIdentifier = props.SignaturePolicyIdentifier.SignaturePolicyId.SigPolicyId.Identifier

	if props.SignerRole != nil && len(props.SignerRole.ClaimedRoles.ClaimedRole) > 0 {
		result.SignerRole = props.SignerRole.ClaimedRoles.ClaimedRole[0]
	}

	// Extract digest algorithm from first reference
	if len(sig.SignedInfo.References) > 0 {
		result.DigestAlgorithm = sig.SignedInfo.References[0].DigestMethod.Algorithm
	}

	// Validate DIAN policy
	if result.PolicyIdentifier != "" && result.PolicyIdentifier != PolicyIdentifierV2 {
		result.Warnings = append(result.Warnings, "signature uses non-standard DIAN policy")
	}
}

func verifySignedInfoDigest(xmlData []byte, sig *signatureEnvelope, cert *x509.Certificate) error {
	// Decode signature value
	sigValueB64 := strings.ReplaceAll(sig.SignatureValue, " ", "")
	sigValueB64 = strings.ReplaceAll(sigValueB64, "\n", "")
	sigValueB64 = strings.ReplaceAll(sigValueB64, "\r", "")

	sigValue, err := base64.StdEncoding.DecodeString(sigValueB64)
	if err != nil {
		return fmt.Errorf("decode signature value: %w", err)
	}

	// Get the SignedInfo element for verification
	signedInfoXML, err := extractSignedInfoXML(xmlData)
	if err != nil {
		return fmt.Errorf("extract SignedInfo: %w", err)
	}

	// Determine hash algorithm from signature method
	var hash crypto.Hash
	switch {
	case strings.Contains(sig.SignedInfo.SignatureMethod.Algorithm, "sha512"):
		hash = crypto.SHA512
	case strings.Contains(sig.SignedInfo.SignatureMethod.Algorithm, "sha384"):
		hash = crypto.SHA384
	case strings.Contains(sig.SignedInfo.SignatureMethod.Algorithm, "sha256"):
		hash = crypto.SHA256
	default:
		return fmt.Errorf("unsupported signature algorithm: %s", sig.SignedInfo.SignatureMethod.Algorithm)
	}

	// Compute digest of SignedInfo
	h := hash.New()
	h.Write(signedInfoXML)
	digest := h.Sum(nil)

	// Verify with RSA public key
	rsaPubKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("certificate does not contain RSA public key")
	}

	if err := rsa.VerifyPKCS1v15(rsaPubKey, hash, digest, sigValue); err != nil {
		return fmt.Errorf("RSA verification failed: %w", err)
	}

	return nil
}

func extractSignedInfoXML(xmlData []byte) ([]byte, error) {
	// The key insight: during signing, we:
	// 1. Marshal SignedInfo with xml.Marshal (compact, no prefix)
	// 2. Inject namespace: <ds:SignedInfo xmlns:ds="...">
	// 3. Sign this
	//
	// For verification, we need to reconstruct this exact form by:
	// 1. Parsing the SignedInfo from the document
	// 2. Re-marshaling it the same way
	// 3. Injecting namespace the same way

	// Parse the SignedInfo structure
	sig, err := extractSignature(xmlData)
	if err != nil {
		return nil, err
	}

	// Re-marshal just the SignedInfo in the same format used during signing
	signedInfoForVerify := signedInfoXML{
		CanonicalizationMethod: canonicalizationMethod{
			Algorithm: sig.SignedInfo.CanonicalizationMethod.Algorithm,
		},
		SignatureMethod: signatureMethod{
			Algorithm: sig.SignedInfo.SignatureMethod.Algorithm,
		},
	}

	// Convert references including Transforms
	for _, ref := range sig.SignedInfo.References {
		r := referenceXML{
			ID:           ref.ID,
			URI:          ref.URI,
			Type:         ref.Type,
			DigestMethod: digestMethod{Algorithm: ref.DigestMethod.Algorithm},
			DigestValue:  strings.TrimSpace(ref.DigestValue),
		}

		// Include Transforms if present
		if ref.Transforms != nil && len(ref.Transforms.Transform) > 0 {
			transforms := &transformsXML{}
			for _, t := range ref.Transforms.Transform {
				transforms.Transforms = append(transforms.Transforms, transformXML{
					Algorithm: t.Algorithm,
				})
			}
			r.Transforms = transforms
		}

		signedInfoForVerify.References = append(signedInfoForVerify.References, r)
	}

	// Marshal with xml.Marshal (same as signing)
	marshaled, err := xml.Marshal(signedInfoForVerify)
	if err != nil {
		return nil, fmt.Errorf("re-marshal SignedInfo: %w", err)
	}

	// Inject namespace the same way as during signing
	result := injectSignedInfoNamespace(marshaled)

	return result, nil
}

func verifyDocumentDigest(xmlData []byte, sig *signatureEnvelope) error {
	// Find the document reference (URI="")
	var docRef *referenceEnvelope
	for i := range sig.SignedInfo.References {
		if sig.SignedInfo.References[i].URI == "" {
			docRef = &sig.SignedInfo.References[i]
			break
		}
	}

	if docRef == nil {
		return errors.New("no document reference found")
	}

	// Canonicalize document excluding signature
	canonicalDoc, err := CanonicalizeExcluding(xmlData, "Signature")
	if err != nil {
		return fmt.Errorf("canonicalize document: %w", err)
	}

	// Determine digest algorithm
	var alg DigestAlgorithm
	switch {
	case strings.Contains(docRef.DigestMethod.Algorithm, "sha512"):
		alg = SHA512
	case strings.Contains(docRef.DigestMethod.Algorithm, "sha384"):
		alg = SHA384
	case strings.Contains(docRef.DigestMethod.Algorithm, "sha256"):
		alg = SHA256
	default:
		return fmt.Errorf("unsupported digest algorithm: %s", docRef.DigestMethod.Algorithm)
	}

	// Compute digest
	computed, err := computeDigest(canonicalDoc, alg)
	if err != nil {
		return err
	}

	// Compare with stored digest
	storedDigestB64 := strings.TrimSpace(docRef.DigestValue)
	storedDigest, err := base64.StdEncoding.DecodeString(storedDigestB64)
	if err != nil {
		return fmt.Errorf("decode stored digest: %w", err)
	}

	if !bytes.Equal(computed, storedDigest) {
		return errors.New("document digest mismatch: document may have been modified")
	}

	return nil
}

// ValidateStructure validates the XAdES-EPES structure without cryptographic verification.
// Useful for checking if a document has all required elements.
func ValidateStructure(xmlData []byte) (*VerificationResult, error) {
	result := &VerificationResult{
		Errors:   make([]string, 0),
		Warnings: make([]string, 0),
	}

	sig, err := extractSignature(xmlData)
	if err != nil {
		return nil, err
	}

	// Check required XAdES-EPES elements
	requiredChecks := []struct {
		name  string
		check func() bool
	}{
		{"ds:SignedInfo", func() bool { return len(sig.SignedInfo.References) > 0 }},
		{"ds:SignatureValue", func() bool { return sig.SignatureValue != "" }},
		{"ds:KeyInfo/ds:X509Certificate", func() bool { return sig.KeyInfo.X509Data.X509Certificate != "" }},
		{"xades:SigningTime", func() bool {
			return sig.Object.QualifyingProperties.SignedProperties.SignedSignatureProperties.SigningTime != ""
		}},
		{"xades:SignaturePolicyIdentifier", func() bool {
			return sig.Object.QualifyingProperties.SignedProperties.SignedSignatureProperties.SignaturePolicyIdentifier.SignaturePolicyId.SigPolicyId.Identifier != ""
		}},
	}

	for _, check := range requiredChecks {
		if !check.check() {
			result.Errors = append(result.Errors, fmt.Sprintf("missing required element: %s", check.name))
		}
	}

	// Check for document reference
	hasDocRef := false
	for _, ref := range sig.SignedInfo.References {
		if ref.URI == "" {
			hasDocRef = true
			break
		}
	}
	if !hasDocRef {
		result.Errors = append(result.Errors, "missing document reference (URI=\"\")")
	}

	// Check reference count (DIAN requires 3: document, KeyInfo, SignedProperties)
	if len(sig.SignedInfo.References) < 3 {
		result.Warnings = append(result.Warnings,
			fmt.Sprintf("expected 3 references for DIAN compliance, found %d", len(sig.SignedInfo.References)))
	}

	extractXAdESProperties(sig, result)
	result.Valid = len(result.Errors) == 0

	return result, nil
}
