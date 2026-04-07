package xades

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// Preallocated issuer name parts buffer pool.
// Capacity of 12 handles complex issuers with multiple OUs, emails, etc.
var issuerPartsPool = sync.Pool{
	New: func() any {
		s := make([]string, 0, 12)
		return &s
	},
}

// signatureBuilder handles the construction of XAdES-EPES signatures.
type signatureBuilder struct {
	cert        *Certificate
	options     Options
	signatureID string
	keyInfoID   string
	signedPropsID string
	refDocID    string
}

func newSignatureBuilder(cert *Certificate, opts Options) *signatureBuilder {
	baseID := opts.SignatureID
	if baseID == "" {
		baseID = fastUUID()
	}

	return &signatureBuilder{
		cert:          cert,
		options:       opts,
		signatureID:   "Signature-" + baseID,
		keyInfoID:     "Signature-" + baseID + "-KeyInfo",
		signedPropsID: "xmldsig-Signature-" + baseID + "-signedprops",
		refDocID:      "Reference-" + fastUUID(),
	}
}

// Precomputed replacement patterns for SignedInfo namespace injection.
// Note: xml.Marshal uses the Go struct name "signedInfoXML" as the tag when marshaling directly.
var (
	signedInfoOpen    = []byte("<signedInfoXML>")
	signedInfoClose   = []byte("</signedInfoXML>")
	signedInfoOpenNS  = []byte(`<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`)
	signedInfoCloseNS = []byte("</ds:SignedInfo>")
)

// Build creates the complete signature for the given XML document.
// Optimized for minimal allocations and maximum throughput.
func (b *signatureBuilder) Build(xmlData []byte) ([]byte, error) {
	// 1. Compute document digest (excluding any existing signature)
	cleanXML, err := CanonicalizeExcluding(xmlData, "Signature")
	if err != nil {
		return nil, fmt.Errorf("canonicalize document: %w", err)
	}

	docDigest, err := computeDigest(cleanXML, b.options.Digest)
	if err != nil {
		return nil, fmt.Errorf("compute document digest: %w", err)
	}

	// 2. Build SignedProperties and compute its digest
	signedProps := b.buildSignedProperties()
	signedPropsXML, err := xml.Marshal(signedProps)
	if err != nil {
		return nil, fmt.Errorf("marshal signed properties: %w", err)
	}

	signedPropsDigest, err := computeDigest(signedPropsXML, b.options.Digest)
	if err != nil {
		return nil, fmt.Errorf("compute signed properties digest: %w", err)
	}

	// 3. Build KeyInfo and compute its digest
	keyInfo := b.buildKeyInfo()
	keyInfoXML, err := xml.Marshal(keyInfo)
	if err != nil {
		return nil, fmt.Errorf("marshal key info: %w", err)
	}

	keyInfoDigest, err := computeDigest(keyInfoXML, b.options.Digest)
	if err != nil {
		return nil, fmt.Errorf("compute key info digest: %w", err)
	}

	// 4. Build SignedInfo with all references
	signedInfo := b.buildSignedInfo(docDigest, keyInfoDigest, signedPropsDigest)

	// 5. Canonicalize SignedInfo and sign it
	signedInfoXML, err := xml.Marshal(signedInfo)
	if err != nil {
		return nil, fmt.Errorf("marshal signed info: %w", err)
	}

	// Add namespace for canonical form (optimized in-place replacement)
	signedInfoXML = injectSignedInfoNamespace(signedInfoXML)

	signatureValue, err := signData(signedInfoXML, b.cert.PrivateKey, b.options.Digest)
	if err != nil {
		return nil, fmt.Errorf("sign data: %w", err)
	}

	// 6. Build complete Signature element
	sig := b.buildSignature(signedInfo, signatureValue, keyInfo, signedProps)

	// 7. Marshal to XML
	sigXML, err := xml.MarshalIndent(sig, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal signature: %w", err)
	}

	return sigXML, nil
}

// injectSignedInfoNamespace adds the ds: namespace to SignedInfo element.
// Optimized single-pass replacement.
func injectSignedInfoNamespace(data []byte) []byte {
	openIdx := bytes.Index(data, signedInfoOpen)
	if openIdx < 0 {
		return data
	}
	closeIdx := bytes.Index(data, signedInfoClose)
	if closeIdx < 0 {
		return data
	}

	// Calculate new size: original - old tags + new tags
	newLen := len(data) - len(signedInfoOpen) - len(signedInfoClose) +
		len(signedInfoOpenNS) + len(signedInfoCloseNS)
	result := make([]byte, newLen)

	// Copy before opening tag
	n := copy(result, data[:openIdx])
	// Copy new opening tag
	n += copy(result[n:], signedInfoOpenNS)
	// Copy content between tags
	contentStart := openIdx + len(signedInfoOpen)
	n += copy(result[n:], data[contentStart:closeIdx])
	// Copy new closing tag
	n += copy(result[n:], signedInfoCloseNS)
	// Copy after closing tag
	copy(result[n:], data[closeIdx+len(signedInfoClose):])

	return result
}

func (b *signatureBuilder) buildSignedInfo(docDigest, keyInfoDigest, signedPropsDigest []byte) signedInfoXML {
	digestAlg := b.digestAlgorithmURI()
	sigAlg := b.signatureAlgorithmURI()

	return signedInfoXML{
		CanonicalizationMethod: canonicalizationMethod{
			Algorithm: AlgorithmC14N,
		},
		SignatureMethod: signatureMethod{
			Algorithm: sigAlg,
		},
		References: []referenceXML{
			// Reference to the document (enveloped signature)
			{
				ID:  b.refDocID,
				URI: "",
				Transforms: &transformsXML{
					Transforms: []transformXML{
						{Algorithm: AlgorithmEnveloped},
					},
				},
				DigestMethod: digestMethod{Algorithm: digestAlg},
				DigestValue:  base64.StdEncoding.EncodeToString(docDigest),
			},
			// Reference to KeyInfo
			{
				URI:          "#" + b.keyInfoID,
				DigestMethod: digestMethod{Algorithm: digestAlg},
				DigestValue:  base64.StdEncoding.EncodeToString(keyInfoDigest),
			},
			// Reference to SignedProperties
			{
				Type:         "http://uri.etsi.org/01903#SignedProperties",
				URI:          "#" + b.signedPropsID,
				DigestMethod: digestMethod{Algorithm: digestAlg},
				DigestValue:  base64.StdEncoding.EncodeToString(signedPropsDigest),
			},
		},
	}
}

func (b *signatureBuilder) buildKeyInfo() keyInfoXML {
	certBase64 := base64.StdEncoding.EncodeToString(b.cert.Certificate.Raw)

	ki := keyInfoXML{
		ID: b.keyInfoID,
		X509Data: x509DataXML{
			X509Certificate: certBase64,
		},
	}

	// Add RSA key value if RSA key
	if rsaKey, ok := b.cert.PrivateKey.(*rsa.PrivateKey); ok {
		ki.KeyValue = &keyValueXML{
			RSAKeyValue: &rsaKeyValueXML{
				Modulus:  base64.StdEncoding.EncodeToString(rsaKey.N.Bytes()),
				Exponent: base64.StdEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
			},
		}
	}

	return ki
}

func (b *signatureBuilder) buildSignedProperties() signedPropertiesXML {
	// Compute certificate digest
	certDigest, _ := computeDigest(b.cert.Certificate.Raw, b.options.Digest)
	digestAlg := b.digestAlgorithmURI()

	signingTime := b.options.SigningTime
	if signingTime.IsZero() {
		signingTime = time.Now()
	}

	sp := signedPropertiesXML{
		ID: b.signedPropsID,
		SignedSignatureProperties: signedSignaturePropertiesXML{
			SigningTime: signingTime.Format(time.RFC3339),
			SigningCertificate: signingCertificateXML{
				Certs: []certXML{
					{
						CertDigest: certDigestXML{
							DigestMethod: digestMethod{Algorithm: digestAlg},
							DigestValue:  base64.StdEncoding.EncodeToString(certDigest),
						},
						IssuerSerial: issuerSerialXML{
							X509IssuerName:   b.formatIssuerName(b.cert.Certificate.Issuer),
							X509SerialNumber: b.cert.Certificate.SerialNumber.String(),
						},
					},
				},
			},
			SignaturePolicyIdentifier: signaturePolicyIdentifierXML{
				SignaturePolicyId: signaturePolicyIdXML{
					SigPolicyId: sigPolicyIdXML{
						Identifier: PolicyIdentifierV2,
					},
					SigPolicyHash: sigPolicyHashXML{
						DigestMethod: digestMethod{Algorithm: AlgorithmSHA256},
						DigestValue:  PolicyDigestV2,
					},
				},
			},
		},
	}

	// Add signer role if specified (type conversion is compile-time only, zero cost)
	if b.options.SignerRole != "" {
		sp.SignedSignatureProperties.SignerRole = &signerRoleXML{
			ClaimedRoles: claimedRolesXML{
				ClaimedRole: []string{string(b.options.SignerRole)},
			},
		}
	}

	// Add data object format for XML mime type
	sp.SignedDataObjectProperties = &signedDataObjectPropertiesXML{
		DataObjectFormat: &dataObjectFormatXML{
			ObjectReference: "#" + b.refDocID,
			MimeType:        "text/xml",
			Encoding:        "UTF-8",
		},
	}

	return sp
}

func (b *signatureBuilder) buildSignature(signedInfo signedInfoXML, sigValue []byte, keyInfo keyInfoXML, signedProps signedPropertiesXML) signatureXML {
	return signatureXML{
		XMLNS: NSDS,
		ID:    b.signatureID,
		SignedInfo: signedInfo,
		SignatureValue: signatureValue{
			ID:    b.signatureID + "-sigvalue",
			Value: base64.StdEncoding.EncodeToString(sigValue),
		},
		KeyInfo: keyInfo,
		Object: objectXML{
			QualifyingProperties: qualifyingPropertiesXML{
				XMLNS:            NSXAdES,
				ID:               "QualifyingProperties-" + fastUUID(),
				Target:           "#" + b.signatureID,
				SignedProperties: signedProps,
			},
		},
	}
}

func (b *signatureBuilder) digestAlgorithmURI() string {
	switch b.options.Digest {
	case SHA256:
		return AlgorithmSHA256
	case SHA384:
		return AlgorithmSHA384
	case SHA512:
		return AlgorithmSHA512
	default:
		return AlgorithmSHA384
	}
}

func (b *signatureBuilder) signatureAlgorithmURI() string {
	switch b.options.Digest {
	case SHA256:
		return AlgorithmRSASHA256
	case SHA384:
		return AlgorithmRSASHA384
	case SHA512:
		return AlgorithmRSASHA512
	default:
		return AlgorithmRSASHA384
	}
}

func (b *signatureBuilder) formatIssuerName(name pkix.Name) string {
	// Use pooled slice to avoid allocations
	partsPtr := issuerPartsPool.Get().(*[]string)
	parts := (*partsPtr)[:0]

	if len(name.Country) > 0 {
		parts = append(parts, "C="+name.Country[0])
	}
	if len(name.Locality) > 0 {
		parts = append(parts, "L="+name.Locality[0])
	}
	if len(name.Organization) > 0 {
		parts = append(parts, "O="+name.Organization[0])
	}
	if len(name.OrganizationalUnit) > 0 {
		parts = append(parts, "OU="+name.OrganizationalUnit[0])
	}
	if name.CommonName != "" {
		parts = append(parts, "CN="+name.CommonName)
	}

	result := strings.Join(parts, ", ")
	*partsPtr = parts
	issuerPartsPool.Put(partsPtr)
	return result
}
