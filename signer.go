package xades

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
	"unsafe"
)

// Buffer pool for reducing allocations during signing operations.
var bufferPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 4096))
	},
}

// getBuffer retrieves a buffer from the pool.
func getBuffer() *bytes.Buffer {
	buf := bufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	return buf
}

// putBuffer returns a buffer to the pool.
func putBuffer(buf *bytes.Buffer) {
	if buf.Cap() <= 1<<20 { // Don't pool buffers larger than 1MB
		bufferPool.Put(buf)
	}
}

// SignerRole defines the role of the signer in the document.
type SignerRole string

const (
	// RoleSupplier indicates the signer is the document supplier/sender.
	RoleSupplier SignerRole = "supplier"

	// RoleThirdParty indicates the signer is a third party.
	RoleThirdParty SignerRole = "third party"
)

// DigestAlgorithm defines the hash algorithm for signatures.
type DigestAlgorithm string

const (
	// SHA256 uses SHA-256 for digest.
	SHA256 DigestAlgorithm = "sha256"

	// SHA384 uses SHA-384 for digest (DIAN default).
	SHA384 DigestAlgorithm = "sha384"

	// SHA512 uses SHA-512 for digest.
	SHA512 DigestAlgorithm = "sha512"
)

// DIAN Signature Policy constants.
const (
	// PolicyIdentifierV2 is the DIAN signature policy URL.
	PolicyIdentifierV2 = "https://facturaelectronica.dian.gov.co/politicadefirma/v2/politicadefirmav2.pdf"

	// PolicyDigestV2 is the SHA-256 digest of the policy document.
	PolicyDigestV2 = "dMoMvtcG5aIzgYo0tIsSQeVJBDnUnfSOfBpxXrmor0Y="
)

// XML Signature and XAdES namespace URIs.
const (
	NSDS     = "http://www.w3.org/2000/09/xmldsig#"
	NSXAdES  = "http://uri.etsi.org/01903/v1.3.2#"
	NSXAdES141 = "http://uri.etsi.org/01903/v1.4.1#"

	AlgorithmRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	AlgorithmRSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	AlgorithmRSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"

	AlgorithmSHA256    = "http://www.w3.org/2001/04/xmlenc#sha256"
	AlgorithmSHA384    = "http://www.w3.org/2001/04/xmlenc#sha384"
	AlgorithmSHA512    = "http://www.w3.org/2001/04/xmlenc#sha512"

	AlgorithmC14N      = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	AlgorithmEnveloped = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
)

// Options configures the signing process.
type Options struct {
	// SignerRole is the role of the signer (default: RoleSupplier).
	SignerRole SignerRole

	// Digest is the hash algorithm to use (default: SHA384).
	Digest DigestAlgorithm

	// SigningTime is the timestamp for the signature (default: current time).
	SigningTime time.Time

	// SignatureID is a custom signature ID (default: auto-generated UUID).
	SignatureID string
}

// DefaultOptions returns the default signing options for DIAN.
func DefaultOptions() Options {
	return Options{
		SignerRole:  RoleSupplier,
		Digest:      SHA384,
		SigningTime: time.Now(),
	}
}

// Signer handles XAdES-EPES signature creation.
type Signer struct {
	cert    *Certificate
	options Options
}

// NewSigner creates a new signer with the given certificate.
func NewSigner(cert *Certificate) *Signer {
	return &Signer{
		cert:    cert,
		options: DefaultOptions(),
	}
}

// WithOptions sets custom options for the signer.
func (s *Signer) WithOptions(opts Options) *Signer {
	s.options = opts
	return s
}

// Sign signs an XML document with XAdES-EPES signature.
// This method is safe for concurrent use.
func (s *Signer) Sign(xmlData []byte) ([]byte, error) {
	if s.cert == nil {
		return nil, ErrNoCertificate
	}

	if s.cert.IsExpired() {
		return nil, ErrCertificateExpired
	}

	if !s.cert.IsValid() {
		return nil, ErrCertificateNotYetValid
	}

	// Generate signature ID if not provided
	signatureID := s.options.SignatureID
	if signatureID == "" {
		signatureID = "Signature-" + fastUUID()
	}

	// Create signature structure
	sig, err := s.buildSignature(xmlData, signatureID)
	if err != nil {
		return nil, fmt.Errorf("build signature: %w", err)
	}

	// Insert signature into XML
	signedXML, err := insertSignature(xmlData, sig)
	if err != nil {
		return nil, fmt.Errorf("insert signature: %w", err)
	}

	return signedXML, nil
}

func (s *Signer) buildSignature(xmlData []byte, signatureID string) ([]byte, error) {
	opts := s.options
	if opts.SignatureID == "" {
		opts.SignatureID = signatureID
	}

	builder := newSignatureBuilder(s.cert, opts)
	return builder.Build(xmlData)
}

// Precomputed byte patterns for signature insertion (avoid allocations).
var (
	sigPlaceholder    = []byte("<!-- SIGNATURE PLACEHOLDER -->")
	extContentEmpty   = []byte("<ext:ExtensionContent></ext:ExtensionContent>")
	extContentOpen    = []byte("<ext:ExtensionContent>")
	extContentClose   = []byte("</ext:ExtensionContent>")
	dianExtClose      = []byte("</sts:DianExtensions>")
	ublExtOpen        = []byte("<ext:UBLExtension>")
)

func insertSignature(xmlData, signature []byte) ([]byte, error) {
	// Strategy 1: Find the signature placeholder
	if idx := bytes.Index(xmlData, sigPlaceholder); idx >= 0 {
		return replaceAt(xmlData, signature, idx, len(sigPlaceholder)), nil
	}

	// Strategy 2: Find empty ExtensionContent (last occurrence for signature)
	if idx := bytes.LastIndex(xmlData, extContentEmpty); idx >= 0 {
		insertPoint := idx + len(extContentOpen)
		return insertAt(xmlData, signature, insertPoint, true), nil
	}

	// Strategy 3: Insert after DianExtensions in second UBLExtension
	if idx := bytes.Index(xmlData, dianExtClose); idx >= 0 {
		if insertPoint := findSecondExtensionInsertPoint(xmlData, idx+len(dianExtClose)); insertPoint >= 0 {
			return insertAt(xmlData, signature, insertPoint, false), nil
		}
	}

	return nil, ErrNoSignaturePlaceholder
}

// replaceAt replaces len bytes at idx with replacement.
func replaceAt(data, replacement []byte, idx, length int) []byte {
	newLen := len(data) - length + len(replacement)
	result := make([]byte, newLen)
	copy(result, data[:idx])
	copy(result[idx:], replacement)
	copy(result[idx+len(replacement):], data[idx+length:])
	return result
}

// insertAt inserts data at the given position.
func insertAt(data, insert []byte, pos int, addNewlines bool) []byte {
	extra := 0
	if addNewlines {
		extra = 2
	}
	result := make([]byte, len(data)+len(insert)+extra)
	copy(result, data[:pos])
	offset := pos
	if addNewlines {
		result[offset] = '\n'
		offset++
	}
	copy(result[offset:], insert)
	offset += len(insert)
	if addNewlines {
		result[offset] = '\n'
		offset++
	}
	copy(result[offset:], data[pos:])
	return result
}

// findSecondExtensionInsertPoint finds insertion point in second UBLExtension.
func findSecondExtensionInsertPoint(data []byte, searchStart int) int {
	// Find closing </ext:ExtensionContent> after DianExtensions
	extEndIdx := bytes.Index(data[searchStart:], extContentClose)
	if extEndIdx < 0 {
		return -1
	}
	insertPoint := searchStart + extEndIdx + len(extContentClose)

	// Find second UBLExtension
	nextExtIdx := bytes.Index(data[insertPoint:], ublExtOpen)
	if nextExtIdx < 0 {
		return -1
	}
	secondExtStart := insertPoint + nextExtIdx

	// Find </ext:ExtensionContent> in second extension
	secondExtContentEnd := bytes.Index(data[secondExtStart:], extContentClose)
	if secondExtContentEnd < 0 {
		return -1
	}
	actualInsert := secondExtStart + secondExtContentEnd

	// Check if empty
	extContentStart := bytes.LastIndex(data[:actualInsert], extContentOpen)
	if extContentStart < 0 {
		return -1
	}
	checkContent := data[extContentStart+len(extContentOpen) : actualInsert]
	if len(bytes.TrimSpace(checkContent)) == 0 {
		return actualInsert
	}
	return -1
}

// Sign is a convenience function that signs XML with default options.
func Sign(xmlData []byte, cert *Certificate, opts Options) ([]byte, error) {
	signer := NewSigner(cert).WithOptions(opts)
	return signer.Sign(xmlData)
}

// computeDigest calculates the digest of data using the specified algorithm.
func computeDigest(data []byte, alg DigestAlgorithm) ([]byte, error) {
	switch alg {
	case SHA256:
		h := sha256.Sum256(data)
		return h[:], nil
	case SHA384:
		h := sha512.Sum384(data)
		return h[:], nil
	case SHA512:
		h := sha512.Sum512(data)
		return h[:], nil
	default:
		return nil, fmt.Errorf("unsupported digest algorithm: %s", alg)
	}
}

// signData signs data using RSA with the specified digest algorithm.
func signData(data []byte, privateKey crypto.PrivateKey, alg DigestAlgorithm) ([]byte, error) {
	rsaKey, ok := privateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T: only RSA keys are currently supported", privateKey)
	}

	digest, err := computeDigest(data, alg)
	if err != nil {
		return nil, err
	}

	var hash crypto.Hash
	switch alg {
	case SHA256:
		hash = crypto.SHA256
	case SHA384:
		hash = crypto.SHA384
	case SHA512:
		hash = crypto.SHA512
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", alg)
	}

	signature, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, hash, digest)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}

	return signature, nil
}

// base64Encode encodes data to base64 with zero-copy string conversion.
// Uses unsafe to avoid allocation when converting []byte to string.
// Safe because the returned string is immediately used and not retained.
func base64Encode(data []byte) string {
	encodedLen := base64.StdEncoding.EncodedLen(len(data))

	// Allocate exact size needed - no pooling overhead for typical use
	buf := make([]byte, encodedLen)
	base64.StdEncoding.Encode(buf, data)

	// Zero-copy conversion: safe because buf is not modified after this
	return unsafe.String(&buf[0], len(buf))
}

// timeFuncMu protects timeFunc for thread-safe testing.
var timeFuncMu sync.RWMutex
var timeFunc = time.Now

// timeNow returns the current time. Thread-safe for testing.
func timeNow() time.Time {
	timeFuncMu.RLock()
	fn := timeFunc
	timeFuncMu.RUnlock()
	return fn()
}

// setTimeFunc sets the time function for testing. Not for production use.
func setTimeFunc(fn func() time.Time) {
	timeFuncMu.Lock()
	timeFunc = fn
	timeFuncMu.Unlock()
}
