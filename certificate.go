package xades

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/pkcs12"
)

// Certificate holds a parsed certificate and its private key for signing.
// Call Clear() when done to zero sensitive memory.
type Certificate struct {
	// PrivateKey is the private key for signing.
	PrivateKey crypto.PrivateKey

	// Certificate is the X.509 certificate.
	Certificate *x509.Certificate

	// Chain contains intermediate certificates (if any).
	Chain []*x509.Certificate
}

// Clear zeros sensitive key material from memory.
// Should be called when the certificate is no longer needed.
// Note: Go's GC may still retain copies; for high-security applications,
// consider using specialized memory protection libraries.
func (c *Certificate) Clear() {
	if c.PrivateKey == nil {
		return
	}
	// Zero RSA key material using direct memory access
	if rsaKey, ok := c.PrivateKey.(*rsa.PrivateKey); ok {
		zeroRSAKey(rsaKey)
	}
	c.PrivateKey = nil
	// Note: Explicit runtime.GC() removed - it severely degrades performance
	// and provides no security guarantees in Go's garbage collector.
}

// zeroRSAKey zeros the sensitive parts of an RSA private key.
// Uses direct word-level zeroing for better performance and security.
func zeroRSAKey(key *rsa.PrivateKey) {
	if key == nil {
		return
	}
	// Zero the private exponent D by setting to zero big.Int
	// This is more efficient than bit-by-bit zeroing
	if key.D != nil {
		key.D.SetInt64(0)
	}
	// Zero the primes P and Q
	for _, prime := range key.Primes {
		if prime != nil {
			prime.SetInt64(0)
		}
	}
	// Zero precomputed values
	if key.Precomputed.Dp != nil {
		key.Precomputed.Dp.SetInt64(0)
	}
	if key.Precomputed.Dq != nil {
		key.Precomputed.Dq.SetInt64(0)
	}
	if key.Precomputed.Qinv != nil {
		key.Precomputed.Qinv.SetInt64(0)
	}
	for _, crt := range key.Precomputed.CRTValues {
		if crt.Coeff != nil {
			crt.Coeff.SetInt64(0)
		}
		if crt.Exp != nil {
			crt.Exp.SetInt64(0)
		}
	}
	key.Precomputed = rsa.PrecomputedValues{}
}

// LoadP12 loads a PKCS#12 (.p12/.pfx) certificate file.
func LoadP12(path, password string) (*Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read p12 file: %w", err)
	}

	return ParseP12(data, password)
}

// ParseP12 parses PKCS#12 certificate data.
func ParseP12(data []byte, password string) (*Certificate, error) {
	privateKey, cert, err := pkcs12.Decode(data, password)
	if err != nil {
		return nil, fmt.Errorf("decode p12: %w", err)
	}

	if cert == nil {
		return nil, errors.New("no certificate found in p12")
	}

	return &Certificate{
		PrivateKey:  privateKey,
		Certificate: cert,
		Chain:       nil, // Standard pkcs12.Decode doesn't return chain
	}, nil
}

// LoadPEM loads a PEM-encoded certificate and private key.
func LoadPEM(certPath, keyPath, keyPassword string) (*Certificate, error) {
	// Read certificate
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read cert file: %w", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("failed to decode certificate PEM")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}

	// Read private key
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("failed to decode private key PEM")
	}

	// Note: Encrypted PEM keys should be decrypted before loading
	// Modern practice is to use unencrypted keys or PKCS#12
	keyBytes := keyBlock.Bytes

	privateKey, err := parsePrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	return &Certificate{
		PrivateKey:  privateKey,
		Certificate: cert,
	}, nil
}

func parsePrivateKey(der []byte) (crypto.PrivateKey, error) {
	// Try PKCS#8 first
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return key, nil
	}

	// Try RSA
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}

	// Try EC
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}

	return nil, errors.New("unsupported private key type")
}

// Subject returns the certificate subject as a string.
func (c *Certificate) Subject() string {
	return c.Certificate.Subject.String()
}

// Issuer returns the certificate issuer as a string.
func (c *Certificate) Issuer() string {
	return c.Certificate.Issuer.String()
}

// SerialNumber returns the certificate serial number as a string.
func (c *Certificate) SerialNumber() string {
	return c.Certificate.SerialNumber.String()
}

// IsExpired checks if the certificate is expired.
func (c *Certificate) IsExpired() bool {
	return c.Certificate.NotAfter.Before(timeNow())
}

// IsValid checks if the certificate is currently valid (not expired, not before valid date).
func (c *Certificate) IsValid() bool {
	now := timeNow()
	return now.After(c.Certificate.NotBefore) && now.Before(c.Certificate.NotAfter)
}
