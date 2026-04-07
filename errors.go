package xades

import "errors"

// Common errors returned by the xades package.
var (
	// ErrNoCertificate is returned when no certificate is configured.
	ErrNoCertificate = errors.New("xades: no certificate configured")

	// ErrCertificateExpired is returned when the certificate has expired.
	ErrCertificateExpired = errors.New("xades: certificate has expired")

	// ErrCertificateNotYetValid is returned when the certificate is not yet valid.
	ErrCertificateNotYetValid = errors.New("xades: certificate is not yet valid")

	// ErrInvalidSignature is returned when signature verification fails.
	ErrInvalidSignature = errors.New("xades: invalid signature")

	// ErrUnsupportedAlgorithm is returned for unsupported algorithms.
	ErrUnsupportedAlgorithm = errors.New("xades: unsupported algorithm")

	// ErrInvalidXML is returned when the XML is malformed.
	ErrInvalidXML = errors.New("xades: invalid XML document")

	// ErrNoSignaturePlaceholder is returned when no signature location is found.
	ErrNoSignaturePlaceholder = errors.New("xades: no signature placeholder found in document")

	// ErrSignatureAlreadyPresent is returned when trying to sign an already signed document.
	ErrSignatureAlreadyPresent = errors.New("xades: document already contains a signature")
)
